"""Shared, on-demand read-only monitoring samples."""
import csv
import io
import ipaddress
import os
import tempfile
import weakref
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

import maxminddb
from maxminddb.errors import InvalidDatabaseError

import router_client as router
import service_label


def pair(value):
    try:
        first, second = str(value).split("/")
        return int(first), int(second)
    except ValueError:
        return None


def delta(current, previous):
    if current is None or previous is None or any(a < b for a, b in zip(current, previous)):
        return None
    return tuple(a - b for a, b in zip(current, previous))


def address(value):
    value = str(value or "")
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        try:
            return ipaddress.IPv4Address(value.rsplit(":", 1)[0])
        except ValueError:
            return None


MAX_ASN_CSV_BYTES = 32 * 1024 * 1024
ASN_FIELDS = ("network", "autonomous_system_number", "autonomous_system_organization")


def parse_asn_csv(source):
    groups = defaultdict(dict)
    reader = csv.DictReader(source, strict=True)
    if not set(ASN_FIELDS).issubset(reader.fieldnames or ()):
        raise ValueError("Unexpected ASN CSV columns")
    for row in reader:
        network = ipaddress.IPv4Network(row["network"])
        number = row["autonomous_system_number"]
        organization = row["autonomous_system_organization"]
        if not number or not number.isdecimal() or organization is None:
            raise ValueError("Invalid ASN CSV row")
        groups[network.prefixlen][int(network.network_address)] = f"AS{number} {organization}".rstrip()
    if not groups:
        raise ValueError("Empty ASN CSV")
    return sorted(groups.items(), reverse=True)


@lru_cache(maxsize=2)
def asn_index(path, modified):
    with open(path, encoding="utf-8-sig", newline="") as source:
        return parse_asn_csv(source)


class HTTPSRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise ValueError("ASN downloads require HTTPS redirects")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_asn_index(url):
    with build_opener(HTTPSRedirectHandler()).open(url, timeout=15) as response:
        payload = response.read(MAX_ASN_CSV_BYTES + 1)
    if len(payload) > MAX_ASN_CSV_BYTES:
        raise ValueError("ASN CSV exceeds size limit")
    return parse_asn_csv(io.StringIO(payload.decode("utf-8-sig"), newline=""))


MAX_ASN_MMDB_BYTES = 64 * 1024 * 1024


class MMDBLookup:
    def __init__(self, path, directory=None):
        reader = maxminddb.open_database(str(path), mode=maxminddb.MODE_MMAP)
        try:
            if reader.metadata().database_type not in ("GeoLite2-ASN", "GeoIP2-ASN"):
                raise ValueError("Expected an ASN MMDB database")
        except Exception:
            reader.close()
            raise
        self.reader = reader
        self.cleanup = weakref.finalize(self, self.close, reader, directory)

    @staticmethod
    def close(reader, directory):
        try:
            reader.close()
        finally:
            if directory is not None:
                directory.cleanup()

    def lookup(self, ip):
        try:
            record = self.reader.get(str(ipaddress.IPv4Address(ip))) or {}
        except (InvalidDatabaseError, ValueError):
            return ""
        number = record.get("autonomous_system_number")
        organization = record.get("autonomous_system_organization") or ""
        return f"AS{number} {organization}".rstrip() if number is not None else organization


@lru_cache(maxsize=1)
def local_mmdb(path, modified):
    return MMDBLookup(path)


def download_mmdb(url):
    directory = tempfile.TemporaryDirectory(prefix="pppoe-asn-")
    path = Path(directory.name) / "asn.mmdb"
    try:
        total = 0
        deadline = time.monotonic() + 120
        opener = build_opener(HTTPSRedirectHandler())
        with opener.open(url, timeout=15) as response, path.open("wb") as target:
            while chunk := response.read(128 * 1024):
                total += len(chunk)
                if total > MAX_ASN_MMDB_BYTES or time.monotonic() > deadline:
                    raise ValueError("ASN MMDB download exceeded the size or time limit")
                target.write(chunk)
            length = response.headers.get("Content-Length")
            if length is not None and total != int(length):
                raise ValueError("Incomplete ASN MMDB download")
        return MMDBLookup(path, directory)
    except Exception:
        directory.cleanup()
        raise


class RemoteASN:
    def __init__(self, url, mmdb=False):
        self.url = url
        self.mmdb = mmdb
        self.lock = threading.Lock()
        self.index = []
        self.next_attempt = float("-inf")
        self.loading = False
        self.failed = False

    def read(self, warnings):
        with self.lock:
            if not self.loading and time.monotonic() >= self.next_attempt:
                self.loading = True
                threading.Thread(target=self.refresh, daemon=True).start()
            if self.failed:
                warnings.append("ASN URL refresh failed. " + (
                    "Showing the last successful ASN data." if self.index else "Check the ASN link and server internet access."
                ))
            elif self.loading and not self.index:
                warnings.append("Downloading ASN database. Names will appear after it loads.")
            return self.index

    def refresh(self):
        index = None
        try:
            index = download_mmdb(self.url) if self.mmdb else download_asn_index(self.url)
        except (OSError, ValueError, csv.Error, HTTPException, InvalidDatabaseError):
            pass
        finally:
            with self.lock:
                self.failed = index is None
                if index is not None:
                    self.index = index
                self.loading = False
                self.next_attempt = time.monotonic() + (300 if self.failed else 3600)


def asn_name(ip, index):
    if isinstance(index, MMDBLookup):
        return index.lookup(ip)
    for prefix, entries in index:
        match = entries.get((ip >> (32 - prefix)) << (32 - prefix))
        if match:
            return match
    return ""


MAX_PAIRS = 20000          # client/destination pairs kept in the running totals
KEEP_PAIRS = 15000         # pairs kept after pruning the smallest ones
MAX_TIMELINE = 8640        # samples kept for the usage graph (24 h at 10 s)
HOURLY_DAYS = 7            # hourly usage buckets kept for the busiest-hour calculation


class UsageStats:
    """Running totals for destination traffic, built from every sample taken.

    Only bytes seen between two consecutive samples are counted, so time when no one
    is watching the page (no samples) is not included. Everything lives in memory and
    is cleared by reset() or an application restart.
    """

    def __init__(self):
        self.reset()

    def reset(self):
        self.version = getattr(self, "version", 0) + 1
        self.cache = None
        self.since = datetime.now(timezone.utc)
        self.pairs = {}                       # (name, ip, dest) -> [up, down, asn]
        self.timeline = deque(maxlen=MAX_TIMELINE)   # (epoch, up_bps, down_bps)
        self.hourly = {}                      # epoch hour -> [up, down]
        self.peak = None
        self.samples = 0
        self.measured_seconds = 0.0
        self.up = 0
        self.down = 0

    def add(self, paths, asns, elapsed, now=None):
        self.version += 1
        now = time.time() if now is None else now
        sample_up = sample_down = 0
        for key, (up, down) in paths.items():
            entry = self.pairs.get(key)
            if entry is None:
                entry = self.pairs[key] = [0, 0, asns.get(key, "")]
            entry[0] += up
            entry[1] += down
            if asns.get(key):
                entry[2] = asns[key]
            sample_up += up
            sample_down += down
        self.up += sample_up
        self.down += sample_down
        self.samples += 1
        self.measured_seconds += elapsed
        up_bps = round(sample_up * 8 / elapsed)
        down_bps = round(sample_down * 8 / elapsed)
        self.timeline.append((now, up_bps, down_bps))
        if self.peak is None or up_bps + down_bps > self.peak["bps"]:
            self.peak = {"bps": up_bps + down_bps, "up_bps": up_bps, "down_bps": down_bps,
                         "at": datetime.fromtimestamp(now, timezone.utc).isoformat()}
        hour = int(now // 3600) * 3600
        bucket = self.hourly.setdefault(hour, [0, 0])
        bucket[0] += sample_up
        bucket[1] += sample_down
        for old in [h for h in self.hourly if h < hour - HOURLY_DAYS * 86400]:
            del self.hourly[old]
        if len(self.pairs) > MAX_PAIRS:
            keep = sorted(self.pairs.items(), key=lambda item: item[1][0] + item[1][1], reverse=True)
            self.pairs = dict(keep[:KEEP_PAIRS])

    def snapshot(self, query="", service_fn=None):
        """JSON-ready summary. The query only narrows the breakdown lists, not the totals."""
        if self.cache and self.cache[0] == (self.version, query):
            return self.cache[1]
        result = self._snapshot(query, service_fn)
        self.cache = ((self.version, query), result)
        return result

    def _snapshot(self, query, service_fn=None):
        total = self.up + self.down
        busiest = max(self.hourly.items(), key=lambda item: sum(item[1]), default=None)
        points = list(self.timeline)
        if len(points) > 180:  # keep the graph light: max-merge into 180 buckets
            size = -(-len(points) // 180)
            points = [max(points[i:i + size], key=lambda p: p[1] + p[2])
                      for i in range(0, len(points), size)]
        summary = {
            "since": self.since.isoformat(),
            "samples": self.samples,
            "measured_seconds": round(self.measured_seconds),
            "up": self.up, "down": self.down, "total": total,
            "avg_bps": round(total * 8 / self.measured_seconds) if self.measured_seconds else 0,
            "peak": self.peak,
            "busiest_hour": None if busiest is None else {
                "at": datetime.fromtimestamp(busiest[0], timezone.utc).isoformat(),
                "up": busiest[1][0], "down": busiest[1][1], "total": sum(busiest[1]),
            },
            "pair_count": len(self.pairs),
        }
        hourly = [{"at": datetime.fromtimestamp(hour, timezone.utc).isoformat(),
                   "up": value[0], "down": value[1]} for hour, value in sorted(self.hourly.items())]
        timeline = [{"at": datetime.fromtimestamp(t, timezone.utc).isoformat(), "up_bps": u, "down_bps": d}
                    for t, u, d in points]
        return {"summary": summary, "hourly": hourly, "timeline": timeline,
                **self.breakdowns(query, service_fn)}

    def breakdowns(self, query, service_fn=None):
        query = query.strip().casefold()
        users, destinations, asns, services = {}, {}, {}, {}
        labels = {}

        def label_for(dest, asn):
            if dest not in labels:
                labels[dest] = (service_fn(dest, asn) if service_fn
                                else service_label.classify(asn=asn, ip=dest))
            return labels[dest]

        def group(table, key, label, extra, name, ip, dest, up, down):
            item = table.setdefault(key, {"label": label, **extra, "up": 0, "down": 0, "links": {}})
            item["up"] += up
            item["down"] += down
            link = item["links"].setdefault((name, ip, dest), [0, 0])
            link[0] += up
            link[1] += down

        for (name, ip, dest), (up, down, asn) in self.pairs.items():
            label = label_for(dest, asn)
            if query and not any(query in str(v).casefold() for v in
                                 (name, ip, dest, asn, label["service"],
                                  label.get("hostname", ""))):
                continue
            group(users, name, name, {"ip": ip}, name, ip, dest, up, down)
            group(destinations, dest, dest,
                  {"asn": asn, "service": label["service"],
                   "confidence": label["confidence"],
                   "hostname": label.get("hostname", "")},
                  name, ip, dest, up, down)
            group(asns, asn or "Unknown", asn or "Unknown", {}, name, ip, dest, up, down)
            group(services, label["service"], label["service"],
                  {"category": label["category"], "confidence": label["confidence"]},
                  name, ip, dest, up, down)

        def finish(table, limit, link_limit, link_label):
            ranked = sorted(table.values(), key=lambda item: item["up"] + item["down"], reverse=True)
            out = []
            for item in ranked[:limit]:
                links = sorted(item.pop("links").items(), key=lambda kv: sum(kv[1]), reverse=True)
                item["total"] = item["up"] + item["down"]
                item["link_count"] = len(links)
                item["links"] = [link_label(key, value) for key, value in links[:link_limit]]
                out.append(item)
            return out, len(ranked)

        by_user, user_total = finish(users, 300, 20, lambda k, v: {
            "destination": k[2], "asn": self.pairs[k][2],
            "service": label_for(k[2], self.pairs[k][2])["service"],
            "confidence": label_for(k[2], self.pairs[k][2])["confidence"],
            "hostname": label_for(k[2], self.pairs[k][2]).get("hostname", ""),
            "up": v[0], "down": v[1], "total": v[0] + v[1]})
        by_dest, dest_total = finish(destinations, 200, 20, lambda k, v: {
            "name": k[0], "ip": k[1], "up": v[0], "down": v[1], "total": v[0] + v[1]})
        by_asn, asn_total = finish(asns, 100, 20, lambda k, v: {
            "name": k[0], "ip": k[1], "destination": k[2],
            "service": label_for(k[2], self.pairs[k][2])["service"],
            "up": v[0], "down": v[1], "total": v[0] + v[1]})
        by_service, service_total = finish(services, 100, 20, lambda k, v: {
            "name": k[0], "ip": k[1], "destination": k[2], "asn": self.pairs[k][2],
            "up": v[0], "down": v[1], "total": v[0] + v[1]})
        return {"by_user": by_user, "by_destination": by_dest, "by_asn": by_asn,
                "by_service": by_service,
                "counts": {"users": user_total, "destinations": dest_total,
                           "asns": asn_total, "services": service_total}}


class LiveMonitor:
    def __init__(self, destinations=False):
        self.destinations = destinations
        self.remote_asn = None
        self.interval = 10 if destinations else 4
        self.lock = threading.Lock()
        self.last_attempt = float("-inf")
        self.previous_at = None
        self.previous = {}
        self.output = {}
        self.error = None
        self.usage = UsageStats()
        self.rdns = service_label.ReverseDNSCache() if destinations else None
        # Latest conntrack observation (read-only, replaced atomically each sample). The Routing
        # Manager reuses it instead of polling the router a second time.
        self.observation = None
        self.observation_seq = 0

    def read(self, cfg):
        with self.lock:
            if time.monotonic() - self.last_attempt >= self.interval:
                try:
                    self.output = self.collect(cfg)
                    self.error = None
                except router.RouterError as exc:
                    self.error = exc
                    self.previous_at = None
                    self.previous = {}
                finally:
                    self.last_attempt = time.monotonic()
            if self.error is not None:
                raise self.error
            return self.output

    def collect(self, cfg):
        warnings = []
        try:
            return self._collect(cfg, warnings)
        except Exception as exc:
            raise router._translate(exc, cfg) from None

    def _collect(self, cfg, warnings):
        with router.session(cfg) as api:
            active = router._read(api, ("ppp", "active"),
                                  router.ACTIVE_FIELDS + (".id", "session-id"))
            active = [row for row in active if row.get("service") == "pppoe"]
            if self.destinations:
                flows = router._read(api, ("ip", "firewall", "connection"), (
                    ".id", "protocol", "src-address", "dst-address", "orig-bytes",
                    "repl-bytes", "fasttrack",
                ))
            else:
                secrets = self.optional(api, ("ppp", "secret"), ("name", "profile"), warnings)
                interfaces = self.optional(api, ("interface",), router.INTERFACE_FIELDS + (".id",), warnings)
                queues = self.optional(api, ("queue", "simple"), ("name", "target", "rate", "bytes", "disabled", ".id"), warnings)
        now = time.monotonic()
        elapsed = None if self.previous_at is None else now - self.previous_at
        # A return after a long pause starts a fresh baseline.
        if elapsed is not None and not 0 < elapsed <= self.interval * 4:
            elapsed = None
        counters = {}
        if self.destinations:
            rows = self.destination_rows(active, flows, counters, elapsed, warnings)
        else:
            rows = self.session_rows(active, secrets, interfaces, queues, counters, elapsed)
        self.previous, self.previous_at = counters, now
        return {"rows": rows, "warnings": warnings, "warming": elapsed is None,
                "sampled_at": datetime.now(timezone.utc).isoformat()}

    @staticmethod
    def optional(api, path, fields, warnings):
        try:
            if path == ("queue", "simple"):
                props = ",".join(fields)
                return list(api.rawCmd("/queue/simple/print", "=stats=", f"=.proplist={props}"))
            return router._read(api, path, fields)
        except router.TrapError:
            warnings.append(f"/{'/'.join(path)} data unavailable.")
            return []

    def rate(self, key, current, counters, elapsed):
        counters[key] = current
        change = delta(current, self.previous.get(key))
        return [round(value * 8 / elapsed) for value in change] if elapsed and change is not None else None

    def session_rows(self, active, secrets, interfaces, queues, counters, elapsed):
        profiles = {row.get("name"): row.get("profile") for row in secrets}
        by_interface = {row.get("name"): row for row in interfaces if row.get("type") == "pppoe-in"}
        names = Counter(row.get("name") for row in active)
        ips = Counter(row.get("address") for row in active)
        by_target = defaultdict(list)
        for queue in queues:
            if str(queue.get("disabled")).lower() in ("true", "yes", "1"):
                continue
            target = str(queue.get("target") or "").strip()
            # Only single-host or single-interface queues can be attributed.
            if target.endswith("/32"):
                target = target[:-3]
            if target and "," not in target:
                by_target[target].append(queue)

        rows = []
        for session in active:
            name, ip = session.get("name"), session.get("address")
            iface_name = f"<pppoe-{name}>"
            iface = by_interface.get(iface_name) if names[name] == 1 else None
            key = (session.get(".id"), session.get("session-id"), name, ip, session.get("caller-id"))
            traffic = None
            if iface:
                values = pair(f"{iface.get('rx-byte')}/{iface.get('tx-byte')}")
                traffic = self.rate(("iface", key, iface.get(".id")), values, counters, elapsed)
            matches = list(by_target.get(ip, ())) if ips[ip] == 1 else []
            if names[name] == 1:
                matches.extend(by_target.get(iface_name, ()))
            queue_rates = []
            for queue in matches:
                measured = self.rate(("queue", key, queue.get(".id"), queue.get("name")),
                                     pair(queue.get("bytes")), counters, elapsed)
                queue_rates.append({"name": queue.get("name"), "rate": pair(queue.get("rate")) or measured})
            rows.append({"id": str(session.get(".id") or name), "name": name, "ip": ip,
                         "uptime": session.get("uptime"), "caller_id": session.get("caller-id"),
                         "profile": profiles.get(name), "traffic": traffic, "queues": queue_rates})
        return rows

    def destination_rows(self, active, flows, counters, elapsed, warnings):
        owners = defaultdict(list)
        for row in active:
            ip = address(row.get("address"))
            if ip is not None:
                owners[ip].append(row)
        paths = defaultdict(lambda: [0, 0])
        observed = defaultdict(set)   # destination int -> {subscriber source ints}
        fasttrack = False
        for flow in flows:
            source = address(flow.get("src-address"))
            dest = address(flow.get("dst-address"))
            if len(owners.get(source, ())) != 1 or dest is None or source == dest:
                continue
            observed[int(dest)].add(int(source))
            session = owners[source][0]
            key = (session.get(".id"), session.get("session-id"), flow.get(".id"),
                   flow.get("protocol"), flow.get("src-address"), flow.get("dst-address"))
            current = pair(f"{flow.get('orig-bytes')}/{flow.get('repl-bytes')}")
            fasttrack |= str(flow.get("fasttrack")).lower() in ("true", "yes", "1")
            counters[key] = current
            if elapsed is None:
                continue
            change = delta(current, self.previous[key]) if key in self.previous else current
            if change and any(change):
                total = paths[(session.get("name"), str(source), int(dest))]
                total[0] += change[0]
                total[1] += change[1]

        if fasttrack:
            warnings.append("FastTracked traffic may be undercounted.")
        self.observation_seq += 1
        self.observation = {
            "seq": self.observation_seq, "monotonic": time.monotonic(),
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "subscribers": {int(ip): rows[0].get("name") for ip, rows in owners.items() if len(rows) == 1},
            "dests": dict(observed),
        }
        index = self.read_asn(warnings)
        rows, totals, asns = [], {}, {}
        for (name, source, dest), (up, down) in sorted(
                paths.items(), key=lambda item: sum(item[1]), reverse=True):
            destination = str(ipaddress.IPv4Address(dest))
            asn = asn_name(dest, index)
            label = self.rdns.label(destination, asn)
            rows.append({"name": name, "ip": source, "destination": destination, "asn": asn,
                         "service": label["service"], "category": label["category"],
                         "confidence": label["confidence"], "hostname": label["hostname"],
                         "up": up, "down": down, "bps": round((up + down) * 8 / elapsed)})
            totals[(name, source, destination)] = (up, down)
            asns[(name, source, destination)] = asn
        if elapsed is not None:
            self.usage.add(totals, asns, elapsed)
        return rows

    def asn_resolver(self):
        """Callable ip_int -> "AS123 Name" text, or None when no ASN database is usable."""
        index = self.read_asn([])
        if index is None or (isinstance(index, list) and not index):
            return None
        return lambda ip: asn_name(ip, index)

    def usage_snapshot(self, query=""):
        with self.lock:
            return self.usage.snapshot(query, service_fn=self.rdns.label)

    def reset_usage(self):
        with self.lock:
            self.usage.reset()

    def read_asn(self, warnings):
        mmdb = os.environ.get("ASN_MMDB", "").strip()
        configured = mmdb or os.environ.get("ASN_CSV", "").strip()
        if not configured:
            warnings.append("Set ASN_MMDB or ASN_CSV to show destination ASN and organization.")
            return []
        try:
            if "://" in configured:
                url = urlsplit(configured)
                if url.scheme != "https" or not url.hostname or url.username or url.password:
                    warnings.append("ASN URL must use HTTPS without embedded credentials.")
                    return []
                if (self.remote_asn is None or self.remote_asn.url != configured
                        or self.remote_asn.mmdb != bool(mmdb)):
                    self.remote_asn = RemoteASN(configured, mmdb=bool(mmdb))
                return self.remote_asn.read(warnings)
            path = Path(configured)
            load = local_mmdb if mmdb else asn_index
            return load(str(path), path.stat().st_mtime_ns)
        except (OSError, ValueError, csv.Error, InvalidDatabaseError):
            warnings.append("ASN database could not be loaded.")
            return []
