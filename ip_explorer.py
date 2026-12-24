"""IP Explorer: where is any IP used on the MikroTik?

Reads every RouterOS menu that can hold an IP reference (read-only) and
builds one index: exact IP -> list of usages, plus network/range usages
for containment lookups. Searching an IP answers "kon service-e use
hocche, kon PPP user, DHCP lease kar" in one place; searching a subnet
shows used vs free addresses inside it.

Each source is optional: a menu the API user cannot read (or that does
not exist on this RouterOS version) is reported as unavailable instead
of failing the whole snapshot.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

import router_client as router

log = logging.getLogger("ipmgr.ip_explorer")

# kind -> (label, RouterOS path, fields)
SOURCES: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "interface_address": ("Interface address", ("ip", "address"),
        ("address", "network", "interface", "actual-interface", "comment",
         "disabled", "dynamic")),
    "ppp_secret": ("PPP secret", ("ppp", "secret"),
        ("name", "service", "profile", "remote-address", "local-address",
         "disabled", "comment")),
    "ppp_active": ("PPP active session", ("ppp", "active"),
        ("name", "service", "address", "caller-id", "uptime")),
    "ppp_profile": ("PPP profile", ("ppp", "profile"),
        ("name", "local-address", "remote-address", "comment")),
    "dhcp_lease": ("DHCP lease", ("ip", "dhcp-server", "lease"),
        ("address", "mac-address", "host-name", "server", "status",
         "dynamic", "comment", "expires-after")),
    "dhcp_server": ("DHCP server", ("ip", "dhcp-server"),
        ("name", "interface", "address-pool", "disabled")),
    "dhcp_network": ("DHCP network", ("ip", "dhcp-server", "network"),
        ("address", "gateway", "dns-server", "comment", "disabled")),
    "pool": ("IP pool", ("ip", "pool"), ("name", "ranges", "next-pool")),
    "pool_used": ("Pool used", ("ip", "pool", "used"),
        ("pool", "address", "info", "owner")),
    "arp": ("ARP entry", ("ip", "arp"),
        ("address", "mac-address", "interface", "complete", "dynamic", "comment")),
    "route": ("Route", ("ip", "route"),
        ("dst-address", "gateway", "pref-src", "routing-table", "routing-mark",
         "comment", "active", "disabled", "distance")),
    "routing_rule": ("Routing rule", ("routing", "rule"),
        ("src-address", "dst-address", "action", "table", "comment", "disabled")),
    "address_list": ("Firewall address-list", ("ip", "firewall", "address-list"),
        ("list", "address", "comment", "dynamic", "disabled", "timeout")),
    "nat": ("Firewall NAT", ("ip", "firewall", "nat"),
        ("chain", "action", "src-address", "dst-address", "to-addresses",
         "src-address-list", "dst-address-list", "comment", "disabled")),
    "mangle": ("Firewall mangle", ("ip", "firewall", "mangle"),
        ("chain", "action", "src-address", "dst-address", "src-address-list",
         "dst-address-list", "new-routing-mark", "comment", "disabled")),
    "filter": ("Firewall filter", ("ip", "firewall", "filter"),
        ("chain", "action", "src-address", "dst-address", "src-address-list",
         "dst-address-list", "comment", "disabled")),
    "queue": ("Simple queue", ("queue", "simple"),
        ("name", "target", "max-limit", "disabled", "comment")),
    "dns_static": ("DNS static", ("ip", "dns", "static"),
        ("name", "address", "comment", "disabled")),
    "hotspot_host": ("Hotspot host", ("ip", "hotspot", "host"),
        ("address", "mac-address", "user", "server", "comment")),
    "hotspot_user": ("Hotspot user", ("ip", "hotspot", "user"),
        ("name", "address", "profile", "disabled", "comment")),
    "service": ("IP service", ("ip", "service"),
        ("name", "address", "port", "disabled")),
}

KIND_LABELS = {kind: label for kind, (label, _p, _f) in SOURCES.items()}


def _truthy(value: Any) -> bool:
    return str(value).lower() in ("true", "yes", "1")


def parse_refs(value: Any) -> list[tuple[str, Any]]:
    """Split a RouterOS address field into ('ip'|'network'|'range', obj).

    Handles single IPs, CIDR, ranges (10.0.0.10-10.0.0.50), comma lists,
    host:port style suffixes and interface names (ignored, not IPs).
    """
    out: list[tuple[str, Any]] = []
    if value is None:
        return out
    for part in str(value).replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part and "/" not in part:
            lo, _, hi = part.partition("-")
            try:
                lo_ip, hi_ip = ipaddress.IPv4Address(lo.strip()), ipaddress.IPv4Address(hi.strip())
                if lo_ip <= hi_ip:
                    out.append(("range", (lo_ip, hi_ip)))
                    continue
            except ValueError:
                pass
        token = part.split("/")[0] if "/" not in part else part
        try:
            if "/" in part:
                net = ipaddress.IPv4Network(part, strict=False)
                if net.prefixlen == 32:
                    out.append(("ip", net.network_address))
                else:
                    out.append(("network", net))
            else:
                out.append(("ip", ipaddress.IPv4Address(token)))
        except ValueError:
            continue  # interface name, pool name, hostname... not an IP ref
    return out


class Index:
    def __init__(self) -> None:
        self.exact: dict[str, list[dict]] = {}
        self.networks: list[dict] = []   # network/range usages
        self.counts: dict[str, int] = {}
        self.unavailable: list[str] = []
        self.fetched_at = ""

    def add(self, kind: str, refs_value: Any, label: str, detail: str,
            state: str = "active", owner: str = "") -> None:
        for ref_kind, obj in parse_refs(refs_value):
            usage = {"kind": kind, "kind_label": KIND_LABELS.get(kind, kind),
                     "label": label, "detail": detail, "state": state,
                     "owner": owner}
            if ref_kind == "ip":
                self.exact.setdefault(str(obj), []).append(usage)
            else:
                entry = dict(usage)
                entry["ref"] = (f"{obj[0]}-{obj[1]}" if ref_kind == "range"
                                else str(obj))
                entry["_obj"] = obj
                entry["_ref_kind"] = ref_kind
                self.networks.append(entry)

    # -------------------------------------------------------------- builders
    def build(self, data: dict[str, list[dict]]) -> "Index":
        for kind, rows in data.items():
            self.counts[kind] = len(rows)
            builder = getattr(self, f"_add_{kind}", None)
            if builder:
                for row in rows:
                    builder(row)
        return self

    def _state(self, row: dict) -> str:
        if _truthy(row.get("disabled")):
            return "disabled"
        if _truthy(row.get("dynamic")):
            return "dynamic"
        return "active"

    def _add_interface_address(self, r):
        iface = r.get("actual-interface") or r.get("interface") or ""
        # 10.10.0.1/24 is both an exact router IP and its connected network.
        self.add("interface_address", str(r.get("address") or "").split("/")[0],
                 f"Router address on {iface}",
                 f"network {r.get('network') or '—'}"
                 + (f" · {r['comment']}" if r.get("comment") else ""),
                 self._state(r), owner=f"interface:{iface}")
        self.add("interface_address", r.get("address"),
                 f"Connected network on {iface}",
                 f"network {r.get('network') or '—'}",
                 self._state(r), owner=f"interface:{iface}")

    def _add_ppp_secret(self, r):
        name = r.get("name") or ""
        detail = (f"{r.get('service') or 'ppp'} · profile {r.get('profile') or '—'}"
                  + (f" · {r['comment']}" if r.get("comment") else ""))
        self.add("ppp_secret", r.get("remote-address"),
                 f"PPP user {name} (fixed IP)", detail, self._state(r),
                 owner=f"ppp:{name}")
        self.add("ppp_secret", r.get("local-address"),
                 f"PPP user {name} (local side)", detail, self._state(r),
                 owner=f"ppp:{name}")

    def _add_ppp_active(self, r):
        name = r.get("name") or ""
        self.add("ppp_active", r.get("address"),
                 f"PPP user {name} — online now",
                 f"{r.get('service') or 'ppp'} · MAC {r.get('caller-id') or '—'}"
                 f" · uptime {r.get('uptime') or '—'}",
                 "online", owner=f"ppp:{name}")

    def _add_ppp_profile(self, r):
        name = r.get("name") or ""
        for field, side in (("local-address", "local"), ("remote-address", "remote")):
            value = r.get(field)
            if value and parse_refs(value):
                self.add("ppp_profile", value,
                         f"PPP profile {name} ({side} address)",
                         r.get("comment") or "", "active", owner=f"profile:{name}")
            elif value:
                # pool name: remember as a network-less note via pool source
                pass

    def _add_dhcp_lease(self, r):
        host = r.get("host-name") or ""
        label = f"DHCP lease{(' ' + host) if host else ''}"
        detail = (f"MAC {r.get('mac-address') or '—'} · server {r.get('server') or '—'}"
                  f" · {r.get('status') or ''}"
                  + (f" · expires {r['expires-after']}" if r.get("expires-after") else "")
                  + (f" · {r['comment']}" if r.get("comment") else ""))
        state = "dynamic" if _truthy(r.get("dynamic")) else "static"
        self.add("dhcp_lease", r.get("address"), label, detail, state,
                 owner=f"dhcp:{r.get('mac-address') or host}")

    def _add_dhcp_server(self, r):
        pass  # context only (pool/interface shown through leases/networks)

    def _add_dhcp_network(self, r):
        self.add("dhcp_network", r.get("address"),
                 "DHCP network",
                 f"gateway {r.get('gateway') or '—'} · DNS {r.get('dns-server') or '—'}"
                 + (f" · {r['comment']}" if r.get("comment") else ""),
                 self._state(r), owner="dhcp-network")
        self.add("dhcp_network", r.get("gateway"),
                 "DHCP gateway for clients",
                 f"network {r.get('address') or '—'}", self._state(r),
                 owner="dhcp-network")

    def _add_pool(self, r):
        self.add("pool", r.get("ranges"), f"IP pool {r.get('name') or ''}",
                 f"next-pool {r['next-pool']}" if r.get("next-pool") else "",
                 "active", owner=f"pool:{r.get('name') or ''}")

    def _add_pool_used(self, r):
        self.add("pool_used", r.get("address"),
                 f"Pool {r.get('pool') or ''} — in use",
                 f"{r.get('owner') or ''} {r.get('info') or ''}".strip(),
                 "online", owner=f"pool:{r.get('pool') or ''}")

    def _add_arp(self, r):
        self.add("arp", r.get("address"),
                 f"ARP on {r.get('interface') or '—'}",
                 f"MAC {r.get('mac-address') or '—'}"
                 + ("" if _truthy(r.get("complete")) else " · incomplete"),
                 self._state(r), owner=f"arp:{r.get('mac-address') or ''}")

    def _add_route(self, r):
        table = r.get("routing-table") or r.get("routing-mark") or "main"
        detail = (f"via {r.get('gateway') or '—'} · table {table}"
                  f" · distance {r.get('distance') or '—'}"
                  + (f" · {r['comment']}" if r.get("comment") else ""))
        state = "disabled" if _truthy(r.get("disabled")) else (
            "active" if _truthy(r.get("active")) else "inactive")
        self.add("route", r.get("dst-address"), "Route destination", detail,
                 state, owner="route")
        self.add("route", r.get("gateway"), "Route gateway", 
                 f"for {r.get('dst-address') or '—'} · table {table}", state,
                 owner="route")
        self.add("route", r.get("pref-src"), "Route preferred source",
                 f"for {r.get('dst-address') or '—'}", state, owner="route")

    def _add_routing_rule(self, r):
        detail = (f"action {r.get('action') or '—'} · table {r.get('table') or 'main'}"
                  + (f" · {r['comment']}" if r.get("comment") else ""))
        self.add("routing_rule", r.get("src-address"), "Routing rule source",
                 detail, self._state(r), owner="routing-rule")
        self.add("routing_rule", r.get("dst-address"), "Routing rule destination",
                 detail, self._state(r), owner="routing-rule")

    def _add_address_list(self, r):
        self.add("address_list", r.get("address"),
                 f"Address-list {r.get('list') or ''}",
                 (f"timeout {r['timeout']} · " if r.get("timeout") else "")
                 + (r.get("comment") or ""),
                 self._state(r), owner=f"list:{r.get('list') or ''}")

    def _firewall(self, kind, r):
        detail = (f"chain {r.get('chain') or '—'} · action {r.get('action') or '—'}"
                  + (f" · mark {r['new-routing-mark']}" if r.get("new-routing-mark") else "")
                  + (f" · src-list {r['src-address-list']}" if r.get("src-address-list") else "")
                  + (f" · dst-list {r['dst-address-list']}" if r.get("dst-address-list") else "")
                  + (f" · {r['comment']}" if r.get("comment") else ""))
        label = KIND_LABELS[kind]
        self.add(kind, r.get("src-address"), f"{label} source", detail,
                 self._state(r), owner=kind)
        self.add(kind, r.get("dst-address"), f"{label} destination", detail,
                 self._state(r), owner=kind)
        self.add(kind, r.get("to-addresses"), f"{label} translated to", detail,
                 self._state(r), owner=kind)

    def _add_nat(self, r): self._firewall("nat", r)
    def _add_mangle(self, r): self._firewall("mangle", r)
    def _add_filter(self, r): self._firewall("filter", r)

    def _add_queue(self, r):
        self.add("queue", r.get("target"),
                 f"Queue {r.get('name') or ''}",
                 f"max-limit {r.get('max-limit') or '—'}"
                 + (f" · {r['comment']}" if r.get("comment") else ""),
                 self._state(r), owner=f"queue:{r.get('name') or ''}")

    def _add_dns_static(self, r):
        self.add("dns_static", r.get("address"),
                 f"DNS static {r.get('name') or ''}",
                 r.get("comment") or "", self._state(r),
                 owner=f"dns:{r.get('name') or ''}")

    def _add_hotspot_host(self, r):
        self.add("hotspot_host", r.get("address"),
                 f"Hotspot host {r.get('user') or ''}".strip(),
                 f"MAC {r.get('mac-address') or '—'} · server {r.get('server') or '—'}",
                 "online", owner=f"hotspot:{r.get('mac-address') or ''}")

    def _add_hotspot_user(self, r):
        self.add("hotspot_user", r.get("address"),
                 f"Hotspot user {r.get('name') or ''}",
                 f"profile {r.get('profile') or '—'}", self._state(r),
                 owner=f"hotspot-user:{r.get('name') or ''}")

    def _add_service(self, r):
        if r.get("address"):
            self.add("service", r.get("address"),
                     f"IP service {r.get('name') or ''} allowed from",
                     f"port {r.get('port') or '—'}", self._state(r),
                     owner=f"service:{r.get('name') or ''}")

    # -------------------------------------------------------------- queries
    def containing(self, ip: ipaddress.IPv4Address) -> list[dict]:
        out = []
        for entry in self.networks:
            obj = entry["_obj"]
            inside = (obj[0] <= ip <= obj[1]) if entry["_ref_kind"] == "range" \
                else ip in obj
            if inside:
                clean = {k: v for k, v in entry.items() if not k.startswith("_")}
                out.append(clean)
        return out

    def conflict(self, usages: list[dict]) -> bool:
        """Same IP claimed by different owners (ignoring ARP/pool-used echoes)."""
        owners = {u["owner"] for u in usages
                  if u["kind"] in ("ppp_secret", "ppp_active", "dhcp_lease",
                                   "interface_address", "hotspot_user")
                  and u["state"] != "disabled"}
        # ppp secret + its own active session share the owner, fine.
        return len(owners) > 1

    def ip_entry(self, ip: str) -> dict:
        usages = self.exact.get(ip, [])
        kinds = sorted({u["kind"] for u in usages})
        return {"ip": ip, "usages": usages, "kinds": kinds,
                "usage_count": len(usages), "conflict": self.conflict(usages)}

    def summary(self) -> dict:
        kind_ips: dict[str, set] = {}
        for ip, usages in self.exact.items():
            for u in usages:
                kind_ips.setdefault(u["kind"], set()).add(ip)
        return {
            "fetched_at": self.fetched_at,
            "total_ips": len(self.exact),
            "total_usages": sum(len(v) for v in self.exact.values()),
            "network_refs": len(self.networks),
            "conflicts": sum(1 for ip in self.exact
                             if self.conflict(self.exact[ip])),
            "kinds": [{"kind": k, "label": KIND_LABELS.get(k, k),
                       "ips": len(kind_ips.get(k, set())),
                       "rows": self.counts.get(k, 0)}
                      for k in SOURCES],
            "unavailable": self.unavailable,
        }

    def search(self, q: str) -> dict:
        q = (q or "").strip()
        result: dict[str, Any] = {"query": q, "type": "text", "ips": [],
                                  "containing": [], "subnet": None}
        # exact IP
        try:
            ip = ipaddress.IPv4Address(q)
        except ValueError:
            ip = None
        if ip is not None:
            result["type"] = "ip"
            result["ips"] = [self.ip_entry(str(ip))]
            result["containing"] = self.containing(ip)
            return result
        # subnet / range -> used vs free
        refs = parse_refs(q)
        if refs and refs[0][0] in ("network", "range"):
            kind, obj = refs[0]
            if kind == "network":
                lo, hi = obj.network_address, obj.broadcast_address
                label = str(obj)
            else:
                lo, hi = obj
                label = f"{lo}-{hi}"
            size = int(hi) - int(lo) + 1
            used = [self.ip_entry(ip) for ip in self.exact
                    if lo <= ipaddress.IPv4Address(ip) <= hi]
            used.sort(key=lambda e: int(ipaddress.IPv4Address(e["ip"])))
            result.update(type="subnet", ips=used, subnet={
                "label": label, "size": size, "used": len(used),
                "free": max(0, size - len(used)),
                "containing": self.containing(lo),
            })
            return result
        # text: username / MAC / hostname / list / comment...
        needle = q.casefold()
        matched = []
        for ip, usages in self.exact.items():
            if needle in ip or any(
                    needle in f"{u['label']} {u['detail']} {u['owner']}".casefold()
                    for u in usages):
                matched.append(self.ip_entry(ip))
        matched.sort(key=lambda e: int(ipaddress.IPv4Address(e["ip"])))
        result["ips"] = matched[:200]
        result["total"] = len(matched)
        return result

    def browse(self, kind: str = "", q: str = "", page: int = 1,
               page_size: int = 50) -> dict:
        needle = (q or "").strip().casefold()
        entries = []
        for ip in self.exact:
            entry = self.ip_entry(ip)
            if kind and kind not in entry["kinds"]:
                continue
            if needle and needle not in ip and not any(
                    needle in f"{u['label']} {u['detail']}".casefold()
                    for u in entry["usages"]):
                continue
            entries.append(entry)
        entries.sort(key=lambda e: int(ipaddress.IPv4Address(e["ip"])))
        total = len(entries)
        page = max(1, page)
        start = (page - 1) * page_size
        return {"rows": entries[start:start + page_size], "total": total,
                "page": page, "pages": max(1, -(-total // page_size))}


class IPExplorerService:
    """Cached snapshot (30 s) of the whole IP usage index."""

    def __init__(self, config_fn, ttl: float = 30.0):
        self.config_fn = config_fn
        self.ttl = ttl
        self.lock = threading.Lock()
        self.index: Index | None = None
        self.fetched_mono = 0.0
        self.error: str | None = None

    def get(self, force: bool = False) -> Index:
        with self.lock:
            if (self.index is not None and not force
                    and time.monotonic() - self.fetched_mono < self.ttl):
                return self.index
            cfg = self.config_fn()
            data: dict[str, list[dict]] = {}
            unavailable: list[str] = []
            try:
                # Shared persistent connection (no fresh login per refresh).
                with router.session(cfg) as api:
                    for kind, (label, path, fields) in SOURCES.items():
                        try:
                            data[kind] = router._read(api, path, fields)
                        except Exception:
                            unavailable.append(label)
                            data[kind] = []
            except Exception as exc:
                raise router._translate(exc, cfg) from None
            index = Index().build(data)
            index.unavailable = unavailable
            index.fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self.index = index
            self.fetched_mono = time.monotonic()
            self.error = None
            return index
