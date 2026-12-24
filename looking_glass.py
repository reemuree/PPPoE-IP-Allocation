"""Super Looking Glass: on-demand + scheduled traceroute from the MikroTik.

The trace runs ON the router (RouterOS API /tool/traceroute), never on the
app server, so the path shown is the router's real egress path. Each hop is
enriched with the existing MMDB ASN lookup, reverse-DNS hostname and the
probable-service label, then collapsed into an AS path where ASN changes
mark peer transitions.

Modes (selectable in .env or in the UI; UI choice is stored in the DB and
wins over .env):
    off              - no traces at all
    on_demand        - only when the admin clicks Trace / searches
    on_demand_auto   - on-demand plus a scheduled trace of the current top
                       destinations (service-wise, never per user)

History is bounded: runs older than history_days are deleted and at most
max_history runs are kept, so the SQLite file cannot grow without limit.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable

import router_client as router
import service_label

log = logging.getLogger("ipmgr.looking_glass")

MODES = ("off", "on_demand", "on_demand_auto")
PROTOCOLS = ("icmp", "udp")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
IFACE_RE = re.compile(r"^[\w.\-]{1,64}$")

DEFAULTS = {
    "mode": "on_demand_auto",
    "auto_interval_minutes": 30,
    "auto_top_count": 5,
    "auto_targets": "",          # extra fixed targets, comma separated
    "protocol": "icmp",
    "history_days": 30,
    "max_history": 500,
}
ENV_KEYS = {
    "mode": "LOOKING_GLASS_MODE",
    "auto_interval_minutes": "LOOKING_GLASS_AUTO_INTERVAL_MINUTES",
    "auto_top_count": "LOOKING_GLASS_AUTO_TOP",
    "auto_targets": "LOOKING_GLASS_AUTO_TARGETS",
    "protocol": "LOOKING_GLASS_PROTOCOL",
    "history_days": "LOOKING_GLASS_HISTORY_DAYS",
    "max_history": "LOOKING_GLASS_MAX_HISTORY",
}
LIMITS = {
    "auto_interval_minutes": (5, 1440),
    "auto_top_count": (1, 10),
    "history_days": (1, 365),
    "max_history": (10, 5000),
}


class LookingGlassError(Exception):
    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.message = message
        self.code = code


# ------------------------------------------------------------------ settings

def _clean(raw: dict) -> dict:
    out = dict(DEFAULTS)
    for key, value in (raw or {}).items():
        if key not in DEFAULTS or value is None:
            continue
        if key == "mode" and str(value) in MODES:
            out[key] = str(value)
        elif key == "protocol" and str(value).lower() in PROTOCOLS:
            out[key] = str(value).lower()
        elif key == "auto_targets":
            out[key] = str(value)[:500]
        elif key in LIMITS:
            try:
                lo, hi = LIMITS[key]
                out[key] = max(lo, min(hi, int(value)))
            except (TypeError, ValueError):
                pass
    return out


def env_settings() -> dict:
    raw = {key: os.environ.get(env) for key, env in ENV_KEYS.items()}
    return _clean({k: v for k, v in raw.items() if v not in (None, "")})


def load_settings(conn: sqlite3.Connection) -> dict:
    """DB (UI) settings win over .env, which wins over defaults."""
    settings = env_settings()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key='looking_glass'").fetchone()
    except sqlite3.Error:
        row = None
    if row:
        try:
            settings.update(_clean(json.loads(row[0])))
            # _clean fills defaults for missing keys; only apply keys the UI saved.
            saved = json.loads(row[0])
            settings = env_settings()
            for key in saved:
                if key in DEFAULTS:
                    settings[key] = _clean(saved)[key]
        except (ValueError, TypeError):
            pass
    return settings


def save_settings(conn: sqlite3.Connection, data: dict) -> dict:
    clean = _clean(data)
    with conn:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('looking_glass', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(clean),))
    return clean


# ------------------------------------------------------------------ storage

def init_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS trace_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at REAL NOT NULL,
            target TEXT NOT NULL,
            resolved_ip TEXT NOT NULL DEFAULT '',
            source_interface TEXT NOT NULL DEFAULT '',
            source_address TEXT NOT NULL DEFAULT '',
            protocol TEXT NOT NULL DEFAULT 'icmp',
            origin TEXT NOT NULL DEFAULT 'on_demand',
            username TEXT NOT NULL DEFAULT '',
            service TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'ok',
            error TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            as_path TEXT NOT NULL DEFAULT '[]',
            hops TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_trace_runs_created ON trace_runs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_trace_runs_target ON trace_runs(target, source_interface);
        """
    )
    conn.commit()


def prune_history(conn: sqlite3.Connection, settings: dict) -> int:
    """Bounded history: age limit + row cap. Returns rows deleted."""
    cutoff = time.time() - settings["history_days"] * 86400
    with conn:
        cur = conn.execute("DELETE FROM trace_runs WHERE created_at < ?", (cutoff,))
        deleted = cur.rowcount or 0
        cur = conn.execute(
            "DELETE FROM trace_runs WHERE id NOT IN "
            "(SELECT id FROM trace_runs ORDER BY id DESC LIMIT ?)",
            (settings["max_history"],))
        deleted += cur.rowcount or 0
    return deleted


def _row_to_run(row: sqlite3.Row) -> dict:
    run = dict(row)
    for key in ("as_path", "hops"):
        try:
            run[key] = json.loads(run[key])
        except (ValueError, TypeError):
            run[key] = []
    run["created_iso"] = datetime.fromtimestamp(
        run["created_at"], timezone.utc).isoformat(timespec="seconds")
    return run


def list_runs(conn: sqlite3.Connection, limit: int = 30) -> list[dict]:
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM trace_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_row_to_run(r) for r in rows]


def get_run(conn: sqlite3.Connection, run_id: int) -> dict | None:
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM trace_runs WHERE id=?", (run_id,)).fetchone()
    return _row_to_run(row) if row else None


# ------------------------------------------------------------------ target

def resolve_target(target: str) -> tuple[str, str]:
    """Validate a domain/IP and return (display target, IP to trace).

    Private/BDIX addresses are allowed on purpose: this is an admin tool on
    the operator's own router. Unspecified/multicast are refused.
    """
    target = (target or "").strip().rstrip(".")
    if not target or len(target) > 253:
        raise LookingGlassError("Enter a domain or IP address.", "bad_target")
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_unspecified or ip.is_multicast:
            raise LookingGlassError("That address cannot be traced.", "bad_target")
        return target, str(ip)
    if not DOMAIN_RE.match(target):
        raise LookingGlassError(
            "Target must be a domain (youtube.com) or an IP address.", "bad_target")
    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except OSError:
        raise LookingGlassError(f"Could not resolve {target}.", "dns") from None
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    ips = v4 or [i[4][0] for i in infos]
    if not ips:
        raise LookingGlassError(f"Could not resolve {target}.", "dns")
    return target, ips[0]


# ------------------------------------------------------------------ parsing

def _ms(value: Any) -> float | None:
    """RouterOS RTT values: '2ms', '1.5ms', '00:00:00.002' or plain numbers."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text in ("-", "timeout"):
        return None
    try:
        if text.endswith("ms"):
            return float(text[:-2])
        if text.endswith("s") and ":" not in text:
            return float(text[:-1]) * 1000
        if ":" in text:  # hh:mm:ss.mmm
            parts = text.split(":")
            secs = float(parts[-1]) + 60 * int(parts[-2]) + 3600 * int(parts[-3])
            return secs * 1000
        return float(text)
    except ValueError:
        return None


def parse_hops(rows: list[dict]) -> list[dict]:
    """Collapse RouterOS traceroute replies into one row per hop.

    With count>1 the router streams an updated row per hop per round, so
    keep the last row seen for each hop (keyed by ttl when present, else by
    address; hidden hops keep their position).
    """
    order: list[str] = []
    by_key: dict[str, dict] = {}
    for idx, row in enumerate(rows):
        address = str(row.get("address") or "").strip()
        ttl = row.get("ttl")
        if ttl not in (None, ""):
            key = f"ttl:{ttl}"
        elif address:
            key = f"addr:{address}"
        else:
            key = f"hidden:{idx}"
        if key not in by_key:
            order.append(key)
        by_key[key] = row
    hops = []
    for pos, key in enumerate(order, start=1):
        row = by_key[key]
        address = str(row.get("address") or "").strip()
        try:
            ttl = int(row.get("ttl") or pos)
        except (TypeError, ValueError):
            ttl = pos
        try:
            loss = float(str(row.get("loss") or "0").rstrip("%"))
        except ValueError:
            loss = 0.0
        hops.append({
            "ttl": ttl,
            "address": address,
            "hostname": "",
            "asn": "",
            "service": "",
            "loss": loss,
            "last_ms": _ms(row.get("last")),
            "avg_ms": _ms(row.get("avg")),
            "best_ms": _ms(row.get("best")),
            "worst_ms": _ms(row.get("worst")),
            "status": str(row.get("status") or ""),
            "hidden": not address,
        })
    hops.sort(key=lambda h: h["ttl"])
    return hops


def enrich_hops(hops: list[dict], asn_resolver: Callable | None,
                rdns_label: Callable | None) -> list[dict]:
    for hop in hops:
        if hop["hidden"]:
            continue
        if asn_resolver:
            try:
                hop["asn"] = asn_resolver(int(ipaddress.IPv4Address(hop["address"]))) or ""
            except (ValueError, TypeError):
                hop["asn"] = ""
        if rdns_label:
            try:
                label = rdns_label(hop["address"], hop["asn"])
                hop["hostname"] = label.get("hostname", "")
                hop["service"] = label.get("service", "")
            except Exception:
                pass
        elif hop["asn"]:
            hop["service"] = service_label.classify(
                asn=hop["asn"], ip=hop["address"])["service"]
    return hops


def build_as_path(hops: list[dict]) -> list[dict]:
    """Collapse consecutive hops of one ASN; ASN changes are peer changes."""
    path = [{"label": "Padma Online", "asn": "", "kind": "local"}]
    for hop in hops:
        if hop["hidden"]:
            if path[-1]["kind"] != "hidden":
                path.append({"label": "Hidden hop", "asn": "", "kind": "hidden"})
            continue
        asn = hop["asn"] or "Unknown ASN"
        if path[-1].get("asn") == asn:
            continue
        path.append({"label": asn, "asn": asn, "kind": "peer",
                     "service": hop.get("service", "")})
    return path


# ------------------------------------------------------------------ service

class LookingGlassService:
    """Runs traces one at a time; owns the auto-trace schedule."""

    def __init__(self, db_path_fn, config_fn, monitor=None,
                 destination_monitor_enabled_fn=None):
        self.db_path_fn = db_path_fn
        self.config_fn = config_fn
        self.monitor = monitor                      # LiveMonitor(destinations=True)
        self.dest_enabled_fn = destination_monitor_enabled_fn or (lambda: False)
        self.trace_lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.jobs_lock = threading.Lock()
        self._job_seq = 0
        self.last_auto_at = 0.0
        self.last_auto_note = "Auto trace has not run yet."
        self._sources_cache: tuple[float, list] = (0.0, [])
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- db helpers
    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path_fn(), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def settings(self) -> dict:
        conn = self._conn()
        try:
            return load_settings(conn)
        finally:
            conn.close()

    def save(self, data: dict) -> dict:
        conn = self._conn()
        try:
            clean = save_settings(conn, data)
            prune_history(conn, clean)
            return clean
        finally:
            conn.close()

    def status(self) -> dict:
        settings = self.settings()
        conn = self._conn()
        try:
            count = conn.execute("SELECT COUNT(*) FROM trace_runs").fetchone()[0]
        except sqlite3.Error:
            count = 0
        finally:
            conn.close()
        return {
            "settings": settings,
            "history_count": count,
            "busy": self.trace_lock.locked(),
            "last_auto_at": (datetime.fromtimestamp(self.last_auto_at, timezone.utc)
                             .isoformat(timespec="seconds") if self.last_auto_at else None),
            "last_auto_note": self.last_auto_note,
        }

    def history(self, limit: int = 30) -> list[dict]:
        conn = self._conn()
        try:
            return list_runs(conn, limit)
        finally:
            conn.close()

    def run_detail(self, run_id: int) -> dict | None:
        conn = self._conn()
        try:
            return get_run(conn, run_id)
        finally:
            conn.close()

    # -- router sources (WAN interfaces + their addresses)
    def sources(self) -> list[dict]:
        now = time.monotonic()
        cached_at, cached = self._sources_cache
        if cached and now - cached_at < 60:
            return cached
        cfg = self.config_fn()
        try:
            with router.session(cfg) as api:
                interfaces = router._read(api, ("interface",),
                                          ("name", "type", "running", "disabled"))
                addresses = router._read(api, ("ip", "address"),
                                         ("address", "interface", "disabled"))
        except Exception as exc:
            raise router._translate(exc, cfg) from None
        by_iface: dict[str, list[str]] = {}
        for row in addresses:
            if str(row.get("disabled")).lower() in ("true", "yes", "1"):
                continue
            addr = str(row.get("address") or "").split("/")[0]
            if addr:
                by_iface.setdefault(str(row.get("interface") or ""), []).append(addr)
        out = []
        for row in interfaces:
            name, typ = str(row.get("name") or ""), str(row.get("type") or "")
            if not name or typ == "pppoe-in" or name.startswith("<pppoe-"):
                continue
            out.append({"name": name, "type": typ,
                        "running": str(row.get("running")).lower() in ("true", "yes", "1"),
                        "addresses": by_iface.get(name, [])})
        out.sort(key=lambda i: (not i["running"], i["name"]))
        self._sources_cache = (now, out)
        return out

    # -- one trace (blocking; callers hold no lock)
    def trace_once(self, target: str, *, interface: str = "", source_address: str = "",
                   protocol: str = "icmp", origin: str = "on_demand",
                   username: str = "", service: str = "") -> dict:
        settings = self.settings()
        if settings["mode"] == "off":
            raise LookingGlassError(
                "Looking Glass is off. Enable it in the options below or set "
                "LOOKING_GLASS_MODE in .env.", "off")
        if protocol not in PROTOCOLS:
            raise LookingGlassError("Protocol must be icmp or udp.", "bad_protocol")
        if interface and not IFACE_RE.match(interface):
            raise LookingGlassError("Invalid interface name.", "bad_interface")
        if source_address:
            try:
                ipaddress.ip_address(source_address)
            except ValueError:
                raise LookingGlassError("Invalid source address.", "bad_source") from None
        display, resolved = resolve_target(target)
        if not self.trace_lock.acquire(blocking=False):
            raise LookingGlassError(
                "Another trace is already running. Wait a few seconds.", "busy")
        started = time.monotonic()
        try:
            hops = self._router_trace(resolved, interface, source_address, protocol)
        finally:
            self.trace_lock.release()
        asn_resolver = self.monitor.asn_resolver() if self.monitor else None
        rdns_label = self.monitor.rdns.label if (self.monitor and self.monitor.rdns) else None
        hops = enrich_hops(hops, asn_resolver, rdns_label)
        as_path = build_as_path(hops)
        duration_ms = int((time.monotonic() - started) * 1000)
        conn = self._conn()
        try:
            previous = conn.execute(
                "SELECT as_path FROM trace_runs WHERE target=? AND source_interface=? "
                "AND status='ok' ORDER BY id DESC LIMIT 1",
                (display, interface)).fetchone()
            with conn:
                cur = conn.execute(
                    "INSERT INTO trace_runs(created_at, target, resolved_ip, "
                    "source_interface, source_address, protocol, origin, username, "
                    "service, status, duration_ms, as_path, hops) "
                    "VALUES(?,?,?,?,?,?,?,?,?,'ok',?,?,?)",
                    (time.time(), display, resolved, interface, source_address,
                     protocol, origin, username[:128], service[:128], duration_ms,
                     json.dumps(as_path), json.dumps(hops)))
                run_id = cur.lastrowid
            prune_history(conn, settings)
            run = get_run(conn, run_id)
        finally:
            conn.close()
        run["path_changed"] = bool(
            previous and json.loads(previous[0]) != as_path)
        run["previous_as_path"] = json.loads(previous[0]) if previous else None
        return run

    def _router_trace(self, resolved_ip: str, interface: str,
                      source_address: str, protocol: str) -> list[dict]:
        cfg = replace(self.config_fn(), timeout=60.0)
        args = ["/tool/traceroute", f"=address={resolved_ip}", "=count=3",
                f"=protocol={protocol}", "=timeout=1s"]
        if interface:
            args.append(f"=interface={interface}")
        if source_address:
            args.append(f"=src-address={source_address}")
        try:
            # Dedicated connection: a trace can run for a minute and must not
            # block the shared monitor connection.
            with router.session(cfg, dedicated=True) as api:
                rows = [dict(r) for r in api.rawCmd(*args)]
        except Exception as exc:
            err = router._translate(exc, cfg)
            if getattr(err, "kind", "") == "permission":
                raise LookingGlassError(
                    "The router API user cannot run traceroute. Add the 'test' "
                    "policy to its group in RouterOS.", "permission") from None
            raise LookingGlassError(str(err), getattr(err, "kind", "router")) from None
        hops = parse_hops(rows)
        if not hops:
            raise LookingGlassError(
                "The router returned no hops. Check the target and source "
                "interface, then try UDP protocol.", "empty")
        return hops

    # -- async jobs for the UI (a trace can take 5-60 s)
    def start_job(self, **kwargs) -> str:
        with self.jobs_lock:
            self._job_seq += 1
            job_id = f"trace-{self._job_seq}"
            self.jobs[job_id] = {"id": job_id, "status": "running",
                                 "started_at": time.time(), "run": None, "error": ""}
            # keep only the newest 20 jobs in memory
            while len(self.jobs) > 20:
                self.jobs.pop(next(iter(self.jobs)))

        def work():
            try:
                run = self.trace_once(**kwargs)
                with self.jobs_lock:
                    self.jobs[job_id].update(status="done", run=run)
            except LookingGlassError as exc:
                with self.jobs_lock:
                    self.jobs[job_id].update(status="error", error=exc.message,
                                             code=exc.code)
            except Exception:
                log.exception("Looking Glass trace failed")
                with self.jobs_lock:
                    self.jobs[job_id].update(
                        status="error", error="Unexpected error while tracing.")

        threading.Thread(target=work, daemon=True).start()
        return job_id

    def job(self, job_id: str) -> dict | None:
        with self.jobs_lock:
            job = self.jobs.get(job_id)
            return dict(job) if job else None

    # -- auto trace of top destinations
    def auto_targets_now(self, settings: dict) -> list[dict]:
        """Current top destinations (service-wise) + fixed extra targets."""
        targets: list[dict] = []
        seen: set[str] = set()
        if self.monitor is not None and self.dest_enabled_fn():
            try:
                self.monitor.read(self.config_fn())  # one fresh sample
            except Exception:
                pass
            try:
                usage = self.monitor.usage_snapshot("")
                for row in (usage.get("by_destination") or [])[:settings["auto_top_count"]]:
                    dest = row.get("label") or ""
                    if dest and dest not in seen:
                        seen.add(dest)
                        targets.append({"target": dest, "service": row.get("service", "")})
            except Exception:
                log.exception("Auto trace: could not read top destinations")
        for extra in re.split(r"[,\s]+", settings.get("auto_targets") or ""):
            extra = extra.strip()
            if extra and extra not in seen:
                seen.add(extra)
                targets.append({"target": extra, "service": ""})
        return targets[:10]

    def run_auto_once(self) -> str:
        settings = self.settings()
        if settings["mode"] != "on_demand_auto":
            return "Auto trace is off in the current mode."
        targets = self.auto_targets_now(settings)
        if not targets:
            self.last_auto_note = (
                "No top destinations yet (destination monitor has no samples) "
                "and no fixed auto targets are set.")
            return self.last_auto_note
        done, failed = 0, 0
        for item in targets:
            try:
                self.trace_once(item["target"], protocol=settings["protocol"],
                                origin="auto", service=item.get("service", ""))
                done += 1
            except LookingGlassError as exc:
                failed += 1
                log.warning("Auto trace %s failed: %s", item["target"], exc.message)
        self.last_auto_at = time.time()
        self.last_auto_note = (
            f"Auto-traced {done} top destination(s)"
            + (f", {failed} failed." if failed else "."))
        return self.last_auto_note

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="looking-glass-auto")
        self._thread.start()

    def _loop(self) -> None:
        # First auto run shortly after startup, then on the chosen interval.
        next_due = time.monotonic() + 90
        while not self._stop.wait(20):
            try:
                settings = self.settings()
                if settings["mode"] != "on_demand_auto":
                    next_due = time.monotonic() + 90
                    continue
                if time.monotonic() >= next_due:
                    self.run_auto_once()
                    next_due = time.monotonic() + settings["auto_interval_minutes"] * 60
            except Exception:
                log.exception("Looking Glass auto loop error")
                next_due = time.monotonic() + 300
