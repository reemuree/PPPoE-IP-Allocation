"""Routing Manager: copy destination IPv4s seen for chosen PPPoE subscribers into a MikroTik
firewall address-list so RouterOS can policy-route them (``dst-address-list=<list>``).

Safety rules (the whole module is built around them):
  * The ONLY thing ever written to the router is entries of ONE admin-chosen address-list, and
    only entries carrying this app's ownership comment (``ipmgr-routing:``) are ever changed or
    removed. Mangle, routes, NAT, FastTrack and foreign address-list entries are read-only.
  * Preview never writes. Apply and Auto Sync need the server switch ENABLE_ROUTER_WRITES=1.
  * A missing / empty / invalid source or exclusion pauses the run instead of guessing.
  * Observations come from the existing Destination Traffic collector (no second poller).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from bisect import bisect_right
from contextlib import contextmanager
from datetime import datetime, timezone

log = logging.getLogger("ipmgr.routing")

OWNER_PREFIX = "ipmgr-routing:"
OWNER_COMMENT = OWNER_PREFIX + "default"
SETTINGS_KEY = "routing_manager"
STATE_KEY = "routing_manager_state"
SCHEMA_VERSION = 2
STALE_AFTER = 120               # seconds: older conntrack observations are not trusted
MAX_SOURCE_ADDRESSES = 1 << 24  # a /8; anything wider is treated as a configuration mistake
MIN_PREFIX = 8
REFRESH_BELOW = 0.5             # refresh an owned entry once less than half its timeout is left
MAX_EXCLUSIONS = 200
MAX_SOURCE_VALUES = 50
AUDIT_KEEP = 20000
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:/\-]{0,62}$")
ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
ASN_TEXT_RE = re.compile(r"^AS(\d+)", re.IGNORECASE)

SOURCE_TYPES = ("manual", "pool", "address_list")
EXCLUSION_TYPES = ("cidr", "asn", "address_list")
MODES = ("preview", "auto")
ACTION_ORDER = {"remove": 0, "add": 1, "refresh": 2, "review": 3, "excluded": 4, "already": 5}


class RoutingError(Exception):
    """A condition that pauses a run. `code` is stable and shown in the UI."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# =============================================================== parsing helpers

def parse_ipv4_spec(text) -> tuple[int, int] | None:
    """'1.2.3.4', '1.2.3.0/24' or '1.2.3.1-1.2.3.9' -> (low, high) ints, else None."""
    t = str(text or "").strip()
    try:
        if "-" in t:
            a, b = (x.strip() for x in t.split("-", 1))
            lo, hi = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
            return (lo, hi) if lo <= hi else None
        if "/" in t:
            net = ipaddress.IPv4Network(t, strict=False)
            return int(net.network_address), int(net.broadcast_address)
        ip = int(ipaddress.IPv4Address(t))
        return ip, ip
    except ValueError:
        return None


class RangeSet:
    """Merged integer ranges with O(log n) membership tests."""

    def __init__(self, ranges=()):
        merged: list[list[int]] = []
        for lo, hi in sorted(ranges):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        self.los = [r[0] for r in merged]
        self.his = [r[1] for r in merged]

    def __contains__(self, ip: int) -> bool:
        i = bisect_right(self.los, ip) - 1
        return i >= 0 and ip <= self.his[i]

    def __bool__(self) -> bool:
        return bool(self.los)

    def size(self) -> int:
        return sum(h - l + 1 for l, h in zip(self.los, self.his))


_DUR = re.compile(r"(\d+)(w|d|h|m|s)")
_UNIT = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def parse_ros_duration(text) -> int | None:
    """RouterOS time ('1d2h3m4s', '00:10:00', '1d00:10:00') -> seconds; None if unknown/never."""
    t = str(text or "").strip().lower()
    if not t or t == "never":
        return None
    m = re.fullmatch(r"(?:(\d+)d)?(\d+):(\d{2}):(\d{2})", t)
    if m:
        d, h, mi, s = (int(x or 0) for x in m.groups())
        return d * 86400 + h * 3600 + mi * 60 + s
    parts = _DUR.findall(t)
    if parts and "".join(f"{n}{u}" for n, u in parts) == t:
        return sum(int(n) * _UNIT[u] for n, u in parts)
    return None


def format_ros_duration(seconds: int) -> str:
    seconds = max(1, int(seconds))
    out = ""
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        n, seconds = divmod(seconds, size)
        if n:
            out += f"{n}{unit}"
    return out


def _truthy(value) -> bool:
    return str(value).lower() in ("true", "yes", "1")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# =============================================================== settings

def default_settings() -> dict:
    return {
        "version": SCHEMA_VERSION,
        "destination_list": "",          # blank on a fresh install: nothing is synced until set
        "source_type": "manual",
        "source_values": [],
        "exclusions": [],
        "mode": "preview",               # never "auto" unless an admin saves it
        "entry_timeout_seconds": 86400,
        "writes_per_run": 50,
        "max_managed_entries": 2000,
        "sync_interval_seconds": 30,
    }


def _split_values(value) -> list[str]:
    if isinstance(value, str):
        value = re.split(r"[,\n]", value)
    if not isinstance(value, list):
        raise ValueError("Source values must be a list or comma-separated text.")
    out, seen = [], set()
    for item in value:
        item = str(item).strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _check_name(name: str, what: str) -> str:
    if not NAME_RE.match(name):
        raise ValueError(f'{what} "{name}" is not valid. Use letters, digits, space and _ . : / - '
                         "(up to 63 characters).")
    return name


def _int_in(body, key, lo, hi, label):
    try:
        value = int(body[key])
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"{label} must be a whole number.") from None
    if not lo <= value <= hi:
        raise ValueError(f"{label} must be between {lo:,} and {hi:,}.")
    return value


def validate_settings(body: dict) -> dict:
    """Return clean settings or raise ValueError with a human-readable message."""
    if not isinstance(body, dict):
        raise ValueError("JSON object required.")
    base = default_settings()
    clean = dict(base)

    dest = str(body.get("destination_list", "") or "").strip()
    if dest:
        _check_name(dest, "Destination list name")
    clean["destination_list"] = dest

    stype = body.get("source_type", base["source_type"])
    if stype not in SOURCE_TYPES:
        raise ValueError("Subscriber source must be manual, pool or address_list.")
    clean["source_type"] = stype
    values = _split_values(body.get("source_values", []))
    if len(values) > MAX_SOURCE_VALUES:
        raise ValueError(f"At most {MAX_SOURCE_VALUES} source entries are allowed.")
    norm = []
    for item in values:
        if stype == "manual":
            spec = parse_ipv4_spec(item)
            if spec is None or "-" in item:
                raise ValueError(f'"{item}" is not an IPv4 address or CIDR (e.g. 10.15.0.0/24).')
            if "/" in item and ipaddress.IPv4Network(item, strict=False).prefixlen < MIN_PREFIX:
                raise ValueError(f'"{item}" is too broad. Prefixes shorter than /{MIN_PREFIX} are '
                                 "rejected so a typo cannot put every subscriber in scope.")
            norm.append(item if "/" not in item else str(ipaddress.IPv4Network(item, strict=False)))
        else:
            norm.append(_check_name(item, "IP pool name" if stype == "pool" else "Address list name"))
    clean["source_values"] = norm

    exclusions = body.get("exclusions", [])
    if not isinstance(exclusions, list) or len(exclusions) > MAX_EXCLUSIONS:
        raise ValueError(f"Exclusions must be a list of at most {MAX_EXCLUSIONS} items.")
    out = []
    for i, ex in enumerate(exclusions, 1):
        if not isinstance(ex, dict) or ex.get("type") not in EXCLUSION_TYPES:
            raise ValueError(f"Exclusion {i}: type must be cidr, asn or address_list.")
        etype, raw = ex["type"], str(ex.get("value", "") or "").strip()
        if not raw:
            raise ValueError(f"Exclusion {i}: value is required.")
        if etype == "cidr":
            spec = parse_ipv4_spec(raw)
            if spec is None or "-" in raw:
                raise ValueError(f'Exclusion {i}: "{raw}" is not an IPv4 address or CIDR.')
            net = ipaddress.IPv4Network(raw, strict=False)
            value = str(net.network_address) if net.prefixlen == 32 else str(net)
        elif etype == "asn":
            m = ASN_RE.match(raw)
            if not m or not 0 < int(m.group(1)) < 2**32:
                raise ValueError(f'Exclusion {i}: "{raw}" is not an ASN (e.g. AS15169).')
            value = f"AS{int(m.group(1))}"
        else:
            value = _check_name(raw, f"Exclusion {i} address list")
        out.append({"type": etype, "value": value, "label": str(ex.get("label", "") or "").strip()[:80],
                    "enabled": bool(ex.get("enabled", True))})
    clean["exclusions"] = out

    mode = body.get("mode", base["mode"])
    if mode not in MODES:
        raise ValueError("Mode must be preview or auto.")
    clean["mode"] = mode
    clean["entry_timeout_seconds"] = _int_in(body, "entry_timeout_seconds", 300, 30 * 86400, "Entry timeout (seconds)") \
        if "entry_timeout_seconds" in body else base["entry_timeout_seconds"]
    clean["writes_per_run"] = _int_in(body, "writes_per_run", 1, 1000, "Writes per run") \
        if "writes_per_run" in body else base["writes_per_run"]
    clean["max_managed_entries"] = _int_in(body, "max_managed_entries", 1, 20000, "Managed entry limit") \
        if "max_managed_entries" in body else base["max_managed_entries"]
    clean["sync_interval_seconds"] = _int_in(body, "sync_interval_seconds", 10, 600, "Sync interval (seconds)") \
        if "sync_interval_seconds" in body else base["sync_interval_seconds"]

    # cross-field rules
    if dest:
        if stype == "address_list" and dest in norm:
            raise ValueError("The destination list cannot also be the subscriber source list.")
        for ex in out:
            if ex["type"] == "address_list" and ex["value"] == dest:
                raise ValueError("An exclusion list cannot be the destination list itself.")
    if mode == "auto" and (not dest or not norm):
        raise ValueError("Auto Sync needs a destination list name and a subscriber source.")
    return clean


def migrate_settings(raw: dict) -> tuple[dict, bool]:
    """Upgrade stored settings of any earlier shape. Returns (settings, changed).

    * No stored record      -> blank defaults (fresh install, nothing is synced).
    * Older / unversioned   -> the destination list (e.g. INTERNET) and the other fields that
                               map cleanly are kept; mode is forced to preview so an upgrade
                               never starts writing to the router by itself.
    """
    if not isinstance(raw, dict):
        return default_settings(), True
    if raw.get("version") == SCHEMA_VERSION:
        try:
            return validate_settings(raw), False
        except ValueError:
            log.warning("Stored routing settings are invalid; falling back to safe defaults.")
            safe = default_settings()
            safe["destination_list"] = str(raw.get("destination_list", "") or "")[:63]
            return safe, True
    body = default_settings()
    for key in ("destination_list", "address_list", "list_name", "list", "target_list"):
        if isinstance(raw.get(key), str) and raw[key].strip():
            body["destination_list"] = raw[key].strip()
            break
    cidrs = None
    for key in ("source_cidrs", "subscriber_cidrs", "cidrs", "source_values"):
        if raw.get(key):
            cidrs = raw[key]
            break
    if cidrs:
        body["source_type"] = raw.get("source_type") if raw.get("source_type") in SOURCE_TYPES else "manual"
        body["source_values"] = cidrs
    if isinstance(raw.get("exclusions"), list):
        body["exclusions"] = [e for e in raw["exclusions"] if isinstance(e, dict) and e.get("type") in EXCLUSION_TYPES]
    for key in ("entry_timeout_seconds", "writes_per_run", "max_managed_entries", "sync_interval_seconds"):
        if key in raw:
            body[key] = raw[key]
    body["mode"] = "preview"
    try:
        return validate_settings(body), True
    except ValueError:
        # keep the list name even if other legacy fields do not validate
        safe = default_settings()
        safe["destination_list"] = body["destination_list"] if NAME_RE.match(body["destination_list"] or "") else ""
        return safe, True


# =============================================================== storage

def init_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS routing_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL, actor TEXT NOT NULL, mode TEXT NOT NULL, list_name TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, result TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '', run_id TEXT NOT NULL DEFAULT '');
        CREATE INDEX IF NOT EXISTS routing_audit_ts ON routing_audit(id DESC);
        """
    )


def load_settings(conn: sqlite3.Connection) -> dict:
    """Load (and, once, migrate) routing settings."""
    row = conn.execute("SELECT value FROM settings WHERE key=?", (SETTINGS_KEY,)).fetchone()
    if row is None:
        return default_settings()
    try:
        raw = json.loads(row[0])
    except ValueError:
        raw = None
    clean, changed = migrate_settings(raw)
    if changed:
        with conn:
            if raw is not None:  # keep the original so an upgrade can always be inspected/reverted
                conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                             (SETTINGS_KEY + "_backup_pre_v2", row[0]))
            conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (SETTINGS_KEY, json.dumps(clean)))
    return clean


def save_settings(conn: sqlite3.Connection, clean: dict) -> None:
    with conn:
        conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (SETTINGS_KEY, json.dumps(clean)))


def load_state(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (STATE_KEY,)).fetchone()
    try:
        data = json.loads(row[0]) if row else {}
    except ValueError:
        data = {}
    return {"known_lists": [x for x in data.get("known_lists", []) if isinstance(x, str)][:10]}


def remember_list(conn: sqlite3.Connection, name: str) -> None:
    state = load_state(conn)
    lists = [name] + [x for x in state["known_lists"] if x != name]
    with conn:
        conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (STATE_KEY, json.dumps({"known_lists": lists[:10]})))


def audit(conn: sqlite3.Connection, *, actor: str, mode: str, list_name: str = "", ip: str = "",
          action: str, result: str, reason: str = "", run_id: str = "") -> None:
    with conn:
        conn.execute(
            "INSERT INTO routing_audit(ts,actor,mode,list_name,ip,action,result,reason,run_id) VALUES(?,?,?,?,?,?,?,?,?)",
            (now_iso(), actor, mode, list_name, ip, action, result, reason[:300], run_id))


def prune_audit(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute("DELETE FROM routing_audit WHERE id <= (SELECT MAX(id) FROM routing_audit) - ?", (AUDIT_KEEP,))


def list_audit(conn: sqlite3.Connection, limit: int = 100, offset: int = 0, q: str = "") -> list[dict]:
    like = f"%{q}%"
    cur = conn.execute(
        "SELECT ts,actor,mode,list_name,ip,action,result,reason,run_id FROM routing_audit "
        "WHERE (?='' OR ip LIKE ? OR actor LIKE ? OR action LIKE ? OR reason LIKE ? OR list_name LIKE ?) "
        "ORDER BY id DESC LIMIT ? OFFSET ?", (q, like, like, like, like, like, limit, offset))
    keys = ("ts", "actor", "mode", "list_name", "ip", "action", "result", "reason", "run_id")
    return [dict(zip(keys, r)) for r in cur.fetchall()]


# =============================================================== router gateway

class RouterOSGateway:
    """The only code that talks to RouterOS for routing. Reads: pool, address-list, mangle.
    Writes: add / set-timeout / remove on /ip/firewall/address-list, nothing else."""

    ENTRY_FIELDS = (".id", "address", "list", "disabled", "comment", "timeout", "dynamic")
    MANGLE_FIELDS = (".id", "chain", "action", "src-address", "dst-address", "src-address-list",
                     "dst-address-list", "in-interface", "in-interface-list", "connection-mark",
                     "new-connection-mark", "routing-mark", "new-routing-mark", "passthrough",
                     "connection-state", "comment", "disabled", "invalid", "dynamic", "bytes", "packets")

    def __init__(self, api):
        self.api = api

    def _wrap(self, exc):
        from librouteros.exceptions import TrapError
        if isinstance(exc, TrapError):
            msg = str(exc).lower()
            if "not enough permissions" in msg or "permission" in msg:
                return RoutingError("router_permission", "The router API user lacks permission "
                                    "(address-list writes need the 'write' and 'api' policies; reads need 'read').")
            return RoutingError("router_error", f"Router refused the request: {exc}")
        return exc

    def pools(self) -> list[dict]:
        try:
            return [dict(r) for r in self.api.path("ip", "pool").select("name", "ranges", "next-pool")]
        except Exception as exc:
            raise self._wrap(exc) from None

    def address_entries(self, list_name: str) -> list[dict]:
        from librouteros.query import Key
        try:
            return [dict(r) for r in self.api.path("ip", "firewall", "address-list")
                    .select(*self.ENTRY_FIELDS).where(Key("list") == list_name)]
        except Exception as exc:
            raise self._wrap(exc) from None

    def mangle_rules(self) -> list[dict]:
        try:
            return [dict(r) for r in self.api.path("ip", "firewall", "mangle").select(*self.MANGLE_FIELDS)]
        except Exception as exc:
            raise self._wrap(exc) from None

    def add_entry(self, list_name: str, address: str, timeout: str, comment: str):
        try:
            return self.api.path("ip", "firewall", "address-list").add(
                list=list_name, address=address, timeout=timeout, comment=comment)
        except Exception as exc:
            raise self._wrap(exc) from None

    def set_timeout(self, entry_id: str, timeout: str):
        try:
            self.api.path("ip", "firewall", "address-list").update(**{".id": entry_id, "timeout": timeout})
        except Exception as exc:
            raise self._wrap(exc) from None

    def remove_entry(self, entry_id: str):
        try:
            self.api.path("ip", "firewall", "address-list").remove(entry_id)
        except Exception as exc:
            raise self._wrap(exc) from None


def default_gateway_factory(cfg):
    """Context manager yielding a RouterOSGateway over one API connection."""
    import router_client

    @contextmanager
    def opened():
        # Dedicated connection (occasional admin ops; never blocks the shared
        # monitor connection). Only connection failures are translated;
        # errors from the caller's own work pass through unchanged.
        ctx = router_client.session(cfg, dedicated=True)
        try:
            api = ctx.__enter__()
        except Exception as exc:
            raise RoutingError("router_offline", str(router_client._translate(exc, cfg))) from None
        try:
            yield RouterOSGateway(api)
        finally:
            ctx.__exit__(None, None, None)
    return opened()


# =============================================================== plan building (pure)

def _entry_ranges(entries, warnings, label):
    """Parse enabled address-list entries into ranges. FQDN entries are ignored (with a warning)."""
    ranges, names = [], 0
    for e in entries:
        if _truthy(e.get("disabled")):
            continue
        spec = parse_ipv4_spec(e.get("address"))
        if spec is None:
            names += 1
            continue
        ranges.append(spec)
    if names:
        warnings.append(f'{label}: {names} entr{"y is" if names == 1 else "ies are"} not an IPv4 address/CIDR/range '
                        "(for example a domain name) and cannot be matched, so it was ignored.")
    return ranges


def gather_state(gw, s: dict) -> dict:
    """Read everything a plan needs from the router. Raises RoutingError when a configured
    source or exclusion is missing, empty or invalid (the caller pauses; nothing falls back)."""
    if not s["destination_list"]:
        raise RoutingError("not_configured", "No destination list name is set.")
    values, warnings = s["source_values"], []
    if not values:
        raise RoutingError("source_missing", "No subscriber source is configured, so no subscriber is in scope.")
    ranges: list[tuple[int, int]] = []
    if s["source_type"] == "manual":
        for v in values:
            ranges.append(parse_ipv4_spec(v))
    elif s["source_type"] == "pool":
        pools = {p.get("name"): p for p in gw.pools()}
        for name in values:
            pool = pools.get(name)
            if pool is None:
                raise RoutingError("source_missing", f'IP pool "{name}" was not found on the router (names must match exactly).')
            got = [r for r in (parse_ipv4_spec(x) for x in str(pool.get("ranges") or "").split(",") if x.strip()) if r]
            if not got:
                raise RoutingError("source_empty", f'IP pool "{name}" has no usable IPv4 ranges.')
            ranges.extend(got)
            nxt = str(pool.get("next-pool") or "")
            if nxt and nxt != "none" and nxt not in values:
                warnings.append(f'Pool "{name}" points to next-pool "{nxt}", which is not selected. '
                                "Subscribers served from the next pool are NOT in scope; add it to the list if they should be.")
    else:
        for name in values:
            entries = gw.address_entries(name)
            got = _entry_ranges(entries, warnings, f'Source list "{name}"')
            if not got:
                raise RoutingError("source_empty" if entries else "source_missing",
                                   f'Source address list "{name}" is {"empty (no enabled IPv4 entries)" if entries else "missing on the router"}.')
            ranges.extend(got)
    scope = RangeSet(ranges)
    if not scope:
        raise RoutingError("source_invalid", "The subscriber source resolved to no addresses.")
    if scope.size() > MAX_SOURCE_ADDRESSES:
        raise RoutingError("source_invalid", f"The subscriber source covers {scope.size():,} addresses "
                           f"(more than a /{MIN_PREFIX}). That looks like a mistake, so the run is paused.")

    rules = []
    for ex in s["exclusions"]:
        if not ex.get("enabled", True):
            continue
        rule = {"type": ex["type"], "value": ex["value"], "label": ex.get("label") or "", "ranges": None, "asn": None}
        if ex["type"] == "cidr":
            rule["ranges"] = RangeSet([parse_ipv4_spec(ex["value"])])
        elif ex["type"] == "asn":
            rule["asn"] = int(ex["value"][2:])
        else:
            entries = gw.address_entries(ex["value"])
            got = _entry_ranges(entries, warnings, f'Exclusion list "{ex["value"]}"')
            if not got:
                raise RoutingError("exclusion_invalid", f'Exclusion address list "{ex["value"]}" is '
                                   f'{"empty (no enabled IPv4 entries)" if entries else "missing on the router"}. '
                                   "Fix the list or disable this exclusion.")
            rule["ranges"] = RangeSet(got)
        rules.append(rule)
    return {"scope": scope, "rules": rules, "warnings": warnings,
            "dest_entries": gw.address_entries(s["destination_list"])}


def _rule_name(rule) -> str:
    kind = {"cidr": "IP/CIDR", "asn": "ASN", "address_list": "list"}[rule["type"]]
    return f'{kind} {rule["value"]}' + (f' ({rule["label"]})' if rule["label"] else "")


def build_plan(s: dict, obs: dict, state: dict, asn_lookup, *, age: float, now_ts: float | None = None) -> dict:
    """Pure function: observation + router state -> list of per-IP actions. No I/O."""
    scope, rules = state["scope"], state["rules"]
    timeout = s["entry_timeout_seconds"]
    subs_all = obs["subscribers"]
    subs_in_scope = {ip: name for ip, name in subs_all.items() if ip in scope}
    warnings = list(state["warnings"])

    # ---- existing destination-list entries
    owned: dict[int, list[dict]] = {}
    foreign: list[tuple[int, int, dict]] = []
    owned_total = 0
    for e in state["dest_entries"]:
        spec = parse_ipv4_spec(e.get("address"))
        is_owned = str(e.get("comment") or "").startswith(OWNER_PREFIX)
        if is_owned:
            owned_total += 1
        if spec is None:
            continue
        if is_owned and spec[0] == spec[1]:
            owned.setdefault(spec[0], []).append(e)
        else:
            foreign.append((spec[0], spec[1], e))
    foreign_set = RangeSet([(lo, hi) for lo, hi, _ in foreign])

    has_asn_rule = any(r["type"] == "asn" for r in rules)
    asn_cache: dict[int, tuple[int | None, str]] = {}

    def asn_of(ip: int):
        if ip not in asn_cache:
            text = asn_lookup(ip) if asn_lookup else ""
            m = ASN_TEXT_RE.match(text or "")
            asn_cache[ip] = (int(m.group(1)) if m else None, text or "")
        return asn_cache[ip]

    def verdict(ip: int):
        """-> ('excluded', rule) | ('review', reason) | (None, None)"""
        for r in rules:
            if r["ranges"] is not None and ip in r["ranges"]:
                return "excluded", _rule_name(r)
        if has_asn_rule:
            number, text = asn_of(ip)
            if number is None:
                return "review", "ASN could not be resolved while an ASN exclusion is active"
            for r in rules:
                if r["type"] == "asn" and r["asn"] == number:
                    return "excluded", _rule_name(r)
        return None, None

    # ---- candidates
    skipped_public = skipped_sub = 0
    rows: dict[int, dict] = {}
    for dest, sources in obs["dests"].items():
        users = sorted(subs_in_scope[src] for src in sources if src in subs_in_scope)
        if not users:
            continue
        ip_obj = ipaddress.IPv4Address(dest)
        if not ip_obj.is_global:
            skipped_public += 1
            continue
        if dest in subs_all:
            skipped_sub += 1
            continue
        rows[dest] = {"ip": str(ip_obj), "_int": dest, "subscribers": len(users), "users": users[:3],
                      "asn": asn_of(dest)[1] if (asn_lookup or has_asn_rule) else ""}

    def now_left(entry):
        left = parse_ros_duration(entry.get("timeout"))
        return left

    ops_budget_rows = []
    owned_after = owned_total
    for dest, row in rows.items():
        kind, why = verdict(dest)
        mine = owned.get(dest, [])
        if kind == "excluded":
            if mine:
                row.update(action="remove", reason=f"Now excluded by {why}; removing the app-owned entry",
                           _ids=[e[".id"] for e in mine])
            else:
                extra = " (an existing manual entry was left untouched)" if dest in foreign_set else ""
                row.update(action="excluded", reason=f"Excluded by {why}{extra}")
        elif kind == "review":
            row.update(action="review", reason=why + ("; existing app-owned entry will expire normally" if mine else ""))
        elif mine:
            left = now_left(mine[0])
            if left is None or left < timeout * REFRESH_BELOW:
                row.update(action="refresh", reason=("No timeout on the owned entry; setting one" if left is None
                                                       else f"Timeout is low ({left // 60} min left); extending to {timeout // 60} min"),
                           _ids=[mine[0][".id"]], remaining=left)
            else:
                row.update(action="already", reason=f"Already present (app-owned, {left // 60} min left)", remaining=left)
        elif dest in foreign_set:
            row.update(action="already", reason="Already present (existing entry or range in this list)")
        else:
            row.update(action="add", reason="New destination for an in-scope subscriber")
        # duplicate owned entries for the same address: keep the first, drop the rest
        if len(mine) > 1 and row["action"] != "remove":
            ops_budget_rows.append({"ip": row["ip"], "_int": dest, "subscribers": row["subscribers"], "users": row["users"],
                                    "asn": row["asn"], "action": "remove", "reason": f"Duplicate app-owned entry ({len(mine) - 1} extra)",
                                    "_ids": [e[".id"] for e in mine[1:]]})

    # ---- owned entries not seen this run: remove only if they now match an exclusion
    for ip, entries in owned.items():
        if ip in rows:
            continue
        kind, why = verdict(ip)
        if kind == "excluded":
            rows[ip] = {"ip": str(ipaddress.IPv4Address(ip)), "_int": ip, "subscribers": 0, "users": [], "asn": "",
                        "action": "remove", "reason": f"Now excluded by {why}; removing the app-owned entry",
                        "_ids": [e[".id"] for e in entries]}
        elif len(entries) > 1:
            ops_budget_rows.append({"ip": str(ipaddress.IPv4Address(ip)), "_int": ip, "subscribers": 0, "users": [], "asn": "",
                                    "action": "remove", "reason": f"Duplicate app-owned entry ({len(entries) - 1} extra)",
                                    "_ids": [e[".id"] for e in entries[1:]]})

    ordered = sorted(list(rows.values()), key=lambda r: (ACTION_ORDER[r["action"]], r["_int"])) + ops_budget_rows

    # ---- managed-entry limit applies to additions
    removing = sum(len(r["_ids"]) for r in ordered if r["action"] == "remove")
    room = s["max_managed_entries"] - (owned_total - removing)
    for r in ordered:
        if r["action"] == "add":
            if room <= 0:
                r["action"] = "review"
                r["reason"] = (f'Managed entry limit ({s["max_managed_entries"]:,}) reached; raise it or wait '
                               "for older entries to expire")
            else:
                room -= 1

    # ---- write budget: removes first, then adds, then refreshes (soonest-expiring first)
    writers = [r for r in ordered if r["action"] in ("remove", "add", "refresh")]
    writers.sort(key=lambda r: (ACTION_ORDER[r["action"]], r.get("remaining") if r["action"] == "refresh" and r.get("remaining") is not None else 0, r["_int"]))
    budget = s["writes_per_run"]
    used, full = 0, False
    for r in writers:
        cost = len(r["_ids"]) if r["action"] == "remove" else 1
        if full or (used + cost > budget and used > 0):
            full = True  # keep strict priority order: once the budget is spent everything after waits
            r["deferred"] = True
            r["reason"] += " (deferred to the next run: writes-per-run limit)"
        else:
            used += cost
    for r in ordered:
        r.setdefault("deferred", False)

    counts = {k: 0 for k in ACTION_ORDER}
    for r in ordered:
        counts[r["action"]] += 1
    final = sorted(ordered, key=lambda r: (ACTION_ORDER[r["action"]], r["_int"]))
    return {
        "rows": final, "counts": counts, "warnings": warnings,
        "to_write": sum(1 for r in final if r["action"] in ("add", "refresh", "remove") and not r["deferred"]),
        "deferred": sum(1 for r in final if r["deferred"]),
        "scope": {"subscribers_in_scope": len(subs_in_scope), "active_subscribers": len(subs_all),
                  "address_count": scope.size(), "skipped_non_public": skipped_public, "skipped_subscriber": skipped_sub},
        "list": {"name": s["destination_list"], "entries": len(state["dest_entries"]), "owned": owned_total},
        "observation": {"age_seconds": round(age, 1), "at": obs["at"]},
    }


def public_plan(plan: dict, row_limit: int = 1000) -> dict:
    """Strip internals and cap the rows sent to the browser."""
    rows = [{k: v for k, v in r.items() if not k.startswith("_")} for r in plan["rows"][:row_limit]]
    out = {k: v for k, v in plan.items() if k != "rows"}
    out["rows"] = rows
    out["row_count"] = len(plan["rows"])
    out["truncated"] = len(plan["rows"]) > row_limit
    return out


# =============================================================== service

class RoutingService:
    """Orchestrates preview / apply / rollback / auto-sync. All collaborators are injected so the
    whole thing runs against a mock RouterOS in tests."""

    def __init__(self, *, db_path_fn, monitor, config_fn, gateway_factory=default_gateway_factory,
                 writes_enabled_fn=lambda: False, monitor_enabled_fn=lambda: True,
                 lock_path_fn=None, stale_after=STALE_AFTER):
        self.db_path_fn = db_path_fn
        self.monitor = monitor
        self.config_fn = config_fn
        self.gateway_factory = gateway_factory
        self.writes_enabled = writes_enabled_fn
        self.monitor_enabled = monitor_enabled_fn
        self.lock_path_fn = lock_path_fn
        self.stale_after = stale_after
        self.mutex = threading.Lock()
        self.status_lock = threading.Lock()
        self.last_run: dict | None = None
        self.pause: dict | None = None
        self.running = False
        self.next_auto_at: float | None = None

    # -- db
    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path_fn(), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def settings(self) -> dict:
        conn = self._conn()
        try:
            init_tables(conn)
            return load_settings(conn)
        finally:
            conn.close()

    def save(self, body: dict, actor: str) -> dict:
        """Validate and store settings. Never writes to the router. A saved mode of 'auto' still
        needs ENABLE_ROUTER_WRITES=1 on the server before anything is written."""
        clean = validate_settings(body)          # raises ValueError
        conn = self._conn()
        try:
            init_tables(conn)
            old = load_settings(conn)
            save_settings(conn, clean)
            if clean["destination_list"]:
                remember_list(conn, clean["destination_list"])
            changed = [k for k in clean if k != "version" and clean.get(k) != old.get(k)]
            if changed:
                note = "changed: " + ", ".join(changed)
                if old["destination_list"] != clean["destination_list"]:
                    note += f" (list {old['destination_list'] or '-'} -> {clean['destination_list'] or '-'}; " \
                            "old app-owned entries expire by timeout or can be rolled back)"
                audit(conn, actor=actor, mode=clean["mode"], list_name=clean["destination_list"],
                      action="settings", result="ok", reason=note)
        finally:
            conn.close()
        self.next_auto_at = None
        self.pause = None
        return clean

    def audit_rows(self, limit=100, offset=0, q="") -> list[dict]:
        conn = self._conn()
        try:
            init_tables(conn)
            return list_audit(conn, limit, offset, q)
        finally:
            conn.close()

    def pools(self) -> list[dict]:
        with self.gateway_factory(self.config_fn()) as gw:
            return [{"name": p.get("name"), "ranges": p.get("ranges"), "next_pool": p.get("next-pool") or "none"}
                    for p in gw.pools()]

    def mangle(self) -> list[dict]:
        with self.gateway_factory(self.config_fn()) as gw:
            return fetch_mangle(gw)

    # -- single-writer guard (thread + process)
    @contextmanager
    def exclusive(self):
        if not self.mutex.acquire(blocking=False):
            raise RoutingError("busy", "Another routing run is already in progress. Try again in a moment.")
        handle = None
        try:
            if self.lock_path_fn:
                try:
                    import fcntl
                except ImportError:  # Windows: single-process deployments only
                    fcntl = None
                if fcntl:
                    handle = open(self.lock_path_fn(), "a")
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        raise RoutingError("busy", "Another application process is running a routing sync.") from None
            with self.status_lock:
                self.running = True
            yield
        finally:
            with self.status_lock:
                self.running = False
            if handle:
                handle.close()
            self.mutex.release()

    # -- observation
    def observe(self) -> tuple[dict, float]:
        if not self.monitor_enabled():
            raise RoutingError("monitor_disabled", "Destination monitoring is off. Set ENABLE_DESTINATION_MONITOR=1 "
                               "in .env and restart; the Routing Manager reuses that collector.")
        from router_client import RouterError
        try:
            self.monitor.read(self.config_fn())
        except RouterError as exc:
            code = "router_permission" if getattr(exc, "kind", "") == "permission" else "router_offline"
            raise RoutingError(code, str(exc)) from None
        obs = self.monitor.observation
        if not obs:
            raise RoutingError("no_observation", "No router observation yet. Wait for the next sample.")
        age = time.monotonic() - obs["monotonic"]
        if age > self.stale_after:
            raise RoutingError("stale_observation", f"The latest router observation is {int(age)} s old "
                               f"(limit {self.stale_after} s), so nothing is changed.")
        return obs, age

    def _build(self, gw, s):
        obs, age = self.observe()
        state = gather_state(gw, s)
        resolver = self.monitor.asn_resolver()
        plan = build_plan(s, obs, state, resolver, age=age)
        if any(r["type"] == "asn" for r in state["rules"]) and resolver is None:
            plan["warnings"].append("An ASN exclusion is active but no ASN database is configured (ASN_MMDB / ASN_CSV): "
                                    "every candidate is marked Review and will not be written.")
        return plan

    def _blocked(self, exc: RoutingError, s: dict) -> dict:
        return {"blocked": {"code": exc.code, "message": exc.message}, "rows": [], "row_count": 0, "truncated": False,
                "counts": {k: 0 for k in ACTION_ORDER}, "warnings": [], "to_write": 0, "deferred": 0,
                "list": {"name": s["destination_list"], "entries": 0, "owned": 0}, "scope": {}, "observation": None}

    # -- preview (never writes)
    def preview(self) -> dict:
        s = self.settings()
        try:
            with self.gateway_factory(self.config_fn()) as gw:
                plan = self._build(gw, s)
        except RoutingError as exc:
            return self._blocked(exc, s)
        except Exception as exc:  # RouterConfigError etc.
            return self._blocked(RoutingError("router_offline", str(exc)), s)
        out = public_plan(plan)
        out["blocked"] = None
        return out

    # -- apply
    def apply(self, actor: str, trigger: str = "manual") -> dict:
        s = self.settings()
        run_id = f"{int(time.time())}-{os.urandom(3).hex()}"
        started = now_iso()
        result = {"run_id": run_id, "trigger": trigger, "actor": actor, "started": started, "finished": None,
                  "paused": None, "counts": {"added": 0, "refreshed": 0, "removed": 0, "failed": 0, "skipped": 0, "deferred": 0},
                  "rows": []}
        conn = self._conn()
        try:
            init_tables(conn)

            def log_op(ip, action, res, reason=""):
                audit(conn, actor=actor, mode=trigger, list_name=s["destination_list"], ip=ip, action=action,
                      result=res, reason=reason, run_id=run_id)
                if len(result["rows"]) < 200:
                    result["rows"].append({"ip": ip, "action": action, "result": res, "reason": reason})

            try:
                if not self.writes_enabled():
                    raise RoutingError("writes_disabled", "Router writes are switched off on the server "
                                       "(ENABLE_ROUTER_WRITES=0). Preview still works.")
                with self.exclusive():
                    with self.gateway_factory(self.config_fn()) as gw:
                        plan = self._build(gw, s)
                        self._execute(gw, s, plan, result, log_op, conn)
            except RoutingError as exc:
                result["paused"] = {"code": exc.code, "message": exc.message}
                self._note_pause(conn, actor, trigger, s, exc, run_id)
            except Exception as exc:
                log.exception("Routing run failed")
                result["paused"] = {"code": "router_offline", "message": str(exc) or type(exc).__name__}
                self._note_pause(conn, actor, trigger, s, RoutingError("router_offline", str(exc)), run_id)
            else:
                self.pause = None
            result["finished"] = now_iso()
            c = result["counts"]
            if trigger == "manual" or any(c[k] for k in ("added", "refreshed", "removed", "failed")):
                audit(conn, actor=actor, mode=trigger, list_name=s["destination_list"], action="run",
                      result="paused" if result["paused"] else ("failed" if c["failed"] else "ok"),
                      reason=("; ".join(f"{k}={v}" for k, v in c.items() if v) or "no changes") +
                             (f" — {result['paused']['message']}" if result["paused"] else ""), run_id=run_id)
            prune_audit(conn)
        finally:
            conn.close()
        self.last_run = {k: result[k] for k in ("run_id", "trigger", "actor", "started", "finished", "paused", "counts")}
        return result

    def _note_pause(self, conn, actor, mode, s, exc: RoutingError, run_id):
        if exc.code in ("busy", "writes_disabled"):  # a refused request, not a sync problem
            return
        changed = not self.pause or self.pause.get("code") != exc.code
        self.pause = {"code": exc.code, "message": exc.message, "since": now_iso()}
        if changed and exc.code not in ("busy",):
            audit(conn, actor=actor, mode=mode, list_name=s["destination_list"], action="pause", result="paused",
                  reason=f"{exc.code}: {exc.message}", run_id=run_id)

    def _execute(self, gw, s, plan, result, log_op, conn):
        timeout = format_ros_duration(s["entry_timeout_seconds"])
        name = s["destination_list"]
        counts = result["counts"]
        failures = 0
        wrote_any = False
        for row in plan["rows"]:
            action = row["action"]
            if action not in ("add", "refresh", "remove"):
                continue
            if row["deferred"]:
                counts["deferred"] += 1
                continue
            try:
                if action == "add":
                    gw.add_entry(name, row["ip"], timeout, OWNER_COMMENT)
                    counts["added"] += 1
                    wrote_any = True
                    log_op(row["ip"], "add", "ok", f"{row['subscribers']} subscriber(s)")
                elif action == "refresh":
                    gw.set_timeout(row["_ids"][0], timeout)
                    counts["refreshed"] += 1
                    log_op(row["ip"], "refresh", "ok", "timeout extended")
                else:
                    for entry_id in row["_ids"]:
                        gw.remove_entry(entry_id)
                    counts["removed"] += len(row["_ids"])
                    log_op(row["ip"], "remove", "ok", row["reason"])
                failures = 0
            except RoutingError as exc:
                if exc.code == "router_permission":
                    log_op(row["ip"], action, "failed", exc.message)
                    counts["failed"] += 1
                    raise
                text = exc.message.lower()
                if action == "add" and "already have such entry" in text:
                    counts["skipped"] += 1
                    log_op(row["ip"], action, "skipped", "already present on the router")
                elif action != "add" and "no such item" in text:
                    counts["skipped"] += 1
                    log_op(row["ip"], action, "skipped", "entry no longer exists")
                else:
                    failures += 1
                    counts["failed"] += 1
                    log_op(row["ip"], action, "failed", exc.message)
            except Exception as exc:  # connection dropped mid-run: stop, next run re-reads the list
                counts["failed"] += 1
                log_op(row["ip"], action, "failed", str(exc) or type(exc).__name__)
                raise RoutingError("router_offline", f"Router connection lost during the run: {exc}") from None
            if failures >= 5:
                raise RoutingError("too_many_failures", "Five router writes failed in a row; the run was stopped. "
                                   "Already-written entries are kept and will not be duplicated on retry.")
        if wrote_any:
            remember_list(conn, name)

    # -- rollback (owned entries only, any list name)
    def rollback(self, list_name: str, actor: str) -> dict:
        list_name = _check_name((list_name or "").strip(), "List name")
        run_id = f"{int(time.time())}-{os.urandom(3).hex()}"
        result = {"run_id": run_id, "list": list_name, "removed": 0, "failed": 0, "kept_foreign": 0, "paused": None}
        if not self.writes_enabled():
            raise RoutingError("writes_disabled", "Router writes are switched off on the server (ENABLE_ROUTER_WRITES=0).")
        conn = self._conn()
        try:
            init_tables(conn)
            with self.exclusive():
                with self.gateway_factory(self.config_fn()) as gw:
                    entries = gw.address_entries(list_name)
                    mine = [e for e in entries if str(e.get("comment") or "").startswith(OWNER_PREFIX)]
                    result["kept_foreign"] = len(entries) - len(mine)
                    for e in mine[:5000]:
                        try:
                            gw.remove_entry(e[".id"])
                            result["removed"] += 1
                            audit(conn, actor=actor, mode="rollback", list_name=list_name, ip=str(e.get("address") or ""),
                                  action="remove", result="ok", reason="rollback of app-owned entry", run_id=run_id)
                        except RoutingError as exc:
                            if exc.code == "router_permission":
                                raise
                            result["failed"] += 1
                            audit(conn, actor=actor, mode="rollback", list_name=list_name, ip=str(e.get("address") or ""),
                                  action="remove", result="failed", reason=exc.message, run_id=run_id)
            audit(conn, actor=actor, mode="rollback", list_name=list_name, action="run", result="ok" if not result["failed"] else "failed",
                  reason=f"removed={result['removed']} failed={result['failed']} foreign_kept={result['kept_foreign']}", run_id=run_id)
        finally:
            conn.close()
        return result

    # -- status
    def status(self) -> dict:
        s = self.settings()
        obs = self.monitor.observation
        age = None if not obs else round(time.monotonic() - obs["monotonic"], 1)
        writes = bool(self.writes_enabled())
        conn = self._conn()
        try:
            init_tables(conn)
            known = load_state(conn)["known_lists"]
        finally:
            conn.close()
        if s["destination_list"] and s["destination_list"] not in known:
            known = [s["destination_list"]] + known
        if not writes:
            state = "writes_off"
        elif s["mode"] != "auto":
            state = "preview_mode"
        elif self.pause:
            state = "paused"
        elif self.running:
            state = "running"
        else:
            state = "auto"
        return {"state": state, "writes_enabled": writes, "monitor_enabled": bool(self.monitor_enabled()),
                "mode": s["mode"], "destination_list": s["destination_list"], "observation_age": age,
                "pause": self.pause, "last_run": self.last_run, "running": self.running, "known_lists": known,
                "owner_comment": OWNER_COMMENT, "stale_after": self.stale_after}


# =============================================================== auto sync

class AutoSync:
    """Background loop: when mode=auto and writes are enabled, run apply() every interval.
    It drives the SAME collector the Destination Traffic page uses (no extra polling), and
    apply() holds the single-writer lock, so manual and automatic runs can never overlap."""

    def __init__(self, service: RoutingService, actor: str = "auto-sync"):
        self.service = service
        self.actor = actor
        self.thread: threading.Thread | None = None
        self.stop_flag = threading.Event()

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="routing-auto-sync")
        self.thread.start()
        log.info("Routing auto-sync thread started (acts only when mode=auto and ENABLE_ROUTER_WRITES=1)")

    def stop(self):
        self.stop_flag.set()
        if self.thread:
            self.thread.join(timeout=5)

    def tick(self) -> dict | None:
        """One scheduling decision; returns the run result or None when idle. (Test hook.)"""
        svc = self.service
        try:
            s = svc.settings()
        except Exception:
            log.exception("Routing auto-sync could not read settings")
            return None
        if s["mode"] != "auto" or not svc.writes_enabled() or not s["destination_list"]:
            svc.next_auto_at = None
            return None
        now = time.monotonic()
        if svc.next_auto_at is not None and now < svc.next_auto_at:
            return None
        svc.next_auto_at = now + s["sync_interval_seconds"]
        try:
            return svc.apply(self.actor, trigger="auto")
        except RoutingError as exc:  # e.g. writes switched off between checks
            svc.pause = {"code": exc.code, "message": exc.message, "since": now_iso()}
        except Exception:
            log.exception("Routing auto-sync run crashed")
        return None

    def _loop(self):
        while not self.stop_flag.is_set():
            try:
                self.tick()
            except Exception:
                log.exception("Routing auto-sync loop error")
            self.stop_flag.wait(2.0)


# =============================================================== mangle (read-only)

def fetch_mangle(gw) -> list[dict]:
    rows = []
    for r in gw.mangle_rules():
        def g(k):
            v = r.get(k)
            return None if v in (None, "") else str(v)
        rows.append({
            "id": g(".id"), "chain": g("chain"), "action": g("action"),
            "src_address": g("src-address"), "dst_address": g("dst-address"),
            "src_list": g("src-address-list"), "dst_list": g("dst-address-list"),
            "in_interface": g("in-interface") or g("in-interface-list"),
            "connection_mark": g("connection-mark"), "new_connection_mark": g("new-connection-mark"),
            "routing_mark": g("routing-mark"), "new_routing_mark": g("new-routing-mark"),
            "passthrough": g("passthrough"), "state": g("connection-state"), "comment": g("comment"),
            "disabled": _truthy(r.get("disabled")), "invalid": _truthy(r.get("invalid")),
            "dynamic": _truthy(r.get("dynamic")),
            "bytes": int(r.get("bytes") or 0) if str(r.get("bytes") or "0").isdigit() else 0,
            "packets": int(r.get("packets") or 0) if str(r.get("packets") or "0").isdigit() else 0,
        })
    return rows
