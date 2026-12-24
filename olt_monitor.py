"""OLT monitoring over SNMP (V-SOL EPON family), read-only and low-load.

Load/log discipline (the whole point):
- One bulk walk per table with all needed columns in a single GETBULK
  request series — never one request per ONU.
- Poll every OLT_POLL_SECONDS (default 180 s, minimum 60 s). The UI only
  ever reads the cached snapshot from SQLite; opening the page costs the
  OLT nothing.
- Logs only on error / recovery, never per poll.
- History is one small row per poll, pruned after 30 days.

OID map: V-SOL/Syrotech EPON (V1600D family, enterprise 37950.1.1.5),
from the vendor MIB. If a firmware reports different status codes, run
olt_probe.py on the server and adjust STATUS_ONLINE_CODES below.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from snmp_client import SnmpClient, SnmpError

log = logging.getLogger(__name__)

B = "1.3.6.1.4.1.37950.1.1.5"  # V-SOL EPON (v1600d)

# System scalars
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_CPU = f"{B}.10.12.3.0"
OID_MEM = f"{B}.10.12.4.0"
OID_OLT_NAME = f"{B}.10.12.5.1.0"
OID_OLT_TEMP = f"{B}.10.12.5.9.0"

# ONU auth table (all configured ONUs): pon, onu, lineStatus, mac, type,
# description, status, deregReason, distance, lastReg, lastDereg, alive
AUTH = f"{B}.12.1.25.1"
AUTH_COLS = {
    "pon": f"{AUTH}.1", "onu": f"{AUTH}.2", "line_status": f"{AUTH}.4",
    "mac": f"{AUTH}.5", "type": f"{AUTH}.6", "description": f"{AUTH}.9",
    "status": f"{AUTH}.14", "dereg_reason": f"{AUTH}.15",
    "distance": f"{AUTH}.17", "last_reg": f"{AUTH}.18",
    "last_dereg": f"{AUTH}.19", "alive": f"{AUTH}.20",
}
# ONU optical diagnostics (reported by the ONU itself)
OPM = f"{B}.12.2.1.8.1"
OPM_COLS = {
    "pon": f"{OPM}.1", "onu": f"{OPM}.2", "temp": f"{OPM}.3",
    "volt": f"{OPM}.4", "bias": f"{OPM}.5", "tx_power": f"{OPM}.6",
    "rx_power": f"{OPM}.7",
}
# Power the OLT receives from each ONU (upstream) — "OLT RX"
OLT_RX = f"{B}.12.1.28.1"
OLT_RX_COLS = {"onu_id": f"{OLT_RX}.1", "mac": f"{OLT_RX}.2", "power": f"{OLT_RX}.3"}
# PON module DDM
PON_DDM = f"{B}.10.13.1.1"
PON_DDM_COLS = {"pon": f"{PON_DDM}.1", "temp": f"{PON_DDM}.2", "volt": f"{PON_DDM}.3",
                "bias": f"{PON_DDM}.4", "tx_power": f"{PON_DDM}.5"}
# Uplink link state + 64-bit byte counters + optical (SFP) diagnostics
UP_LINK = f"{B}.10.1.1.3.1"
UP_LINK_COLS = {"port": f"{UP_LINK}.1", "link": f"{UP_LINK}.2", "speed": f"{UP_LINK}.3"}
UP_BYTES = f"{B}.10.1.1.2.1"
UP_BYTES_COLS = {"port": f"{UP_BYTES}.1", "down_bytes": f"{UP_BYTES}.36",
                 "up_bytes": f"{UP_BYTES}.37"}
UP_OPT = f"{B}.10.1.1.5.1"
UP_OPT_COLS = {"port": f"{UP_OPT}.1", "temp": f"{UP_OPT}.2", "volt": f"{UP_OPT}.3",
               "bias": f"{UP_OPT}.4", "tx_power": f"{UP_OPT}.5", "rx_power": f"{UP_OPT}.6"}

# lineStatus/status codes that mean "ONU online" on this firmware family.
# Verified/adjusted via olt_probe.py output if a unit disagrees.
STATUS_ONLINE_CODES = {1, 3}
DEREG_REASONS = {1: "power-off (dying gasp)", 2: "LOS / fiber cut",
                 3: "deregistered", 4: "LOID auth fail"}

LOW_RX_DBM = -25.0     # warning threshold
CRITICAL_RX_DBM = -28.0
HISTORY_KEEP_DAYS = 30


def poll_interval() -> int:
    try:
        return max(60, int(os.environ.get("OLT_POLL_SECONDS") or 180))
    except ValueError:
        return 180


# --------------------------------------------------------------------------- value parsing
def as_text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", "replace").strip("\x00").strip()
        return text or None
    return str(value)


def as_mac(value) -> str | None:
    if isinstance(value, bytes) and len(value) == 6:
        return ":".join(f"{b:02x}" for b in value)
    text = as_text(value)
    if not text:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", text)
    if len(cleaned) == 12:
        return ":".join(cleaned[i:i + 2].lower() for i in range(0, 12, 2))
    return text.lower()


_NUM = re.compile(r"-?\d+(?:\.\d+)?")
_DBM = re.compile(r"\(\s*(-?\d+(?:\.\d+)?)\s*dBm\s*\)", re.IGNORECASE)


def as_dbm(value) -> float | None:
    """'0.03 mW (-14.61 dBm)' -> -14.61 ; '6.56 dbm' -> 6.56 ; '-24.95' -> -24.95"""
    text = as_text(value)
    if not text:
        return None
    m = _DBM.search(text)
    if m:
        return float(m.group(1))
    m = _NUM.search(text)
    if not m:
        return None
    num = float(m.group(0))
    # bare mW without dBm in brackets is not a dBm value; ignore tiny positives
    if "mw" in text.lower() and "dbm" not in text.lower():
        return None
    return num


def as_float(value) -> float | None:
    text = as_text(value)
    if not text:
        return None
    m = _NUM.search(text)
    return float(m.group(0)) if m else None


def as_int(value) -> int | None:
    if isinstance(value, int):
        return value
    f = as_float(value)
    return int(f) if f is not None else None


def _nonzero_dbm(value) -> float | None:
    v = as_dbm(value)
    return v if v else None


def _nonzero_float(value) -> float | None:
    v = as_float(value)
    return v if v else None


def rx_grade(rx: float | None) -> str:
    if rx is None:
        return "unknown"
    if rx >= -20:
        return "best"
    if rx >= LOW_RX_DBM:
        return "good"
    if rx >= CRITICAL_RX_DBM:
        return "low"
    return "critical"


# --------------------------------------------------------------------------- polling
def poll_olt(host: str, community: str, port: int = 161) -> dict:
    """One gentle poll: a handful of bulk walks, read-only."""
    started = time.monotonic()
    with SnmpClient(host, community, port=port, timeout=3.0, retries=1) as snmp:
        scalars = snmp.get([OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME,
                            OID_CPU, OID_MEM, OID_OLT_NAME, OID_OLT_TEMP])
        if scalars.get(OID_SYS_DESCR) is None and scalars.get(OID_SYS_NAME) is None:
            raise SnmpError("OLT did not answer SNMP (check IP/community)")

        walk_errors: list[str] = []

        def walk(name: str, cols: dict[str, str]) -> list[dict]:
            # One table failing must not blank the whole card: keep whatever
            # answered and report the rest as a warning.
            keys = list(cols)
            try:
                rows = snmp.walk_columns([cols[k] for k in keys], max_repetitions=25)
            except SnmpError as exc:
                walk_errors.append(f"{name}: {exc}")
                return []
            return [{k: row.get(cols[k]) for k in keys} | {"_index": row.get("_index")}
                    for row in rows]

        auth_rows = walk("ONU list", AUTH_COLS)
        opm_rows = walk("ONU optical", OPM_COLS)
        olt_rx_rows = walk("OLT RX", OLT_RX_COLS)
        pon_rows = walk("PON module", PON_DDM_COLS)
        up_link_rows = walk("uplink link", UP_LINK_COLS)
        up_bytes_rows = walk("uplink bytes", UP_BYTES_COLS)
        up_opt_rows = walk("uplink optical", UP_OPT_COLS)

    opm_by_key = {}
    for r in opm_rows:
        pon, onu = as_int(r["pon"]), as_int(r["onu"])
        if pon is not None and onu is not None:
            opm_by_key[(pon, onu)] = r
    olt_rx_by_mac = {}
    for r in olt_rx_rows:
        mac = as_mac(r["mac"])
        if mac:
            olt_rx_by_mac[mac] = as_dbm(r["power"])

    onus = []
    for r in auth_rows:
        pon, onu = as_int(r["pon"]), as_int(r["onu"])
        if pon is None or onu is None:
            continue
        mac = as_mac(r["mac"])
        line_status = as_int(r["line_status"])
        status = as_int(r["status"])
        online = line_status in STATUS_ONLINE_CODES or status in STATUS_ONLINE_CODES
        opm = opm_by_key.get((pon, onu), {})
        rx = as_dbm(opm.get("rx_power")) if online else None
        onus.append({
            "pon": pon, "onu": onu, "mac": mac,
            "type": as_text(r["type"]), "description": as_text(r["description"]),
            "online": online, "line_status": line_status, "status_code": status,
            "dereg_reason": DEREG_REASONS.get(as_int(r["dereg_reason"])),
            "distance_m": as_int(r["distance"]),
            "last_reg": as_text(r["last_reg"]), "last_dereg": as_text(r["last_dereg"]),
            "alive": as_text(r["alive"]),
            "rx_dbm": rx, "tx_dbm": as_dbm(opm.get("tx_power")) if online else None,
            "olt_rx_dbm": olt_rx_by_mac.get(mac) if online else None,
            "temp_c": as_float(opm.get("temp")) if online else None,
            "volt": as_float(opm.get("volt")) if online else None,
            "grade": rx_grade(rx) if online else "offline",
        })
    onus.sort(key=lambda o: (o["pon"], o["onu"]))

    pons: dict[int, dict] = {}
    for o in onus:
        p = pons.setdefault(o["pon"], {"pon": o["pon"], "total": 0, "online": 0,
                                       "offline": 0, "low_rx": 0, "tx_dbm": None,
                                       "temp_c": None})
        p["total"] += 1
        p["online" if o["online"] else "offline"] += 1
        if o["online"] and o["grade"] in ("low", "critical"):
            p["low_rx"] += 1
    for r in pon_rows:
        pon = as_int(r["pon"])
        if pon is None:
            continue
        p = pons.setdefault(pon, {"pon": pon, "total": 0, "online": 0,
                                  "offline": 0, "low_rx": 0})
        p["tx_dbm"] = as_dbm(r["tx_power"])
        p["temp_c"] = as_float(r["temp"])
        p["volt"] = as_float(r["volt"])
        p["bias_ma"] = as_float(r["bias"])

    bytes_by_port = {as_int(r["port"]): r for r in up_bytes_rows}
    opt_by_port = {as_int(r["port"]): r for r in up_opt_rows}
    uplinks = []
    for r in up_link_rows:
        port_no = as_int(r["port"])
        if port_no is None:
            continue
        b = bytes_by_port.get(port_no, {})
        opt = opt_by_port.get(port_no, {})
        uplinks.append({
            "port": port_no, "name": f"GE{port_no}",
            "link_up": as_int(r["link"]) == 1,
            "speed": as_text(r["speed"]),
            "down_bytes": as_int(b.get("down_bytes")),
            "up_bytes": as_int(b.get("up_bytes")),
            "tx_dbm": _nonzero_dbm(opt.get("tx_power")),
            "rx_dbm": _nonzero_dbm(opt.get("rx_power")),
            "temp_c": _nonzero_float(opt.get("temp")),
        })

    counts = {"total": len(onus),
              "online": sum(1 for o in onus if o["online"]),
              "offline": sum(1 for o in onus if not o["online"]),
              "best": sum(1 for o in onus if o["grade"] == "best"),
              "good": sum(1 for o in onus if o["grade"] == "good"),
              "low": sum(1 for o in onus if o["grade"] in ("low", "critical")),
              "unknown_rx": sum(1 for o in onus if o["grade"] == "unknown")}
    # Possible fiber cut: a PON where most ONUs dropped together.
    fiber_cuts = [p["pon"] for p in pons.values()
                  if p["total"] >= 4 and p["offline"] >= max(4, p["total"] * 0.6)]

    uptime_ticks = as_int(scalars.get(OID_SYS_UPTIME))
    return {
        "sys_descr": as_text(scalars.get(OID_SYS_DESCR)),
        "sys_name": as_text(scalars.get(OID_OLT_NAME)) or as_text(scalars.get(OID_SYS_NAME)),
        "uptime_s": uptime_ticks // 100 if uptime_ticks else None,
        "cpu_pct": as_int(scalars.get(OID_CPU)),
        "mem_pct": as_int(scalars.get(OID_MEM)),
        "temp_c": as_float(scalars.get(OID_OLT_TEMP)),
        "counts": counts,
        "pons": [pons[k] for k in sorted(pons)],
        "uplinks": uplinks,
        "onus": onus,
        "possible_fiber_cuts": fiber_cuts,
        "walk_errors": walk_errors,
        "polled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "poll_ms": int((time.monotonic() - started) * 1000),
    }


# --------------------------------------------------------------------------- storage + poller
SCHEMA = """
CREATE TABLE IF NOT EXISTS olts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    community TEXT NOT NULL DEFAULT 'public',
    port INTEGER NOT NULL DEFAULT 161,
    enabled INTEGER NOT NULL DEFAULT 1,
    snapshot_json TEXT,
    last_poll_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS olt_history (
    olt_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    total INTEGER, online INTEGER, offline INTEGER, low_rx INTEGER,
    cpu_pct INTEGER, mem_pct INTEGER, temp_c REAL
);
CREATE INDEX IF NOT EXISTS idx_olt_history ON olt_history (olt_id, ts);
"""


class OltStore:
    def __init__(self, db_path_fn):
        self.db_path_fn = db_path_fn
        self.lock = threading.Lock()
        self._last_manual: dict[int, float] = {}
        self._poll_locks: dict[int, threading.Lock] = {}
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        path = Path(self.db_path_fn())
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    # -- CRUD (community never leaves the server in API responses)
    def list_olts(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM olts ORDER BY id").fetchall()
        return [self._public(dict(r)) for r in rows]

    @staticmethod
    def _public(row: dict) -> dict:
        snap = json.loads(row["snapshot_json"]) if row.get("snapshot_json") else None
        summary = None
        if snap:
            summary = {k: snap.get(k) for k in
                       ("sys_descr", "sys_name", "uptime_s", "cpu_pct", "mem_pct",
                        "temp_c", "counts", "pons", "uplinks", "possible_fiber_cuts",
                        "walk_errors", "polled_at", "poll_ms")}
        return {"id": row["id"], "name": row["name"], "host": row["host"],
                "port": row["port"], "enabled": bool(row["enabled"]),
                "last_poll_at": row["last_poll_at"], "last_error": row["last_error"],
                "summary": summary}

    def add_olt(self, name: str, host: str, community: str, port: int = 161) -> dict:
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO olts (name, host, community, port, created_at) VALUES (?,?,?,?,?)",
                (name, host, community or "public", port,
                 datetime.now(timezone.utc).isoformat(timespec="seconds")))
            olt_id = cur.lastrowid
        return {"id": olt_id}

    def delete_olt(self, olt_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM olts WHERE id=?", (olt_id,))
            conn.execute("DELETE FROM olt_history WHERE olt_id=?", (olt_id,))

    def get_onus(self, olt_id: int) -> list[dict] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT snapshot_json FROM olts WHERE id=?",
                               (olt_id,)).fetchone()
        if row is None:
            return None
        if not row["snapshot_json"]:
            return []
        return json.loads(row["snapshot_json"]).get("onus", [])

    def history(self, olt_id: int, hours: int = 24) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT ts,total,online,offline,low_rx,cpu_pct,mem_pct,temp_c "
                "FROM olt_history WHERE olt_id=? AND ts >= datetime('now', ?) ORDER BY ts",
                (olt_id, f"-{int(hours)} hours")).fetchall()
        return [dict(r) for r in rows]

    # -- polling
    def poll_one(self, olt_id: int, manual: bool = False) -> dict:
        """Poll one OLT, never two polls of the same OLT at once.

        The background poller and a manual "Poll now" can otherwise overlap
        and double the SNMP load on a weak OLT agent. A second caller just
        skips: the running poll refreshes the same cached snapshot."""
        with self.lock:
            poll_lock = self._poll_locks.setdefault(olt_id, threading.Lock())
        if not poll_lock.acquire(blocking=False):
            return {"ok": True, "skipped": "already_polling"}
        try:
            return self._poll_one(olt_id, manual=manual)
        finally:
            poll_lock.release()

    def _poll_one(self, olt_id: int, manual: bool = False) -> dict:
        """Poll one OLT and cache the snapshot. Manual polls are rate-limited
        so refreshing the page can never hammer the OLT."""
        if manual:
            now = time.monotonic()
            if now - self._last_manual.get(olt_id, 0) < 60:
                return {"ok": True, "skipped": "rate_limited"}
            self._last_manual[olt_id] = now
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM olts WHERE id=?", (olt_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "OLT not found"}
        try:
            snap = poll_olt(row["host"], row["community"], row["port"])
        except SnmpError as exc:
            with self._conn() as conn:
                conn.execute("UPDATE olts SET last_error=? WHERE id=?",
                             (str(exc), olt_id))
            if row["last_error"] != str(exc):
                log.warning("OLT %s (%s) poll failed: %s", row["name"], row["host"], exc)
            return {"ok": False, "error": str(exc)}
        counts = snap["counts"]
        with self._conn() as conn:
            conn.execute(
                "UPDATE olts SET snapshot_json=?, last_poll_at=?, last_error=NULL WHERE id=?",
                (json.dumps(snap), snap["polled_at"], olt_id))
            conn.execute(
                "INSERT INTO olt_history (olt_id,ts,total,online,offline,low_rx,"
                "cpu_pct,mem_pct,temp_c) VALUES (?,?,?,?,?,?,?,?,?)",
                (olt_id, snap["polled_at"], counts["total"], counts["online"],
                 counts["offline"], counts["low"], snap["cpu_pct"], snap["mem_pct"],
                 snap["temp_c"]))
            conn.execute("DELETE FROM olt_history WHERE ts < datetime('now', ?)",
                         (f"-{HISTORY_KEEP_DAYS} days",))
        if row["last_error"]:
            log.info("OLT %s (%s) polling recovered", row["name"], row["host"])
        return {"ok": True, "counts": counts, "poll_ms": snap["poll_ms"]}

    def poll_due(self) -> None:
        with self._conn() as conn:
            ids = [r["id"] for r in conn.execute(
                "SELECT id FROM olts WHERE enabled=1").fetchall()]
        for olt_id in ids:
            self.poll_one(olt_id)


class OltPollerThread:
    """Background poller: one gentle poll per interval, silent otherwise."""

    def __init__(self, store: OltStore):
        self.store = store
        self.running = False
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True,
                                       name="olt-poller")
        self.thread.start()

    def _run(self) -> None:
        # First poll shortly after boot so the page has data, then settle
        # into the configured interval.
        delay = 5
        while self.running:
            for _ in range(delay * 10):
                if not self.running:
                    return
                time.sleep(0.1)
            try:
                self.store.poll_due()
            except Exception:
                log.exception("OLT poller error")
            delay = poll_interval()
