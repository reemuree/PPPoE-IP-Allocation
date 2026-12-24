import sqlite3
import time

import pytest

import looking_glass as lg
from pppoe_monitor import PPPoEMonitor


def test_parse_hops_dedupes_rounds_and_hidden():
    rows = [
        {"ttl": "1", "address": "103.0.0.1", "avg": "2ms", "loss": "0"},
        {"ttl": "2", "address": "", "loss": "100"},
        {"ttl": "3", "address": "142.250.0.1", "avg": "24ms", "loss": "0"},
        # second round updates the same hops
        {"ttl": "1", "address": "103.0.0.1", "avg": "3ms", "loss": "0"},
        {"ttl": "2", "address": "", "loss": "100"},
        {"ttl": "3", "address": "142.250.0.1", "avg": "25ms", "loss": "0"},
    ]
    hops = lg.parse_hops(rows)
    assert [h["ttl"] for h in hops] == [1, 2, 3]
    assert hops[0]["avg_ms"] == 3
    assert hops[1]["hidden"] is True
    assert hops[2]["address"] == "142.250.0.1"


def test_ms_formats():
    assert lg._ms("2ms") == 2
    assert lg._ms("1.5ms") == 1.5
    assert lg._ms("00:00:00.024") == 24
    assert lg._ms("") is None


def test_as_path_collapses_and_marks_peers():
    hops = [
        {"hidden": False, "asn": "AS100 Upstream", "service": ""},
        {"hidden": False, "asn": "AS100 Upstream", "service": ""},
        {"hidden": True, "asn": "", "service": ""},
        {"hidden": False, "asn": "AS15169 Google", "service": "YouTube"},
    ]
    path = lg.build_as_path(hops)
    assert [p["label"] for p in path] == [
        "Padma Online", "AS100 Upstream", "Hidden hop", "AS15169 Google"]


def test_resolve_target_validation():
    assert lg.resolve_target("8.8.8.8") == ("8.8.8.8", "8.8.8.8")
    assert lg.resolve_target("103.0.0.5")[1] == "103.0.0.5"  # private/BDIX allowed
    with pytest.raises(lg.LookingGlassError):
        lg.resolve_target("not a host!!")
    with pytest.raises(lg.LookingGlassError):
        lg.resolve_target("0.0.0.0")
    with pytest.raises(lg.LookingGlassError):
        lg.resolve_target("")


def _service(tmp_path, monkeypatch):
    db = tmp_path / "app.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    lg.init_tables(conn)
    conn.close()
    svc = lg.LookingGlassService(db_path_fn=lambda: db, config_fn=lambda: None)
    monkeypatch.setattr(svc, "_router_trace", lambda ip, iface, src, proto: [
        {"ttl": 1, "address": "103.0.0.1", "hostname": "", "asn": "",
         "service": "", "loss": 0, "last_ms": 2, "avg_ms": 2,
         "best_ms": 2, "worst_ms": 2, "status": "", "hidden": False},
        {"ttl": 2, "address": ip, "hostname": "", "asn": "", "service": "",
         "loss": 0, "last_ms": 20, "avg_ms": 20, "best_ms": 20,
         "worst_ms": 20, "status": "", "hidden": False},
    ])
    return svc, db


def test_trace_once_saves_history_and_detects_change(tmp_path, monkeypatch):
    svc, db = _service(tmp_path, monkeypatch)
    run = svc.trace_once("8.8.8.8", username="rahim_01")
    assert run["status"] == "ok"
    assert run["username"] == "rahim_01"
    assert run["path_changed"] is False
    assert len(svc.history()) == 1
    again = svc.trace_once("8.8.8.8")
    assert again["path_changed"] is False  # same path


def test_mode_off_blocks_trace(tmp_path, monkeypatch):
    svc, db = _service(tmp_path, monkeypatch)
    svc.save({**lg.DEFAULTS, "mode": "off"})
    with pytest.raises(lg.LookingGlassError):
        svc.trace_once("8.8.8.8")


def test_settings_env_default_and_ui_override(tmp_path, monkeypatch):
    monkeypatch.setenv("LOOKING_GLASS_MODE", "on_demand")
    monkeypatch.setenv("LOOKING_GLASS_AUTO_INTERVAL_MINUTES", "45")
    svc, db = _service(tmp_path, monkeypatch)
    assert svc.settings()["mode"] == "on_demand"
    assert svc.settings()["auto_interval_minutes"] == 45
    svc.save({**lg.DEFAULTS, "mode": "on_demand_auto", "auto_interval_minutes": 15})
    assert svc.settings()["mode"] == "on_demand_auto"   # UI wins over .env
    assert svc.settings()["auto_interval_minutes"] == 15


def test_history_prune_bounds_growth(tmp_path, monkeypatch):
    svc, db = _service(tmp_path, monkeypatch)
    conn = sqlite3.connect(db)
    old = time.time() - 40 * 86400
    for i in range(15):
        conn.execute(
            "INSERT INTO trace_runs(created_at, target) VALUES(?, ?)",
            (old if i < 5 else time.time(), f"10.0.0.{i}"))
    conn.commit()
    deleted = lg.prune_history(conn, {**lg.DEFAULTS, "history_days": 30,
                                      "max_history": 10})
    remaining = conn.execute("SELECT COUNT(*) FROM trace_runs").fetchone()[0]
    conn.close()
    assert deleted == 5
    assert remaining == 10


def test_pppoe_event_prune(tmp_path):
    db = tmp_path / "app.db"
    monitor = PPPoEMonitor(str(db))
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO pppoe_events(log_id, timestamp, topics, username, "
        "event_type, message, created_at) VALUES('1','t','pppoe','old',"
        "'connected','m', datetime('now','-100 days'))")
    conn.execute(
        "INSERT INTO pppoe_events(log_id, timestamp, topics, username, "
        "event_type, message, created_at) VALUES('2','t','pppoe','new',"
        "'connected','m', datetime('now'))")
    conn.commit(); conn.close()
    assert monitor.prune_events(90) == 1
    assert monitor.prune_events(0) == 0  # 0 = keep forever
