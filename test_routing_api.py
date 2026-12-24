"""Routing Manager HTTP layer: auth, CSRF, validation, and the write switch (mock router, no network)."""
import importlib
import sys

import pytest

from test_routing_manager import FakeRouter, FakeMonitor, I  # noqa: F401


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "app.db"))
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "test-password-123")
    monkeypatch.setenv("SECRET_KEY", "k" * 40)
    monkeypatch.setenv("ENABLE_DESTINATION_MONITOR", "1")
    monkeypatch.setenv("ENABLE_ROUTER_WRITES", "0")
    monkeypatch.setenv("ROUTER_HOST", "127.0.0.1")
    monkeypatch.setenv("ROUTER_USER", "u")
    monkeypatch.setenv("ROUTER_PASSWORD", "p")
    sys.modules.pop("app", None)
    appmod = importlib.import_module("app")
    router = FakeRouter()
    router.pools_dict = {}
    mon = FakeMonitor()
    mon.set({"10.15.0.10": "alice"}, {"142.250.1.1": ["10.15.0.10"]})
    svc = appmod.routing_service
    svc.gateway_factory = router.factory
    svc.monitor = mon
    app = appmod.create_app()
    c = app.test_client()
    c.post("/login", data={"username": "admin", "password": "test-password-123", "csrf_token": _csrf(c, "/login")})
    c.router, c.mon, c.mod = router, mon, appmod
    return c


def _csrf(c, path="/"):
    import re
    html = c.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"|name="csrf_token" value="([^"]+)"', html)
    return m.group(1) or m.group(2)


def test_requires_login(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "x.db"))
    monkeypatch.setenv("SECRET_KEY", "k" * 40)
    sys.modules.pop("app", None)
    appmod = importlib.import_module("app")
    c = appmod.create_app().test_client()
    for method, url in [("get", "/api/routing/settings"), ("put", "/api/routing/settings"), ("post", "/api/routing/preview"),
                        ("post", "/api/routing/apply"), ("post", "/api/routing/rollback"), ("get", "/api/routing/audit"),
                        ("get", "/api/routing/mangle"), ("get", "/api/routing/pools")]:
        assert getattr(c, method)(url).status_code in (401, 403), url   # 403 = CSRF check fires first on mutations


def test_csrf_enforced_on_mutations(client):
    body = {"destination_list": "X", "source_values": ["10.15.0.0/24"]}
    assert client.put("/api/routing/settings", json=body).status_code in (400, 403)
    assert client.post("/api/routing/apply").status_code in (400, 403)
    assert client.post("/api/routing/rollback", json={"list_name": "X"}).status_code in (400, 403)
    assert client.router.writes == []


def test_save_preview_apply_flow_and_write_switch(client):
    tok = {"X-CSRF-Token": _csrf(client)}
    fresh = client.get("/api/routing/settings").get_json()["settings"]
    assert fresh["destination_list"] == "" and fresh["mode"] == "preview"
    bad = client.put("/api/routing/settings", json={"destination_list": "bad name!"}, headers=tok)
    assert bad.status_code == 400
    ok = client.put("/api/routing/settings", headers=tok,
                    json={"destination_list": "ISP2_TRAFFIC", "source_type": "manual", "source_values": ["10.15.0.0/24"]})
    assert ok.status_code == 200 and ok.get_json()["settings"]["destination_list"] == "ISP2_TRAFFIC"
    pv = client.post("/api/routing/preview", headers=tok).get_json()
    assert pv["counts"]["add"] == 1 and client.router.writes == []
    # server-side write switch is off -> apply refused, nothing written
    r = client.post("/api/routing/apply", headers=tok)
    assert r.status_code == 200 and r.get_json()["paused"]["code"] == "writes_disabled"
    assert client.router.writes == []
    assert client.get("/api/routing/status").get_json()["state"] == "writes_off"
    # switch on -> apply works, actor recorded in the audit log
    import os
    os.environ["ENABLE_ROUTER_WRITES"] = "1"
    try:
        r = client.post("/api/routing/apply", headers=tok).get_json()
        assert r["counts"]["added"] == 1
        rows = client.get("/api/routing/audit").get_json()["rows"]
        assert any(x["actor"] == "admin" and x["action"] == "add" and x["ip"] == "142.250.1.1" for x in rows)
        rb = client.post("/api/routing/rollback", headers=tok, json={"list_name": "ISP2_TRAFFIC"}).get_json()
        assert rb["removed"] == 1
    finally:
        os.environ["ENABLE_ROUTER_WRITES"] = "0"


def test_mangle_and_pools_endpoints_are_read_only(client):
    client.router.mangle = [{".id": "*1", "chain": "prerouting", "action": "mark-routing", "dst-address-list": "L", "passthrough": "no"}]
    client.router.pools_dict = {"p": {"ranges": "10.0.0.1-10.0.0.9"}}
    assert client.get("/api/routing/mangle").get_json()["rows"][0]["dst_list"] == "L"
    assert client.get("/api/routing/pools").get_json()["rows"][0]["name"] == "p"
    assert client.router.writes == []


def test_upgrade_preserves_legacy_internet_setting(tmp_path, monkeypatch):
    import json, sqlite3
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO settings VALUES('routing_manager', ?)", (json.dumps({"destination_list": "INTERNET", "enabled": True}),))
    conn.commit(); conn.close()
    monkeypatch.setenv("DATABASE_PATH", str(db))
    monkeypatch.setenv("ADMIN_USER", "admin"); monkeypatch.setenv("ADMIN_PASSWORD", "test-password-123")
    monkeypatch.setenv("SECRET_KEY", "k" * 40)
    sys.modules.pop("app", None)
    appmod = importlib.import_module("app")
    appmod.create_app()
    s = appmod.routing_service.settings()
    assert s["destination_list"] == "INTERNET" and s["mode"] == "preview"
