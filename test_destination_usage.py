"""Tests for the destination-traffic usage totals (no router needed)."""
from live_monitor import UsageStats, LiveMonitor


def feed(stats):
    # 10 s samples: alice->1.1.1.1, bob->1.1.1.1, alice->8.8.8.8
    asn = {("alice", "10.0.0.2", "1.1.1.1"): "AS13335 Cloudflare",
           ("bob", "10.0.0.3", "1.1.1.1"): "AS13335 Cloudflare",
           ("alice", "10.0.0.2", "8.8.8.8"): "AS15169 Google"}
    stats.add({("alice", "10.0.0.2", "1.1.1.1"): (1000, 9000)}, asn, 10, now=3600 * 100 + 5)
    stats.add({("alice", "10.0.0.2", "1.1.1.1"): (500, 500),
               ("bob", "10.0.0.3", "1.1.1.1"): (2000, 38000)}, asn, 10, now=3600 * 100 + 15)
    stats.add({("alice", "10.0.0.2", "8.8.8.8"): (100, 100)}, asn, 10, now=3600 * 101 + 5)


def test_totals_and_peak():
    s = UsageStats()
    feed(s)
    snap = s.snapshot()["summary"]
    assert snap["up"] == 3600 and snap["down"] == 47600 and snap["total"] == 51200
    assert snap["samples"] == 3 and snap["measured_seconds"] == 30
    assert snap["avg_bps"] == round(51200 * 8 / 30)
    # busiest sample is the second one: (500+500+2000+38000)*8/10
    assert snap["peak"]["bps"] == 32800
    assert snap["peak"]["up_bps"] == 2000
    assert snap["busiest_hour"]["total"] == 51000  # first hour holds the first two samples


def test_user_and_destination_views():
    s = UsageStats()
    feed(s)
    snap = s.snapshot()
    users = {u["label"]: u for u in snap["by_user"]}
    assert users["bob"]["total"] == 40000 and users["bob"]["links"][0]["destination"] == "1.1.1.1"
    assert [l["destination"] for l in users["alice"]["links"]] == ["1.1.1.1", "8.8.8.8"]
    dest = {d["label"]: d for d in snap["by_destination"]}
    assert {l["name"] for l in dest["1.1.1.1"]["links"]} == {"alice", "bob"}
    assert snap["by_asn"][0]["label"].startswith("AS13335")
    assert snap["counts"] == {"users": 2, "destinations": 2, "asns": 2, "services": 2}


def test_search_narrows_lists_not_totals():
    s = UsageStats()
    feed(s)
    snap = s.snapshot("google")
    assert [u["label"] for u in snap["by_user"]] == ["alice"]
    assert snap["summary"]["total"] == 51200


def test_pruning_and_reset(monkeypatch):
    import live_monitor
    monkeypatch.setattr(live_monitor, "MAX_PAIRS", 5)
    monkeypatch.setattr(live_monitor, "KEEP_PAIRS", 3)
    s = UsageStats()
    s.add({("u%d" % i, "10.0.0.%d" % i, "9.9.9.9"): (i, i) for i in range(8)}, {}, 10, now=1000)
    assert len(s.pairs) == 3 and ("u7", "10.0.0.7", "9.9.9.9") in s.pairs
    s.reset()
    assert s.snapshot()["summary"]["total"] == 0 and s.pairs == {}


def test_monitor_feeds_usage():
    m = LiveMonitor(destinations=True)
    active = [{"name": "alice", "address": "10.0.0.2", ".id": "*1", "session-id": "s1"}]
    flows = [{".id": "*a", "protocol": "tcp", "src-address": "10.0.0.2:5000",
              "dst-address": "1.1.1.1:443", "orig-bytes": "100", "repl-bytes": "900"}]
    counters = {}
    assert m.destination_rows(active, flows, counters, None, []) == []   # baseline sample
    m.previous = counters
    flows[0].update({"orig-bytes": "300", "repl-bytes": "2900"})
    rows = m.destination_rows(active, flows, {}, 10, [])
    assert rows[0]["up"] == 200 and rows[0]["down"] == 2000
    assert m.usage_snapshot()["summary"]["total"] == 2200
    m.reset_usage()
    assert m.usage_snapshot()["summary"]["total"] == 0
