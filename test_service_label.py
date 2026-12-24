"""Tests for zero-change probable-service labels (no router, no network)."""
import service_label
from live_monitor import UsageStats


def test_hostname_rules_are_high_confidence():
    label = service_label.classify(
        asn="AS15169 Google LLC", hostname="rr1---sn.googlevideo.com", ip="142.250.1.1")
    assert label["service"] == "YouTube" and label["confidence"] == "high"
    label = service_label.classify(
        asn="AS32934 Facebook, Inc.", hostname="scontent.whatsapp.net", ip="157.240.1.1")
    assert label["service"] == "WhatsApp"


def test_asn_org_rules_are_probable_not_exact():
    label = service_label.classify(asn="AS15169 Google LLC", ip="142.250.1.1")
    assert label["service"] == "Google / YouTube" and label["confidence"] == "medium"
    label = service_label.classify(asn="AS32934 Facebook, Inc.", ip="157.240.1.1")
    assert "Meta" in label["service"] and label["confidence"] == "medium"
    label = service_label.classify(asn="AS13335 Cloudflare, Inc.", ip="104.16.1.1")
    assert label["service"] == "Cloudflare CDN" and label["confidence"] == "low"


def test_local_and_unknown_destinations():
    label = service_label.classify(asn="", ip="10.222.222.222")
    assert label["service"] == "Local / BDIX server"
    label = service_label.classify(asn="AS64500 Example ISP Ltd", ip="203.0.113.9")
    assert label["service"] == "Example ISP Ltd" and label["confidence"] == "low"
    assert service_label.classify()["service"] == "Unknown service"


def test_reverse_dns_cache_never_blocks_and_can_be_disabled():
    cache = service_label.ReverseDNSCache(enabled=False)
    assert cache.hostname("142.250.1.1") == ""
    label = cache.label("142.250.1.1", "AS15169 Google LLC")
    assert label["service"] == "Google / YouTube" and label["hostname"] == ""
    # Private IPs are never sent to a resolver.
    assert service_label.ReverseDNSCache(enabled=True).hostname("10.0.0.5") == ""


def test_usage_breakdown_groups_by_service_and_searches_it():
    stats = UsageStats()
    asn = {("alice", "10.0.0.2", "142.250.1.1"): "AS15169 Google LLC",
           ("bob", "10.0.0.3", "157.240.1.1"): "AS32934 Facebook, Inc."}
    stats.add({("alice", "10.0.0.2", "142.250.1.1"): (100, 9000),
               ("bob", "10.0.0.3", "157.240.1.1"): (200, 4000)}, asn, 10, now=3600 * 100)
    snap = stats.snapshot()
    services = {row["label"]: row for row in snap["by_service"]}
    assert services["Google / YouTube"]["total"] == 9100
    assert services["Google / YouTube"]["links"][0]["name"] == "alice"
    assert snap["counts"]["services"] == 2
    # Destination rows carry the label, and search matches the service name.
    dest = {row["label"]: row for row in snap["by_destination"]}
    assert dest["142.250.1.1"]["service"] == "Google / YouTube"
    filtered = stats.snapshot("youtube")
    assert [row["label"] for row in filtered["by_service"]] == ["Google / YouTube"]
    assert filtered["by_user"][0]["links"][0]["service"] == "Google / YouTube"


def test_env_is_loaded_before_destination_monitor_is_created():
    # compose mounts .env as a file (not env_file) and ReverseDNSCache reads
    # SERVICE_RDNS at construction, so app.py must load .env first or
    # SERVICE_RDNS=0 in .env would be silently ignored.
    source = open("app.py", encoding="utf-8").read()
    assert source.index("\nload_dotenv(") < source.index("\nlive_destinations = LiveMonitor")
