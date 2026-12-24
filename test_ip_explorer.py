import ip_explorer as ipx


def demo_index():
    data = {
        "interface_address": [
            {"address": "10.10.0.1/24", "network": "10.10.0.0",
             "interface": "bridge-lan", "actual-interface": "bridge-lan"}],
        "ppp_secret": [
            {"name": "rahim_01", "service": "pppoe", "profile": "20Mbps",
             "remote-address": "10.10.0.55"},
            {"name": "karim_02", "service": "pppoe", "profile": "10Mbps",
             "remote-address": "10.10.0.56"}],
        "ppp_active": [
            {"name": "rahim_01", "service": "pppoe", "address": "10.10.0.55",
             "caller-id": "AA:BB:CC:00:00:01", "uptime": "2h"}],
        "dhcp_lease": [
            {"address": "10.10.0.55", "mac-address": "AA:BB:CC:00:00:99",
             "host-name": "android-phone", "server": "dhcp1",
             "status": "bound", "dynamic": "true"},
            {"address": "10.10.0.80", "mac-address": "AA:BB:CC:00:00:80",
             "host-name": "office-pc", "server": "dhcp1", "status": "bound"}],
        "pool": [{"name": "pppoe-pool", "ranges": "10.10.0.100-10.10.0.200"}],
        "arp": [{"address": "10.10.0.80", "mac-address": "AA:BB:CC:00:00:80",
                 "interface": "bridge-lan", "complete": "true", "dynamic": "true"}],
        "route": [{"dst-address": "0.0.0.0/0", "gateway": "103.0.0.1",
                   "routing-table": "main", "active": "true", "distance": "1"}],
        "address_list": [{"list": "ISP2_TRAFFIC", "address": "142.250.0.0/16",
                          "dynamic": "true"}],
        "nat": [{"chain": "srcnat", "action": "src-nat",
                 "src-address": "10.10.0.0/24", "to-addresses": "103.0.0.2"}],
        "queue": [{"name": "rahim_01", "target": "10.10.0.55/32",
                   "max-limit": "20M/20M"}],
        "dns_static": [{"name": "router.lan", "address": "10.10.0.1"}],
    }
    return ipx.Index().build(data)


def test_parse_refs():
    assert ipx.parse_refs("10.0.0.5")[0][0] == "ip"
    assert ipx.parse_refs("10.0.0.0/24")[0][0] == "network"
    assert ipx.parse_refs("10.0.0.10-10.0.0.50")[0][0] == "range"
    assert ipx.parse_refs("ether1") == []
    assert len(ipx.parse_refs("10.0.0.1,10.0.0.2")) == 2


def test_ip_search_all_services_and_conflict():
    idx = demo_index()
    result = idx.search("10.10.0.55")
    entry = result["ips"][0]
    kinds = {u["kind"] for u in entry["usages"]}
    assert {"ppp_secret", "ppp_active", "dhcp_lease", "queue"} <= kinds
    assert entry["conflict"] is True  # PPP user + DHCP lease, different owners
    containing = {c["kind"] for c in result["containing"]}
    assert "nat" in containing  # inside srcnat 10.10.0.0/24


def test_no_conflict_for_secret_plus_own_session():
    idx = demo_index()
    entry = idx.ip_entry("10.10.0.56")
    assert entry["conflict"] is False


def test_subnet_used_free():
    idx = demo_index()
    result = idx.search("10.10.0.0/24")
    assert result["type"] == "subnet"
    assert result["subnet"]["size"] == 256
    assert result["subnet"]["used"] == 4  # .1 .55 .56 .80
    assert result["subnet"]["free"] == 252


def test_text_search_user_and_mac():
    idx = demo_index()
    assert idx.search("rahim_01")["ips"][0]["ip"] == "10.10.0.55"
    assert idx.search("office-pc")["ips"][0]["ip"] == "10.10.0.80"


def test_browse_kind_filter_and_summary():
    idx = demo_index()
    rows = idx.browse(kind="dhcp_lease")["rows"]
    assert {r["ip"] for r in rows} == {"10.10.0.55", "10.10.0.80"}
    summary = idx.summary()
    assert summary["total_ips"] >= 6
    assert summary["conflicts"] == 1
