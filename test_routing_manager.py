"""Routing Manager tests against a mock RouterOS (no real router is ever contacted)."""
import ipaddress
import json
import sqlite3
import threading
import time
from contextlib import contextmanager

import pytest

import routing_manager as rm
from routing_manager import RoutingError, RoutingService, AutoSync, OWNER_COMMENT


def I(text):
    return int(ipaddress.IPv4Address(text))


# --------------------------------------------------------------------------- mocks

class FakeRouter:
    """Minimal RouterOS: pools, address-lists, mangle; records every write."""

    def __init__(self):
        self.lists = {}          # name -> [entry dict with 'left' seconds]
        self.mangle = []
        self.writes = []         # (op, args)
        self.reads = []
        self.offline = False
        self.deny_writes = False
        self.fail_add_after = None   # raise connection error after N successful adds
        self._id = 0
        self._adds = 0

    def _new_id(self):
        self._id += 1
        return f"*{self._id:X}"

    def entry(self, list_name, address, comment="", left=None, disabled=False):
        e = {".id": self._new_id(), "list": list_name, "address": address, "comment": comment,
             "disabled": "true" if disabled else "false", "left": left}
        self.lists.setdefault(list_name, []).append(e)
        return e

    # --- gateway interface
    @contextmanager
    def factory(self, cfg):
        if self.offline:
            raise RoutingError("router_offline", "Cannot reach router at 192.0.2.1:8728")
        yield self

    def pools(self):  # noqa: F811  (method used by gateway protocol)
        self.reads.append("pools")
        return [{"name": n, "ranges": v["ranges"], "next-pool": v.get("next-pool", "none")} for n, v in self.pools_dict.items()]

    def address_entries(self, list_name):
        self.reads.append(("list", list_name))
        out = []
        for e in self.lists.get(list_name, []):
            row = {k: v for k, v in e.items() if k != "left"}
            if e["left"] is not None:
                row["timeout"] = rm.format_ros_duration(e["left"])
            out.append(row)
        return out

    def mangle_rules(self):
        return self.mangle

    def add_entry(self, list_name, address, timeout, comment):
        if self.deny_writes:
            raise RoutingError("router_permission", "not enough permissions")
        if self.fail_add_after is not None and self._adds >= self.fail_add_after:
            raise ConnectionResetError("connection dropped")
        if any(e["address"] == address for e in self.lists.get(list_name, [])):
            raise RoutingError("router_error", "failure: already have such entry")
        e = self.entry(list_name, address, comment, left=rm.parse_ros_duration(timeout))
        self._adds += 1
        self.writes.append(("add", list_name, address, timeout, comment))
        return e[".id"]

    def set_timeout(self, entry_id, timeout):
        if self.deny_writes:
            raise RoutingError("router_permission", "not enough permissions")
        for entries in self.lists.values():
            for e in entries:
                if e[".id"] == entry_id:
                    e["left"] = rm.parse_ros_duration(timeout)
                    self.writes.append(("set", entry_id, timeout))
                    return
        raise RoutingError("router_error", "no such item")

    def remove_entry(self, entry_id):
        if self.deny_writes:
            raise RoutingError("router_permission", "not enough permissions")
        for entries in self.lists.values():
            for e in entries:
                if e[".id"] == entry_id:
                    entries.remove(e)
                    self.writes.append(("remove", entry_id))
                    return
        raise RoutingError("router_error", "no such item")


FakeRouter.pools_dict = {}


class FakeMonitor:
    def __init__(self):
        self.observation = None
        self.error = None
        self.asn = None            # callable or None
        self.reads = 0

    def read(self, cfg):
        self.reads += 1
        if self.error:
            raise self.error
        return {}

    def asn_resolver(self):
        return self.asn

    def set(self, subs, dests, age=1.0):
        self.observation = {"seq": 1, "monotonic": time.monotonic() - age, "at": "2026-12-14T00:00:00+00:00",
                            "subscribers": {I(ip): n for ip, n in subs.items()},
                            "dests": {I(d): {I(s) for s in srcs} for d, srcs in dests.items()}}


@pytest.fixture
def env(tmp_path):
    db = tmp_path / "app.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.commit()
    conn.close()
    router = FakeRouter()
    router.pools_dict = {}
    monitor = FakeMonitor()
    flags = {"writes": True, "monitor": True}
    svc = RoutingService(db_path_fn=lambda: db, monitor=monitor, config_fn=lambda: object(),
                         gateway_factory=router.factory, writes_enabled_fn=lambda: flags["writes"],
                         monitor_enabled_fn=lambda: flags["monitor"], lock_path_fn=lambda: tmp_path / "lock")
    monitor.set({"10.15.0.10": "alice", "10.15.0.11": "bob", "10.99.0.5": "outsider"},
                {"142.250.1.1": ["10.15.0.10", "10.15.0.11"],     # two subscribers, one destination
                 "157.240.2.2": ["10.15.0.10"],
                 "8.8.8.8": ["10.99.0.5"],                         # out-of-scope subscriber only
                 "192.168.1.1": ["10.15.0.10"],                    # private: never added
                 "10.15.0.11": ["10.15.0.10"]})                    # a subscriber IP: never added

    class E:
        pass
    e = E()
    e.db, e.router, e.monitor, e.flags, e.svc = db, router, monitor, flags, svc

    def save(**kw):
        body = {"destination_list": "ISP2_TRAFFIC", "source_type": "manual", "source_values": ["10.15.0.0/24"]}
        body.update(kw)
        clean = rm.validate_settings(body)
        conn = sqlite3.connect(db)
        rm.init_tables(conn)
        rm.save_settings(conn, clean)
        conn.close()
        return clean
    e.save = save

    def audit_rows():
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM routing_audit ORDER BY id")]
        conn.close()
        return rows
    e.audit = audit_rows
    return e


def ips(plan, action):
    return sorted(r["ip"] for r in plan["rows"] if r["action"] == action)


# --------------------------------------------------------------------------- settings / migration

def test_fresh_install_destination_list_is_blank(env):
    s = env.svc.settings()
    assert s["destination_list"] == "" and s["mode"] == "preview" and s["source_values"] == []
    plan = env.svc.preview()
    assert plan["blocked"]["code"] == "not_configured"


def test_legacy_settings_are_preserved_and_forced_to_preview(env):
    legacy = {"address_list": "INTERNET", "enabled": True, "cidrs": "10.15.0.0/24, 10.20.0.0/24",
              "entry_timeout_seconds": 7200}
    conn = sqlite3.connect(env.db)
    conn.execute("INSERT INTO settings VALUES('routing_manager', ?)", (json.dumps(legacy),))
    conn.commit()
    conn.close()
    s = env.svc.settings()
    assert s["destination_list"] == "INTERNET"
    assert s["source_type"] == "manual" and s["source_values"] == ["10.15.0.0/24", "10.20.0.0/24"]
    assert s["entry_timeout_seconds"] == 7200 and s["mode"] == "preview" and s["version"] == 2
    conn = sqlite3.connect(env.db)
    backup = conn.execute("SELECT value FROM settings WHERE key='routing_manager_backup_pre_v2'").fetchone()
    assert json.loads(backup[0]) == legacy                       # original kept
    stored = json.loads(conn.execute("SELECT value FROM settings WHERE key='routing_manager'").fetchone()[0])
    assert stored["version"] == 2
    conn.close()
    assert env.svc.settings() == s                               # idempotent


def test_legacy_blob_with_invalid_extras_still_keeps_list_name(env):
    conn = sqlite3.connect(env.db)
    conn.execute("INSERT INTO settings VALUES('routing_manager', ?)",
                 (json.dumps({"destination_list": "INTERNET", "cidrs": ["not-an-ip"]}),))
    conn.commit()
    conn.close()
    s = env.svc.settings()
    assert s["destination_list"] == "INTERNET" and s["source_values"] == [] and s["mode"] == "preview"


@pytest.mark.parametrize("body,fragment", [
    ({"destination_list": "bad;name"}, "not valid"),
    ({"destination_list": "X", "source_values": ["0.0.0.0/0"]}, "too broad"),
    ({"destination_list": "X", "source_values": ["10.0.0.0/7"]}, "too broad"),
    ({"destination_list": "X", "source_values": ["nonsense"]}, "not an IPv4"),
    ({"destination_list": "X", "source_type": "address_list", "source_values": ["X"]}, "cannot also be"),
    ({"destination_list": "X", "exclusions": [{"type": "address_list", "value": "X"}]}, "destination list itself"),
    ({"destination_list": "X", "exclusions": [{"type": "asn", "value": "ASx"}]}, "not an ASN"),
    ({"mode": "auto"}, "Auto Sync needs"),
    ({"destination_list": "X", "writes_per_run": 0}, "between"),
])
def test_validation_errors(body, fragment):
    with pytest.raises(ValueError) as exc:
        rm.validate_settings(body)
    assert fragment in str(exc.value)


def test_custom_names_and_normalisation():
    s = rm.validate_settings({"destination_list": "ISP2_TRAFFIC", "source_type": "address_list",
                              "source_values": "IP POOL, IP POOL_A\nIP POOL",
                              "exclusions": [{"type": "asn", "value": "15169", "label": "Google"},
                                             {"type": "cidr", "value": "45.60.0.7/32"},
                                             {"type": "address_list", "value": "BDIX", "enabled": False}]})
    assert s["source_values"] == ["IP POOL", "IP POOL_A"]
    assert [e["value"] for e in s["exclusions"]] == ["AS15169", "45.60.0.7", "BDIX"]
    assert s["exclusions"][2]["enabled"] is False


def test_duration_helpers():
    assert rm.parse_ros_duration("1d2h3m4s") == 93784
    assert rm.parse_ros_duration("00:10:00") == 600 and rm.parse_ros_duration("1d00:00:10") == 86410
    assert rm.parse_ros_duration("never") is None and rm.parse_ros_duration("garbage") is None
    assert rm.format_ros_duration(93784) == "1d2h3m4s" and rm.format_ros_duration(86400) == "1d"


# --------------------------------------------------------------------------- sources

def test_manual_source_scope_dedup_and_non_public(env):
    env.save()
    plan = env.svc.preview()
    assert plan["blocked"] is None
    assert ips(plan, "add") == ["142.250.1.1", "157.240.2.2"]    # one row for the shared destination
    shared = next(r for r in plan["rows"] if r["ip"] == "142.250.1.1")
    assert shared["subscribers"] == 2 and shared["users"] == ["alice", "bob"]
    assert "8.8.8.8" not in [r["ip"] for r in plan["rows"]]       # out-of-scope subscriber
    assert plan["scope"]["skipped_non_public"] == 2          # 192.168.1.1 and the private subscriber IP
    assert env.router.writes == []                                # preview never writes


def test_public_subscriber_ip_is_never_added_as_destination(env):
    env.monitor.set({"45.60.0.10": "static", "45.60.0.11": "static2"},
                    {"45.60.0.11": ["45.60.0.10"], "151.1.1.1": ["45.60.0.10"]})
    env.save(source_values=["45.60.0.0/24"])
    plan = env.svc.preview()
    assert ips(plan, "add") == ["151.1.1.1"] and plan["scope"]["skipped_subscriber"] == 1


def test_multiple_manual_cidrs(env):
    env.save(source_values=["10.99.0.0/24", "10.15.0.0/24"])
    assert "8.8.8.8" in ips(env.svc.preview(), "add")


def test_pool_source_exact_name_and_ranges(env):
    env.router.pools_dict = {"pool-a": {"ranges": "10.15.0.2-10.15.0.254"}, "pool-b": {"ranges": "10.99.0.1-10.99.0.9"}}
    env.save(source_type="pool", source_values=["pool-a"])
    plan = env.svc.preview()
    assert "8.8.8.8" not in ips(plan, "add") and "142.250.1.1" in ips(plan, "add")
    env.save(source_type="pool", source_values=["pool-a", "pool-b"])
    assert "8.8.8.8" in ips(env.svc.preview(), "add")


def test_pool_missing_or_empty_pauses_and_never_widens_scope(env):
    env.router.pools_dict = {"pool-a": {"ranges": ""}}
    env.save(source_type="pool", source_values=["pool-A"])           # wrong case: no fuzzy matching
    assert env.svc.preview()["blocked"]["code"] == "source_missing"
    env.save(source_type="pool", source_values=["pool-a"])
    assert env.svc.preview()["blocked"]["code"] == "source_empty"
    assert env.svc.apply("admin")["paused"]["code"] == "source_empty"
    assert env.router.writes == []


def test_pool_next_pool_is_not_followed_but_warned(env):
    env.router.pools_dict = {"pool-a": {"ranges": "10.15.0.2-10.15.0.254", "next-pool": "pool-b"},
                             "pool-b": {"ranges": "10.99.0.1-10.99.0.9"}}
    env.save(source_type="pool", source_values=["pool-a"])
    plan = env.svc.preview()
    assert any('next-pool "pool-b"' in w for w in plan["warnings"])
    assert "8.8.8.8" not in ips(plan, "add")


def test_address_list_source_names_with_spaces_disabled_and_ranges(env):
    env.router.entry("IP POOL", "10.15.0.0/25")
    env.router.entry("IP POOL_A", "10.15.0.128-10.15.0.255")
    env.router.entry("IP POOL_A", "10.99.0.0/24", disabled=True)      # disabled entries do not count
    env.router.entry("IP POOL_A", "customers.example.com")            # FQDN cannot be matched
    env.save(source_type="address_list", source_values=["IP POOL", "IP POOL_A"])
    plan = env.svc.preview()
    assert "142.250.1.1" in ips(plan, "add") and "8.8.8.8" not in ips(plan, "add")
    assert any("domain name" in w for w in plan["warnings"])


def test_address_list_source_missing_empty_or_too_broad_pauses(env):
    env.save(source_type="address_list", source_values=["NOPE"])
    assert env.svc.preview()["blocked"]["code"] == "source_missing"
    env.router.entry("EMPTY", "10.1.1.1", disabled=True)
    env.save(source_type="address_list", source_values=["EMPTY"])
    assert env.svc.preview()["blocked"]["code"] == "source_empty"
    env.router.entry("WORLD", "0.0.0.0/0")
    env.save(source_type="address_list", source_values=["WORLD"])
    assert env.svc.preview()["blocked"]["code"] == "source_invalid"
    assert env.router.writes == []


# --------------------------------------------------------------------------- exclusions

def test_cidr_asn_and_list_exclusions(env):
    env.router.entry("BDIX", "157.240.0.0/16")
    env.monitor.asn = lambda ip: "AS15169 Google LLC" if ip == I("142.250.1.1") else "AS999 Other"
    env.monitor.set({"10.15.0.10": "alice"}, {"142.250.1.1": ["10.15.0.10"], "157.240.2.2": ["10.15.0.10"],
                                              "45.60.0.9": ["10.15.0.10"], "151.1.1.1": ["10.15.0.10"]})
    env.save(exclusions=[{"type": "asn", "value": "AS15169", "label": "GGC"},
                         {"type": "address_list", "value": "BDIX"},
                         {"type": "cidr", "value": "45.60.0.0/24", "label": "mgmt"}])
    plan = env.svc.preview()
    assert ips(plan, "excluded") == ["142.250.1.1", "157.240.2.2", "45.60.0.9"]
    assert ips(plan, "add") == ["151.1.1.1"]
    reasons = {r["ip"]: r["reason"] for r in plan["rows"]}
    assert "ASN AS15169 (GGC)" in reasons["142.250.1.1"] and "list BDIX" in reasons["157.240.2.2"]


def test_disabled_exclusion_is_ignored_even_if_its_list_is_missing(env):
    env.save(exclusions=[{"type": "address_list", "value": "MISSING", "enabled": False}])
    plan = env.svc.preview()
    assert plan["blocked"] is None and "142.250.1.1" in ips(plan, "add")


def test_missing_or_empty_exclusion_list_pauses(env):
    env.save(exclusions=[{"type": "address_list", "value": "YOUTUBE"}])
    assert env.svc.preview()["blocked"]["code"] == "exclusion_invalid"
    assert env.svc.apply("admin")["paused"]["code"] == "exclusion_invalid"
    assert env.router.writes == []


def test_asn_exclusion_with_unresolved_asn_is_review_not_add(env):
    env.monitor.asn = lambda ip: ""                                   # database loaded but no answer
    env.save(exclusions=[{"type": "asn", "value": "AS15169"}])
    plan = env.svc.preview()
    assert ips(plan, "add") == [] and ips(plan, "review") == ["142.250.1.1", "157.240.2.2"]
    assert "ASN could not be resolved" in plan["rows"][0]["reason"]
    env.monitor.asn = None                                            # no ASN database at all
    plan = env.svc.preview()
    assert ips(plan, "review") and any("no ASN database" in w for w in plan["warnings"])
    res = env.svc.apply("admin")
    assert res["counts"]["added"] == 0 and env.router.writes == []


def test_non_asn_exclusion_still_wins_when_asn_unresolved(env):
    env.monitor.asn = lambda ip: ""
    env.save(exclusions=[{"type": "asn", "value": "AS15169"}, {"type": "cidr", "value": "142.250.0.0/16"}])
    plan = env.svc.preview()
    assert "142.250.1.1" in ips(plan, "excluded") and "157.240.2.2" in ips(plan, "review")


def test_newly_excluded_owned_entry_is_removed_but_foreign_entries_survive(env):
    mine = env.router.entry("ISP2_TRAFFIC", "142.250.1.1", OWNER_COMMENT, left=80000)
    env.router.entry("ISP2_TRAFFIC", "142.250.9.9", OWNER_COMMENT, left=80000)       # owned, not observed now
    manual = env.router.entry("ISP2_TRAFFIC", "142.250.5.5", "added by hand")        # foreign
    other_tool = env.router.entry("ISP2_TRAFFIC", "142.250.7.7", "other-tool")       # foreign
    env.save(exclusions=[{"type": "cidr", "value": "142.250.0.0/16", "label": "GGC"}])
    plan = env.svc.preview()
    assert ips(plan, "remove") == ["142.250.1.1", "142.250.9.9"]
    res = env.svc.apply("admin")
    assert res["counts"]["removed"] == 2
    left = {e["address"] for e in env.router.lists["ISP2_TRAFFIC"]}
    assert left == {"142.250.5.5", "142.250.7.7", "157.240.2.2"}                     # manual + other tool kept; new add
    assert manual in env.router.lists["ISP2_TRAFFIC"] and other_tool in env.router.lists["ISP2_TRAFFIC"]


def test_manual_entry_inside_excluded_range_is_left_alone(env):
    env.router.entry("ISP2_TRAFFIC", "142.250.1.1", "added by hand")
    env.save(exclusions=[{"type": "cidr", "value": "142.250.1.0/24"}])
    plan = env.svc.preview()
    row = next(r for r in plan["rows"] if r["ip"] == "142.250.1.1")
    assert row["action"] == "excluded" and "left untouched" in row["reason"]
    env.svc.apply("admin")
    assert not any(w[0] == "remove" for w in env.router.writes)


# --------------------------------------------------------------------------- apply / duplicates / limits

def test_apply_requires_server_write_switch(env):
    env.save()
    env.flags["writes"] = False
    res = env.svc.apply("admin")
    assert res["paused"]["code"] == "writes_disabled" and env.router.writes == []
    assert env.svc.status()["state"] == "writes_off"
    assert env.svc.preview()["blocked"] is None                       # preview still fine
    assert env.audit()[-1]["actor"] == "admin"                         # the refused attempt is logged


def test_apply_adds_owned_timed_entries_and_retry_does_not_duplicate(env):
    env.save(entry_timeout_seconds=7200)
    res = env.svc.apply("admin")
    assert res["counts"]["added"] == 2
    assert all(w[0] == "add" and w[1] == "ISP2_TRAFFIC" and w[3] == "2h" and w[4] == OWNER_COMMENT for w in env.router.writes)
    before = len(env.router.writes)
    again = env.svc.apply("admin")
    assert again["counts"]["added"] == 0 and len(env.router.writes) == before
    plan = env.svc.preview()
    assert ips(plan, "already") == ["142.250.1.1", "157.240.2.2"]
    assert len(env.router.lists["ISP2_TRAFFIC"]) == 2


def test_existing_manual_entry_or_covering_range_counts_as_already_present(env):
    env.router.entry("ISP2_TRAFFIC", "142.250.0.0/16", "manual range")
    env.router.entry("ISP2_TRAFFIC", "157.240.2.2", "")
    env.save()
    plan = env.svc.preview()
    assert ips(plan, "already") == ["142.250.1.1", "157.240.2.2"] and ips(plan, "add") == []


def test_refresh_only_when_timeout_is_low(env):
    env.save(entry_timeout_seconds=3600)
    env.router.entry("ISP2_TRAFFIC", "142.250.1.1", OWNER_COMMENT, left=3000)     # > 50 %: fine
    env.router.entry("ISP2_TRAFFIC", "157.240.2.2", OWNER_COMMENT, left=300)      # < 50 %: refresh
    plan = env.svc.preview()
    assert ips(plan, "already") == ["142.250.1.1"] and ips(plan, "refresh") == ["157.240.2.2"]
    env.svc.apply("admin")
    assert [w[0] for w in env.router.writes] == ["set"] and env.router.writes[0][2] == "1h"


def test_writes_per_run_limit_defers_remaining_work(env):
    env.monitor.set({"10.15.0.10": "alice"}, {f"151.1.1.{i}": ["10.15.0.10"] for i in range(1, 8)})
    env.save(writes_per_run=3)
    plan = env.svc.preview()
    assert plan["to_write"] == 3 and plan["deferred"] == 4
    assert env.svc.apply("admin")["counts"]["added"] == 3
    assert env.svc.apply("admin")["counts"]["added"] == 3
    assert env.svc.apply("admin")["counts"]["added"] == 1
    assert len(env.router.lists["ISP2_TRAFFIC"]) == 7                     # all there, no duplicates


def test_managed_entry_limit_turns_additions_into_review(env):
    env.router.entry("ISP2_TRAFFIC", "151.9.9.9", OWNER_COMMENT, left=80000)
    env.router.entry("ISP2_TRAFFIC", "151.9.9.8", "manual")                       # foreign: not counted
    env.save(max_managed_entries=2)
    plan = env.svc.preview()
    assert len(ips(plan, "add")) == 1 and len(ips(plan, "review")) == 1
    assert "limit" in next(r for r in plan["rows"] if r["action"] == "review")["reason"]


def test_duplicate_owned_entries_are_cleaned_up(env):
    env.router.entry("ISP2_TRAFFIC", "142.250.1.1", OWNER_COMMENT, left=80000)
    env.router.entry("ISP2_TRAFFIC", "142.250.1.1", OWNER_COMMENT, left=80000)
    env.save()
    env.svc.apply("admin")
    assert [e["address"] for e in env.router.lists["ISP2_TRAFFIC"]].count("142.250.1.1") == 1


def test_changing_list_name_does_not_touch_the_old_list_and_rollback_is_owned_only(env):
    env.save(destination_list="OLD_LIST")
    env.svc.apply("admin")
    env.router.entry("OLD_LIST", "9.9.9.9", "manual")
    old = list(env.router.lists["OLD_LIST"])
    env.save(destination_list="ISP2_TRAFFIC")
    env.svc.apply("admin")
    assert env.router.lists["OLD_LIST"] == old                            # untouched; entries expire by timeout
    assert "OLD_LIST" in env.svc.status()["known_lists"]
    res = env.svc.rollback("OLD_LIST", "admin")
    assert res["removed"] == 2 and res["kept_foreign"] == 1
    assert [e["address"] for e in env.router.lists["OLD_LIST"]] == ["9.9.9.9"]
    assert len(env.router.lists["ISP2_TRAFFIC"]) == 2                     # current list untouched by that rollback


def test_rollback_needs_write_switch(env):
    env.flags["writes"] = False
    with pytest.raises(RoutingError):
        env.svc.rollback("ISP2_TRAFFIC", "admin")


# --------------------------------------------------------------------------- failure handling

def test_connection_drop_mid_run_then_retry_completes_without_duplicates(env):
    env.monitor.set({"10.15.0.10": "alice"}, {f"151.1.1.{i}": ["10.15.0.10"] for i in range(1, 6)})
    env.save()
    env.router.fail_add_after = 2
    res = env.svc.apply("admin")
    assert res["paused"]["code"] == "router_offline" and res["counts"]["added"] == 2
    assert env.svc.status()["state"] == "preview_mode" or env.svc.pause["code"] == "router_offline"
    env.router.fail_add_after = None
    res = env.svc.apply("admin")
    assert res["paused"] is None and res["counts"]["added"] == 3
    addrs = [e["address"] for e in env.router.lists["ISP2_TRAFFIC"]]
    assert len(addrs) == 5 == len(set(addrs))


def test_duplicate_add_trap_is_treated_as_already_present(env):
    env.save()
    real_entries = env.router.address_entries
    calls = {"n": 0}

    def stale_view(name):                       # router changed between our read and our write
        calls["n"] += 1
        return [] if name == "ISP2_TRAFFIC" and calls["n"] <= 3 else real_entries(name)
    env.router.entry("ISP2_TRAFFIC", "142.250.1.1", "")
    env.router.address_entries = stale_view
    res = env.svc.apply("admin")
    assert res["counts"]["skipped"] == 1 and res["counts"]["failed"] == 0


def test_missing_write_permission_pauses_with_clear_reason(env):
    env.save()
    env.router.deny_writes = True
    res = env.svc.apply("admin")
    assert res["paused"]["code"] == "router_permission" and res["counts"]["failed"] == 1
    assert any(r["result"] == "failed" for r in env.audit())


def test_router_offline_pauses_and_preview_explains(env):
    env.save()
    env.router.offline = True
    assert env.svc.preview()["blocked"]["code"] == "router_offline"
    assert env.svc.apply("admin")["paused"]["code"] == "router_offline"


def test_stale_or_missing_observation_pauses(env):
    env.save()
    env.monitor.set({"10.15.0.10": "alice"}, {"142.250.1.1": ["10.15.0.10"]}, age=500)
    assert env.svc.preview()["blocked"]["code"] == "stale_observation"
    assert env.svc.apply("admin")["paused"]["code"] == "stale_observation" and env.router.writes == []
    env.monitor.observation = None
    assert env.svc.preview()["blocked"]["code"] == "no_observation"
    from router_client import RouterConnectionError
    env.monitor.error = RouterConnectionError("Timed out connecting to 192.0.2.1:8728.")
    assert env.svc.preview()["blocked"]["code"] == "router_offline"


def test_destination_monitor_switch_off_blocks(env):
    env.save()
    env.flags["monitor"] = False
    assert env.svc.preview()["blocked"]["code"] == "monitor_disabled"


# --------------------------------------------------------------------------- auto sync / concurrency / audit

def test_auto_sync_only_runs_in_auto_mode_with_writes_enabled(env):
    auto = AutoSync(env.svc)
    env.save(mode="preview")
    assert auto.tick() is None and env.router.writes == []
    env.save(mode="auto", sync_interval_seconds=10)
    env.flags["writes"] = False
    assert auto.tick() is None and env.router.writes == []
    env.flags["writes"] = True
    res = auto.tick()
    assert res["trigger"] == "auto" and res["counts"]["added"] == 2
    assert auto.tick() is None                                           # interval gate: no second run yet
    assert env.monitor.reads == 1                                        # reused the shared collector once
    env.svc.next_auto_at = 0
    assert auto.tick()["counts"]["added"] == 0                           # steady state: nothing duplicated
    assert len(env.router.lists["ISP2_TRAFFIC"]) == 2


def test_auto_sync_pause_is_visible_in_status_and_clears_on_recovery(env):
    auto = AutoSync(env.svc)
    env.save(mode="auto", sync_interval_seconds=10)
    env.router.offline = True
    auto.tick()
    st = env.svc.status()
    assert st["state"] == "paused" and st["pause"]["code"] == "router_offline"
    env.router.offline = False
    env.svc.next_auto_at = 0
    auto.tick()
    assert env.svc.status()["state"] == "auto" and env.svc.status()["pause"] is None


def test_manual_and_auto_runs_cannot_overlap(env):
    env.save(mode="auto")
    gate_in, gate_out = threading.Event(), threading.Event()
    real = env.router.add_entry

    def slow_add(*a):
        gate_in.set()
        gate_out.wait(5)
        return real(*a)
    env.router.add_entry = slow_add
    t = threading.Thread(target=lambda: env.svc.apply("auto-sync", "auto"))
    t.start()
    assert gate_in.wait(5)
    second = env.svc.apply("admin")                                      # arrives while a run is in progress
    assert second["paused"]["code"] == "busy" and env.svc.status()["running"] is True
    gate_out.set()
    t.join(5)
    assert len(env.router.lists["ISP2_TRAFFIC"]) == 2
    assert env.svc.pause is None                                         # "busy" is not a sync problem


def test_audit_log_has_time_actor_list_ip_action_result_reason(env):
    env.save()
    env.svc.apply("reemu")
    rows = [r for r in env.audit() if r["action"] == "add"]
    assert {r["ip"] for r in rows} == {"142.250.1.1", "157.240.2.2"}
    r = rows[0]
    assert r["actor"] == "reemu" and r["list_name"] == "ISP2_TRAFFIC" and r["result"] == "ok"
    assert r["ts"].endswith("+00:00") and r["mode"] == "manual" and r["reason"]
    assert env.audit()[-1]["action"] == "run"
    conn = sqlite3.connect(env.db)
    conn.row_factory = sqlite3.Row
    assert rm.list_audit(conn, 10, 0, "142.250")[0]["ip"].startswith("142.250")
    conn.close()


# --------------------------------------------------------------------------- mangle

def test_mangle_rows_are_normalised_read_only(env):
    env.router.mangle = [{".id": "*1", "chain": "prerouting", "action": "mark-routing", "src-address-list": "ISP2_USERS",
                          "dst-address-list": "ISP2_TRAFFIC", "new-routing-mark": "to_isp2", "passthrough": "no",
                          "connection-state": "new", "bytes": "1234", "packets": "10", "disabled": "false"}]
    rows = rm.fetch_mangle(env.router)
    assert rows[0]["dst_list"] == "ISP2_TRAFFIC" and rows[0]["new_routing_mark"] == "to_isp2"
    assert rows[0]["passthrough"] == "no" and rows[0]["bytes"] == 1234 and rows[0]["disabled"] is False
    assert env.router.writes == []
