# Routing Manager

Collects the public IPv4 destinations your selected PPPoE subscribers talk to (the same data as
**Destination Traffic**) and keeps them in **one MikroTik firewall address list** that you choose.
In RouterOS you use that list as `dst-address-list` in a mangle rule to send those destinations
through another ISP routing table.

> **Safe by default.** After an upgrade nothing is written to the router. Router writes need
> `ENABLE_ROUTER_WRITES=1` in `.env` **and** you pressing Apply (or choosing Auto Sync mode).

## What the app does and does not touch

| The app writes | The app never touches |
|---|---|
| Timed entries in the **one** destination list you named, each tagged with the comment `ipmgr-routing:default` | Mangle, routes, NAT, FastTrack, queues, PPP secrets, any other address list, entries without the app's comment |

Read-only calls: `/ppp/active`, `/ip/firewall/connection`, `/ip/pool`, `/ip/firewall/address-list`, `/ip/firewall/mangle`.

## Settings

| Field | Meaning |
|---|---|
| Destination list name | RouterOS list the app fills (`ISP2_TRAFFIC`, `INTERNET`, …). **Blank on a new install** = nothing happens. An older install that already saved `INTERNET` keeps it on upgrade (mode is forced to Preview). |
| Subscriber source | *Manual CIDRs*, *MikroTik IP Pool* (exact `/ip pool` names) or *Firewall Address List* (exact names such as `IP POOL`, `IP POOL_A`; only **enabled** IPv4 address / CIDR / range entries count). Several values are allowed. |
| Entry timeout | Each added IP expires on the router by itself. Entries with less than half their time left are refreshed while still observed. |
| Writes per run | Maximum router changes per run. Priority: remove, add, refresh. The rest wait for the next run. |
| Managed entry limit | Maximum app-owned entries in the list. Extra IPs are shown as Review. |
| Auto Sync interval | 10–600 s (default 30). |
| Mode | **Preview** (default, never auto-writes) or **Auto Sync**. |

### One list at a time
If you change the list name, the old list is **not modified**. Its app-owned entries simply expire by
their timeout, or you can remove them immediately with **Rollback** (only entries tagged `ipmgr-routing:`;
manual entries and other tools' entries stay).

### Pools and `next-pool`
`next-pool` is **not** followed automatically. If customers can spill into the next pool, select both the
parent pool and the next pool. A warning is shown when a selected pool has a `next-pool` that is not selected.

### Safety stops (sync pauses and says why)
Source pool / list missing or empty, source too broad (below /8 or `0.0.0.0/0`), an enabled exclusion list that is
missing or empty, router offline, stale observation (older than 120 s), missing API permission, destination
monitoring disabled. A bad source **never** widens the scope to all subscribers.

## Exclusions
Type **IPv4/CIDR**, **ASN** (`AS15169`, needs `ASN_MMDB`/`ASN_CSV`) or **RouterOS address list** (`BDIX`, `YOUTUBE`,
`FACEBOOK`); each has a label and an Enabled switch. Use them for GGC/FNA cache prefixes, BDIX, management ranges.
Private/local/non-public destinations and subscriber IPs are always skipped. If an ASN rule is active and an IP's ASN
cannot be resolved the row is **Review** and is not written. If the app once added an IP that is now excluded, only
that app-owned entry is removed.

## Preview, Apply, Auto Sync
* **Preview** never writes. Rows: Add, Refresh, Remove, Already present, Excluded, Review, with reasons.
* **Apply now** re-reads fresh data and current saved settings, then writes within the per-run limit.
* **Auto Sync** runs in the server (browser can be closed), reusing the existing Destination Traffic collector — no extra polling.
  One writer at a time (in-process lock plus a lock file), so manual and automatic runs cannot overlap.
* A destination seen by many subscribers is one entry. Retrying after a partial failure never duplicates IPs
  (the list is re-read each run; "already have such entry" is treated as success).
* Every router change, pause and settings change is in the **Audit log** (time, actor, list, IP, action, result, reason).

## Router API user
Reads need `read,api`. Writing address-list entries also needs `write`. Prefer a dedicated user limited to this app.

## WinBox setup with one test subscriber
1. **Pick the list name** in the app (Settings tab), e.g. `ISP2_TRAFFIC`, and set the subscriber source to the test user, e.g. manual CIDR `10.15.0.77/32` (any prefix from /8 to /32 is accepted; shorter than /8 is refused).
2. **ISP 2 route table:** *IP → Routes*: `0.0.0.0/0` gateway = ISP 2, **Routing Table** = `to_isp2` (create the table first in *Routing → Tables* on v7, or use a routing mark on v6). Add a second route to the main ISP with higher distance for failover.
3. **Mangle** (*IP → Firewall → Mangle*), above any generic rule:
   * chain `prerouting`, **Src. Address** = test user IP (or **Src. Address List** = your customers' list) ← *this decides who may use ISP 2*
   * **Dst. Address List** = `ISP2_TRAFFIC` ← *the list the app fills*
   * action `mark-routing`, **New Routing Mark** = `to_isp2` ← *your ISP routing table*, **Passthrough = no**.
4. **FastTrack:** FastTrack rules must not take this traffic first. Put marking rules above FastTrack or exclude marked connections from it, then verify with the Mangle Rules page here (counters should rise).
5. **Source NAT:** *IP → Firewall → NAT*: a `masquerade`/`src-nat` rule for the ISP 2 out-interface.
6. **Test:** browse from the test user → *Preview* → *Apply now* → check *IP → Firewall → Address Lists* → open a **new** connection → confirm it leaves via ISP 2 (`/tool traceroute`, or mangle/route counters). Pull the ISP 2 link to test failover.

**Two separate decisions:** the app's *Subscriber source* decides whose traffic is **collected**; the mangle *source match* decides whose traffic is **routed** to ISP 2. Keep both on the same customers.

**First-connection caveat:** an IP lands in the list only after it has been seen, so a connection that started before that
keeps its old path until it ends. Later connections follow the list.

## Verify on a live MikroTik (not testable offline)
* API user can add/remove address-list entries (write policy).
* `timeout` and `comment` are kept on added entries on your RouterOS version (v6/v7).
* `/ip/pool` ranges (`a-b`, `a/mask`, comma lists) and address-list range entries are read correctly.
* Mangle fields appear as expected on your version; FastTrack does not bypass your PBR.
