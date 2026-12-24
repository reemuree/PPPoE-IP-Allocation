# Design evaluation: learned destination list vs. default ISP routing

Status: **analysis only.** The implemented behaviour (learned destination list) is unchanged.
Switching architecture needs your approval.

## The two goals
1. Send **only observed destination IPs** to another ISP.
2. Send **all Internet traffic** of selected subscribers to another ISP **from the first connection**, except BDIX/GGC/FNA and manual exceptions.

## The designs
* **A. Learned list (implemented).** App observes destinations → timed entries in `dst-address-list`; mangle marks only matches.
* **B. Default ISP routing + exceptions.** Selected subscribers (src list) go to ISP 2 by default; a *bypass* list (BDIX, GGC/FNA, manual) is matched first and keeps the main path.
* **C. Hybrid.** B as the base, and the dashboard *analyses* traffic and **suggests** exceptions (ASN / prefixes such as cache nodes). The admin approves; the app maintains only the exception list.

## Comparison
| | A. Learned list | B. Default + exceptions | C. Hybrid |
|---|---|---|---|
| First connection | Old path until the IP is learned (≈ one sample, ≥10 s, plus Auto Sync interval) | **Correct from packet 1** | Correct from packet 1 |
| Router CPU / API | Adds entries continuously: API writes, address-list growth (lookup cost), churn | Static rules; ~no API load. Exception list changes rarely | Same as B; some reads for analysis |
| False matches | Low per IP, but shared-CDN IPs get pulled in for everyone matching that IP; entries linger until timeout | Unlisted local/cache destinations go the wrong way until added to exceptions | Fewer, because the admin reviews suggestions |
| Cache / shared CDN | Needs exclusions maintained so GGC/FNA/BDIX are never learned | Natural fit: caches are explicit exceptions | Best: ASN/prefix suggestions come from real traffic |
| Operational complexity | Medium: limits, timeouts, expiry, ownership, per-run budget | **Low**: two mangle rules + one exception list | Medium-low: one extra review step |
| Rollback | Disable mangle rule or roll back app-owned entries; entries also expire | Disable one mangle rule | Same as B |

## Recommendation (separate per goal)
* **Goal 1 (only observed destinations):** keep **A**, as implemented. It is the only design that is selective by construction. Mitigate the first-connection gap with a modest sync interval, and keep exclusions for GGC/FNA/BDIX.
* **Goal 2 (everything except exceptions, from the first connection):** use **B**, and prefer **C** if your exception set is large or changing. A cannot satisfy "from the first connection" at all, and it adds API/list churn for no benefit when nearly all traffic is routed anyway.

If you approve a change, B/C would be a **new mode**, not a silent rewrite: the app would maintain only a bypass list (exceptions) and still never edit mangle/routes/NAT/FastTrack.

## Multiple routing profiles at once (e.g. Pool A → `SPX_INTERNET`, Pool B → `ISP2_TRAFFIC`)
**Not needed for this release**; useful only if different customer groups really use different ISPs. Today you can run one profile, and a second instance is not recommended (two writers). If you want it, design rules:
* **Overlapping source pools:** a subscriber may belong to one profile only. Reject overlaps at save time (or first match by explicit priority) and show them in the UI.
* **Per-profile exclusions:** each profile has its own exclusion set; a global set may be inherited, never merged silently.
* **Conflicting destination lists:** every profile needs a unique list name and its own ownership comment (`ipmgr-routing:<profile-id>`); the same destination IP seen by two profiles is written to **both** lists, never shared.
* **Write limits:** a global per-run budget split fairly across profiles (round-robin), plus per-profile managed-entry caps; one writer loop with one lock.
* RouterOS side: one mangle rule per profile, each with its own `src-address-list` and routing mark.
