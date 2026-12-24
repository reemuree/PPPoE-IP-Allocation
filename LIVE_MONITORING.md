# Live PPPoE monitoring

## Upgrade

Stop the running app and extract this package to a new folder. From the previous installation,
copy your existing `.env` and `instance/` folder into the new project. If your database is
stored at a custom `DATABASE_PATH`, keep that setting and point it to the existing file.
Keep a backup first. This preserves the administrator accounts, IP allocations settings and
recorded PPPoE events. For a fresh install copy `.env.example` to `.env`, set the router
credentials and an initial admin password, and consult `INSTALLATION_GUIDE.md`.

Install the existing requirements with `python -m pip install -r requirements.txt` and
start the app with `python app.py` or the existing service. Use one worker process so the
log collector and live rate history baselines are shared across dashboard requests.
The RouterOS account needs `read,api` and access to the queried menus.
The app only reads RouterOS. Keep the dashboard on your management LAN or VPN.

## Active PPPoE & Queues

The page lists active PPPoE sessions across all pools. The package column uses the
local PPP secret profile when available. A RADIUS-only account can have an unknown profile.
Interface rates come from RX and TX byte counter differences in successive samples,
with RX shown as client upload. Per-session attribution uses the standard
`<pppoe-username>` interface name when there is one active session for that username.
If no interface can be matched safely, its rate displays as unavailable.

Simple Queues with a single client IP or matching PPPoE interface target show their own
upload/download rates. Shared subnet targets, PCQ sub-queues and Queue Trees cannot
be attributed by this view. Use the interface column for actual per-session traffic.
Click a username or queue name to switch the live graph. Samples are collected on
demand, typically every 4–6 seconds, and the graph retains up to 60 samples in the current tab.

## Destination Traffic

Set `ENABLE_DESTINATION_MONITOR=1` in `.env` and restart the app. Set
`ASN_MMDB` to a direct HTTPS GeoLite2 ASN MMDB URL or a local MMDB file path.
The app streams online MMDB data to temporary storage and memory-maps it.
The first visit starts the download in the background. While the page is used,
a successful download is refreshed after one hour, and a failed download is
retried after five minutes. A fixed release URL must be changed to use a newer
release. Lookups run locally without sending destination IPs to the data provider.
If `ASN_MMDB` is unset, `ASN_CSV` accepts a local path or HTTPS CSV URL.
See [Docker deployment](DOCKER_DEPLOYMENT.md) for configuration examples.

The page samples IPv4 connection tracking on demand about every 10 seconds. The
first sample establishes a baseline. The next samples rank destination IPs by measured
traffic and show upload/download bytes, total Mbps and client attribution. Enter a
username or client IP to see the top destinations in that filtered result.
The detail table shows up to 250 matching client/destination pairs per sample.

Results cover tracked IPv4 connections initiated by uniquely identified PPPoE addresses.
Connections that disappear between samples can be missed. FastTrack can bypass
connection tracking and Simple Queues, so the counters can be incomplete. Each
sample reads the connection table. Check router load before leaving the view open on
a busy router. The app makes no firewall or FastTrack changes. An IP/ASN identifies
a network endpoint and may be shared by many sites, including CDN-hosted domains.

## Recent Events

Open **Recent Events** and filter by username or Connected/Disconnected. The router
log collector checks about every 12 seconds. The page also refreshes about every
12 seconds when Auto refresh is enabled. The timestamp is when the app collected
the RouterOS message. Router log entries that have already rolled out of the logging
buffer cannot be retrieved. The existing **Most Disconnected** and per-user history
views continue to use the saved event database.

## Destination Traffic: totals, peak time and who-uses-what

The Destination Traffic page keeps running totals in memory while it is being sampled
(every 10 seconds, shared by every signed-in browser):

- **Total bandwidth used**: download, upload and combined bytes since counting started.
- **Highest usage moment**: the sample with the highest combined rate, with its time.
- **Busiest hour**: the hour with the most bytes (kept for the last 7 days), shown as a bar chart.
- **Who is using what**: group by user, by destination IP, or by service (ASN). Open a row to see the
  other side of every connection with its share of the bandwidth. The search box narrows these lists
  (the cards and graphs always show everything).

Notes: totals come from connection-tracking counters, so FastTracked traffic and very short
connections can be undercounted. Time when nobody is polling is not counted. Totals reset on
restart or with **Reset totals** (`POST /api/pppoe/live/destinations/reset`, CSRF-protected,
does not touch the router). Memory is bounded: 20,000 client/destination pairs, 24 hours of
10-second samples for the graph, 7 days of hourly buckets.


### Routing Manager and the collector
When the Routing Manager is in Auto Sync mode (and `ENABLE_ROUTER_WRITES=1`) a background thread calls the same Destination Traffic collector every sync interval (default 30 s), even with no browser open. This also keeps the usage totals counting. The collector's 10 s gate and lock mean an open page and the sync thread never poll twice. In Preview mode the collector still runs only on demand.


## Destination Traffic: probable service labels (zero-change)

Alongside the ASN, each destination now shows a **probable service** —
YouTube, Facebook, WhatsApp, Netflix, TikTok, BDIX/local server, a CDN, and
so on. Nothing changes on the router or in user DNS settings: the label is
derived inside the app from the ASN organization (local MMDB) plus an
optional reverse-DNS (PTR) hostname hint, looked up in the background and
cached for hours so samples are never delayed. Set `SERVICE_RDNS=0` in
`.env` to label from ASN only and make no reverse-DNS lookups at all.

A label is probable, not proof of the exact site: a Google IP may be
YouTube, Gmail or Drive, and a Cloudflare IP may be any site behind that
CDN. Every label therefore carries a confidence level — **high** when a
specific hostname matched (e.g. `*.googlevideo.com` → YouTube), **medium**
for a well-known ASN (e.g. AS32934 → Meta), **low** for shared CDN/hosting
ASNs. Private/BDIX destination IPs are labelled "Local / BDIX server".
The Destination Traffic page groups by service, shows the top services with
their share, and search matches service names (try `youtube`).
