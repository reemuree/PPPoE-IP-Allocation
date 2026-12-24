# Upgrade guide (Docker / CasaOS) — বাংলা + simple English

## আপনার ডাটা নিরাপদ থাকবে
`.env`, SQLite database (`instance/app.db`), `secret_key` ও `instance/` folder **ZIP-এ নেই**। Upgrade-এ এগুলো ছুঁতে হবে না।
(The ZIP has no `.env`, database, secret key or credentials. Your own copies stay as they are.)

## ধাপ (Docker Compose)
1. **Backup** (নিরাপত্তার জন্য):
   ```bash
   cp -a instance instance.backup-$(date +%F)
   cp .env .env.backup
   ```
2. পুরোনো project folder-এর উপর নতুন ZIP **extract** করুন। শুধু source file বদলাবে; `.env` ও `instance/` যেমন আছে তেমনই থাকবে।
   *(Extract the new ZIP over the project folder. Do not delete `.env` or `instance/`.)*
3. `.env.example` থেকে নতুন লাইনটি আপনার **নিজের `.env`-এ** যোগ করুন (ঐচ্ছিক, না দিলেও default `0`):
   ```
   ENABLE_ROUTER_WRITES=0
   ```
4. Rebuild ও restart:
   ```bash
   docker compose build --no-cache
   docker compose up -d
   ```
   **CasaOS:** App → ⋯ → Settings/Update থেকে image rebuild করুন, অথবা terminal-এ উপরের দুই command চালান। Volume/`instance` mapping বদলাবেন না।
5. Login করে **Routing → Routing Manager** খুলুন। নতুন install-এ list name ফাঁকা থাকবে; আগে `INTERNET` সেভ থাকলে সেটি থাকবে, কিন্তু mode **Preview**।

## Router-এ লেখা কীভাবে চালু করবেন (ইচ্ছা হলে)
* Default: **কিছুই লেখা হয় না।** Preview কাজ করে।
* লেখার জন্য: `.env`-এ `ENABLE_ROUTER_WRITES=1` ও `ENABLE_DESTINATION_MONITOR=1`, তারপর `docker compose up -d`। Router API user-এর `write` policy লাগবে।
* প্রথমে Preview দেখুন → **Apply now** দিয়ে ছোট batch পরীক্ষা করুন → ঠিক থাকলে Mode = **Auto Sync**।
* জরুরি বন্ধ: `ENABLE_ROUTER_WRITES=0` করে restart, অথবা Rollback ট্যাবে app-owned entry মুছুন। (Entries নিজেও timeout-এ মুছে যায়।)

## Rollback (পুরোনো version-এ ফেরা)
```bash
docker compose down
cp -a instance.backup-YYYY-MM-DD/. instance/   # শুধু দরকার হলে
# পুরোনো ZIP দিয়ে source ফিরিয়ে docker compose up -d --build
```
নতুন settings key (`routing_manager`, ও migration হলে `routing_manager_backup_pre_v2`) পুরোনো version উপেক্ষা করে; নতুন table `routing_audit` যোগ হয়, কিছু মোছা হয় না।

## Quick check
* Logs-এ: `Routing auto-sync thread started`
* Routing Manager-এর উপরের banner: *Router writes are OFF* (default) বা *Mode is Preview*।


## Notun update: Probable Service + professional UI

- Destination Traffic-e ekhon ASN-er pashapashi **probable service** dekhabe —
  YouTube, Facebook, WhatsApp, Netflix, BDIX/local server ityadi.
- **Zero-change:** MikroTik-e kichu change korte hobe na, user-er DNS-eo na.
  Label ashe ASN organization + reverse-DNS hostname hint theke, app-er
  bhetorei. Prottek label-e confidence thakbe (high / medium / low), karon
  eta probable service, exact site-er proman na.
- Reverse-DNS lookup bondho korte chaile `.env`-te `SERVICE_RDNS=0` din,
  tokhon shudhu ASN diye label hobe.
- UI/UX notun kore sajano hoyeche: professional sidebar, Destination
  Traffic-e top-services hero, service chip, ar mobile-e bottom navigation.
- Upgrade: ager motoi `.env` ar `instance/` folder rekhe notun code bosan,
  tarpor `docker compose up -d --build`.

## Notun update: Looking Glass + storage bounds

- Sidebar-e notun **Looking Glass** section: MikroTik theke traceroute kore
  AS path dekhabe (Padma -> Upstream -> Transit/IX -> destination ASN),
  peer change highlight shoho. Domain/IP search, PPPoE user search, ar
  Destination Traffic theke prottek destination-e **Trace path** button.
- Mode select kora jabe UI-er Options theke ba `.env` theke
  (`LOOKING_GLASS_MODE=off|on_demand|on_demand_auto`). Default:
  on-demand + top 5 destination proti 30 minute auto trace.
  UI-te save kora option `.env`-er upor jitbe.
- Router API user-e RouterOS **test** policy lagbe traceroute-er jonno.
  ISP2/BDIX path dekhte Source-e oi interface select korun.
- **Storage full howar chance bondho kora hoyeche:**
  - Docker container log ekhon compose-e capped: 10 MB x 3 file = max 30 MB
    (age rotation chilo na, log bhorti hoye disk full hote parto).
  - PPPoE connect/disconnect event `EVENT_RETENTION_DAYS` (default 90 din)
    er beshi purono hole protidin auto-delete hobe.
  - Trace history max 500-ta / 30 din (Options theke bodlano jay).
  - Looking Glass page-er Storage card-e database size ar count dekha jabe.
- Upgrade: `.env` ar `instance/` rekhe notun code bosan, tarpor
  `docker compose up -d --build`. Log rotation karjokor hote container
  recreate lagbe, ja ei command-ei hobe.
