#!/usr/bin/env python3
"""One-time OLT SNMP probe — run once on the server, send olt-probe.txt back.

    python3 olt_probe.py <OLT-IP> [community]

Light by design: a few bulk walks, and the report keeps only counts plus
the first 3 sample values per column (no full ONU dump). Read-only.
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import olt_monitor as om
from snmp_client import SnmpClient, SnmpError


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    host = sys.argv[1]
    community = sys.argv[2] if len(sys.argv) > 2 else "public"
    lines: list[str] = [f"OLT probe: {host} community={'*' * len(community)}"]

    def show(title: str, value) -> None:
        lines.append(f"{title}: {value!r}")

    try:
        with SnmpClient(host, community, timeout=3.0, retries=1) as snmp:
            scalars = snmp.get([om.OID_SYS_DESCR, om.OID_SYS_NAME, om.OID_SYS_UPTIME,
                                om.OID_CPU, om.OID_MEM, om.OID_OLT_NAME, om.OID_OLT_TEMP])
            for oid, val in scalars.items():
                show(oid, om.as_text(val) if isinstance(val, bytes) else val)

            tables = [("AUTH (ONU list)", om.AUTH_COLS), ("OPM (ONU optical)", om.OPM_COLS),
                      ("OLT_RX (upstream power)", om.OLT_RX_COLS),
                      ("PON_DDM (module)", om.PON_DDM_COLS),
                      ("UP_LINK", om.UP_LINK_COLS), ("UP_BYTES", om.UP_BYTES_COLS),
                      ("UP_OPT (uplink SFP)", om.UP_OPT_COLS)]
            for title, cols in tables:
                keys = list(cols)
                try:
                    rows = snmp.walk_columns([cols[k] for k in keys], max_repetitions=25)
                except SnmpError as exc:
                    lines.append(f"\n[{title}] walk failed: {exc}")
                    continue
                lines.append(f"\n[{title}] rows={len(rows)}")
                for k in keys:
                    values = [r.get(cols[k]) for r in rows]
                    present = [v for v in values if v is not None]
                    samples = [om.as_text(v) if isinstance(v, bytes) else v
                               for v in present[:3]]
                    extra = ""
                    if k in ("line_status", "status", "link"):
                        extra = f" value-counts={dict(Counter(present))}"
                    lines.append(f"  {k} ({cols[k]}): present={len(present)}/{len(rows)}"
                                 f" samples={samples}{extra}")
    except SnmpError as exc:
        lines.append(f"\nFAILED: {exc}")
        lines.append("Check: OLT IP reachable from this server, SNMP on, "
                     "community matches the Read-Only one.")
    out = Path("olt-probe.txt")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved to {out.resolve()} — send this file back.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
