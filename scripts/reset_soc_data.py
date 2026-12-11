#!/usr/bin/env python3
"""Clear the SOC's attack/test data for a fresh simulation run.

Wipes the DNS query logs, the detection alerts, and the runtime stores that fill the
SOC console (http://127.0.0.1:9000) and the website's "Recent DNS test events"
(http://127.0.0.1:5173). Keeps your accounts, your simulated Technitium zone, the
analyst/gateway credentials, and integration settings.

    scripts/reset_soc_data.py            # ask first, then clear
    scripts/reset_soc_data.py --yes      # no prompt
    scripts/reset_soc_data.py --keep-logs --yes   # keep DNS logs, clear only alerts/events

After it runs, restart the detector so the console reloads empty:
    bash scripts/soc.sh restart detector
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
TECHNITIUM_LOGS = ROOT / "infra" / "technitium-elk" / "data" / "dns_logs"
ALERTS = ROOT / "data" / "processed" / "week4_unified_alerts.json"
CONFIRMED = ROOT / "data" / "confirmed_impacts.json"
STORE_DIR = ROOT / "dashboard" / "data"

# Runtime stores to empty → (filename, empty "records" value). dns_zones.json, analysts.json,
# gateway-*.json and response_integrations.json are deliberately NOT listed, so your simulated
# domain, logins and settings survive the reset.
EMPTY_STORES = {
    "alert_management.json": {},
    "triage_cases.json": {"cases": {}, "escalations": {}, "close_requests": {}, "handover_acks": []},
    "audit_log.json": [],
    "dns_test_events.json": [],
}
EMPTY_ALERTS = {"generated": None, "total_queries_analyzed": 0, "total_alerts": 0, "alerts": []}


def _remove_logs(folder):
    removed = 0
    for log in folder.glob("*.log"):
        try:
            log.unlink()
            removed += 1
        except OSError as exc:
            print(f"  could not remove {log}: {exc}", file=sys.stderr)
    return removed


def _write(path, records_value):
    try:
        existing = json.loads(path.read_text(encoding="utf-8"))
        version = existing.get("schema_version", 1) if isinstance(existing, dict) else 1
    except (OSError, ValueError):
        version = 1
    path.write_text(json.dumps({"schema_version": version, "records": records_value}, indent=2),
                    encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    parser.add_argument("--keep-logs", action="store_true", help="keep the DNS query logs")
    args = parser.parse_args()

    print("This will clear:")
    if not args.keep_logs:
        print("  - DNS query logs (data/raw + Technitium's dns_logs)")
    print("  - detection alerts (data/processed/week4_unified_alerts.json)")
    print("  - SOC stores: alerts, triage, audit log, DNS test events")
    print("  - confirmed impacts (the Critical confirmations)")
    print("It keeps your accounts, your simulated zone, logins and settings.")
    if not args.yes:
        if input("Proceed? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Cancelled.")
            return 0

    if not args.keep_logs:
        n = _remove_logs(RAW) + (_remove_logs(TECHNITIUM_LOGS) if TECHNITIUM_LOGS.is_dir() else 0)
        print(f"  removed {n} log file(s)")

    if ALERTS.exists():
        ALERTS.write_text(json.dumps(EMPTY_ALERTS, indent=2), encoding="utf-8")
        print("  reset the alert file")

    for name, empty in EMPTY_STORES.items():
        path = STORE_DIR / name
        if path.exists():
            _write(path, empty)
    print(f"  reset {sum((STORE_DIR / n).exists() for n in EMPTY_STORES)} SOC store(s)")

    CONFIRMED.write_text(json.dumps({"records": []}, indent=2), encoding="utf-8")
    print("  cleared confirmed impacts")

    print("\nDone. Now restart the detector so the console reloads empty:")
    print("    bash scripts/soc.sh restart detector")
    print("Then run a fresh attack, e.g.:")
    print("    cd attacks && DOMAIN=mptc.gov.kh ./run-attack.sh 127.0.0.1 severity-demo")
    return 0


if __name__ == "__main__":
    sys.exit(main())
