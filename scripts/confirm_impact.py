#!/usr/bin/env python3
"""Record or clear a trusted impact confirmation for a domain.

This is the ONLY way an alert becomes Critical (see docs/SEVERITY_POLICY.md). A confirmation
is a recorded analyst / incident-response decision that real harm occurred — data
exfiltration, service impairment, or integrity loss — not attacker-controlled DNS data.
The SOC overlays it on every alert load, so alerts for that domain show as Critical.

    # Mark a domain as a confirmed incident (→ Critical in the SOC):
    scripts/confirm_impact.py add mptc.gov.kh \
        --kind exfiltration --evidence "IR-42: 2.1 MB left via TXT tunnel"

    scripts/confirm_impact.py list
    scripts/confirm_impact.py clear mptc.gov.kh      # or: clear --all
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STORE = ROOT / "data" / "confirmed_impacts.json"
KINDS = ("exfiltration", "service_impairment", "integrity_loss")


def _load():
    try:
        data = json.loads(STORE.read_text(encoding="utf-8"))
        records = data.get("records")
        return records if isinstance(records, list) else []
    except (OSError, ValueError):
        return []


def _save(records):
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(json.dumps({"records": records}, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add", help="confirm impact for a domain (raises it to Critical)")
    add.add_argument("domain")
    add.add_argument("--kind", choices=KINDS, default="exfiltration")
    add.add_argument("--evidence", required=True, help="what was confirmed (case id, what left, etc.)")
    add.add_argument("--source", default="analyst", help="who confirmed it (default: analyst)")
    clear = sub.add_parser("clear", help="remove a confirmation")
    clear.add_argument("domain", nargs="?")
    clear.add_argument("--all", action="store_true")
    sub.add_parser("list", help="show current confirmations")
    args = parser.parse_args()

    records = _load()
    if args.cmd == "list":
        if not records:
            print("No confirmed impacts. Alerts stay Low/Medium/High until you add one.")
        for r in records:
            print(f"  {r.get('domain'):<28} {r.get('kind'):<18} {r.get('status')}  "
                  f"{r.get('source')}  {r.get('at')}\n      {r.get('evidence')}")
        return 0

    if args.cmd == "add":
        domain = args.domain.strip().lower().rstrip(".")
        records = [r for r in records if r.get("domain") != domain]
        records.append({
            "domain": domain,
            "source": args.source.strip() or "analyst",
            "status": "confirmed",
            "kind": args.kind,
            "evidence": args.evidence.strip(),
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        _save(records)
        print(f"Confirmed {args.kind} for {domain}. Its alerts become Critical on the next SOC "
              f"refresh (send a lookup from Input Domain, or restart the SOC).")
        return 0

    if args.cmd == "clear":
        if args.all:
            _save([])
            print("Cleared all confirmed impacts.")
            return 0
        if not args.domain:
            print("Give a domain to clear, or --all.", file=sys.stderr)
            return 2
        domain = args.domain.strip().lower().rstrip(".")
        kept = [r for r in records if r.get("domain") != domain]
        _save(kept)
        print(f"Cleared {domain}." if len(kept) != len(records) else f"{domain} was not confirmed.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
