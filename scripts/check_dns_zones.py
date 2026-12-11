#!/usr/bin/env python3
"""Live check of the DNS Test Lab zone automation against the real Technitium server.

Creates a throwaway zone (copied from the template zone, default cadt.edu.kh), adds an
A record, resolves it through Technitium's DNS port, then deletes the zone. Prints the
time of every step. Needs TECHNITIUM_API_KEY in the environment or in the project's .env.

    /home/Panha/dns-venv/bin/python3 scripts/check_dns_zones.py
    /home/Panha/dns-venv/bin/python3 scripts/check_dns_zones.py --zone mytest.example --keep
"""
import argparse
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dashboard"))

import server  # noqa: E402
import technitium_zones as tz  # noqa: E402


def step(label, fn):
    started = time.perf_counter()
    try:
        result = fn()
    except tz.TechnitiumError as exc:
        print(f"  FAIL  {label}: {exc}")
        raise SystemExit(1) from None
    print(f"  ok    {label:<44} {(time.perf_counter() - started) * 1000:8.1f} ms")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--zone", help="zone to create (default: a random *.dnsguard-check.test name)")
    parser.add_argument("--ip", default="192.0.2.55", help="address for the test A record")
    parser.add_argument("--keep", action="store_true", help="leave the zone in Technitium afterwards")
    args = parser.parse_args()

    zone = (args.zone or f"z{secrets.token_hex(3)}.dnsguard-check.test").lower().rstrip(".")
    resolver = server.dns_test_resolver_address()
    print(f"Technitium API {tz.api_url()} · DNS {resolver[0]}:{resolver[1]} · "
          f"template {tz.template_zone()} · zone {zone}")
    if not tz.is_configured():
        print("  FAIL  TECHNITIUM_API_KEY is not set (environment or .env).")
        return 1

    zones = step("list zones", tz.list_zone_names)
    if zone in zones:
        print(f"  FAIL  {zone} already exists in Technitium; pick another --zone.")
        return 1
    if tz.template_zone() not in zones:
        print(f"  note  template zone {tz.template_zone()} not found: default records will be used")

    created = False
    try:
        result = step("create zone + copy template records", lambda: tz.create_zone(zone))
        created = True
        print(f"        copied {result['copied']} records from {result['template'] or 'defaults'}, "
              f"skipped {result['skipped']}")
        records = step("read zone records", lambda: tz.zone_records(zone))
        for record in records:
            print(f"        {record['name']:<40} {record['type']:<6} {record['value']}")

        name = f"check.{zone}"
        step(f"add A {name}", lambda: tz.add_record(zone, name, "A", "60", {"ipAddress": args.ip}))
        lookup = step("resolve it through Technitium DNS",
                      lambda: server.perform_dns_test_lookup(name, "A"))
        ok = lookup["status"] == "resolved" and args.ip in lookup["records"]
        print(f"  {'ok  ' if ok else 'FAIL'}  answer: {lookup['status']} {lookup['records'] or lookup['message']}")
        if not ok:
            return 1
        step(f"delete A {name}", lambda: tz.delete_record(zone, name, "A", {"ipAddress": args.ip}))
    finally:
        if created and not args.keep:
            step("delete zone", lambda: tz.delete_zone(zone))
    print("All steps passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
