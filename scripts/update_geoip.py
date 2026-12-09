"""Download or refresh the offline IP geolocation database used by the SOC overview map.

    python scripts/update_geoip.py            # this month's DB-IP City Lite (falls back to last month)
    python scripts/update_geoip.py --month 2026-12

Source: DB-IP "IP to City Lite" (.mmdb), free under CC BY 4.0. The dashboard shows the required
"IP Geolocation by DB-IP" credit. DB-IP publishes a new file each month. Only the database file is
downloaded; no IP addresses from this project are ever sent anywhere.
"""
import argparse
import gzip
import shutil
import sys
import tempfile
from datetime import date
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "data" / "geo" / "dbip-city-lite.mmdb"
URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"


def months_to_try(explicit):
    if explicit:
        return [explicit]
    t = date.today()
    prev = date(t.year - (t.month == 1), 12 if t.month == 1 else t.month - 1, 1)
    return [t.strftime("%Y-%m"), prev.strftime("%Y-%m")]


def download(month):
    url = URL.format(month=month)
    req = Request(url, headers={"User-Agent": "soc-dashboard-geoip-updater"})
    with urlopen(req, timeout=60) as resp, tempfile.NamedTemporaryFile(delete=False, suffix=".mmdb.gz") as tmp:
        shutil.copyfileobj(resp, tmp)
        return Path(tmp.name)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--month", help="YYYY-MM (default: current month, then previous)")
    args = ap.parse_args()
    for month in months_to_try(args.month):
        try:
            print(f"Downloading DB-IP City Lite {month} ...")
            gz = download(month)
        except (HTTPError, URLError, OSError) as exc:
            print(f"  not available: {exc}")
            continue
        DEST.parent.mkdir(parents=True, exist_ok=True)
        part = DEST.with_suffix(".mmdb.part")
        try:
            with gzip.open(gz, "rb") as src, open(part, "wb") as dst:
                shutil.copyfileobj(src, dst)
            sys.path.insert(0, str(ROOT / "dashboard"))
            import geoip                                    # validate before replacing the old file
            r = geoip.MMDBReader(part)
            ok = r.lookup("8.8.8.8") is not None
            r.close()
            if not ok:
                raise geoip.MMDBError("sanity lookup failed")
            part.replace(DEST)                              # old copy is replaced, not kept
        finally:
            gz.unlink(missing_ok=True)
            part.unlink(missing_ok=True)
        print(f"Installed {DEST.relative_to(ROOT)} ({DEST.stat().st_size // (1024 * 1024)} MB). "
              "The dashboard picks it up without a restart.")
        return 0
    print("No database could be downloaded.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
