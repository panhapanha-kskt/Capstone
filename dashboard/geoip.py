"""Offline IP geolocation for the SOC overview map.

Three sources, checked in this order:
  1. Site list (config/geo_sites.json): internal CIDR -> named site. Private addresses are never
     looked up in a geolocation database. SIEMs map them through an asset/network inventory
     (Splunk ES asset_lookup_by_cidr, Elastic enrich policy, Sentinel watchlist).
  2. Demo-only synthetic table: RFC 5737 documentation addresses with invented coordinates.
     Documentation addresses never route on the Internet, so demo data never points at a real owner.
  3. DB-IP City Lite (.mmdb, CC BY 4.0) for public addresses, read locally by the small MaxMind DB
     reader below. Nothing is sent over the network, and domains are never resolved here.

Run scripts/update_geoip.py to download or refresh the database (DB-IP publishes monthly).
"""
import ipaddress
import json
import mmap
import struct
import threading
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITES_FILE = ROOT / "config" / "geo_sites.json"
DB_DIR = ROOT / "data" / "geo"
DB_FILE = DB_DIR / "dbip-city-lite.mmdb"

ATTRIBUTION = {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}

# Demo only. RFC 5737 ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) with invented places.
DEMO_SYNTHETIC = {
    "192.0.2.44":     {"city": "Frankfurt", "country": "Germany", "country_code": "DE", "lat": 50.11, "lon": 8.68},
    "198.51.100.23":  {"city": "Singapore", "country": "Singapore", "country_code": "SG", "lat": 1.35, "lon": 103.82},
    "203.0.113.77":   {"city": "São Paulo", "country": "Brazil", "country_code": "BR", "lat": -23.55, "lon": -46.63},
    "198.51.100.140": {"city": "Ashburn", "country": "United States", "country_code": "US", "lat": 39.04, "lon": -77.49},
    "203.0.113.9":    {"city": "Seoul", "country": "South Korea", "country_code": "KR", "lat": 37.57, "lon": 126.98},
}
DEMO_PUBLIC_CLIENTS = list(DEMO_SYNTHETIC)

# Internal address space (RFC 1918, carrier-grade NAT, IPv6 unique-local). Python's is_private also
# covers documentation and benchmark ranges, which are "reserved", not internal hosts.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


# ── MaxMind DB (.mmdb) reader ─────────────────────────────────────────────
# Format: https://maxmind.github.io/MaxMind-DB/  (binary search tree + typed data section)
class MMDBError(Exception):
    pass


class MMDBReader:
    META_MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        self._fh = open(path, "rb")
        self._buf = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
        start = self._buf.rfind(self.META_MARKER)
        if start < 0:
            raise MMDBError("not a MaxMind DB file")
        meta_start = start + len(self.META_MARKER)
        self.metadata, _ = self._decode(meta_start, meta_start)
        self.node_count = self.metadata["node_count"]
        self.record_size = self.metadata["record_size"]
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"unsupported record size {self.record_size}")
        self.ip_version = self.metadata["ip_version"]
        self._node_bytes = self.record_size * 2 // 8
        self._tree_size = self._node_bytes * self.node_count
        self._data_start = self._tree_size + 16
        self._ipv4_start = None

    def close(self):
        self._buf.close()
        self._fh.close()

    def _read_node(self, node, bit):
        off = node * self._node_bytes
        b = self._buf
        if self.record_size == 24:
            o = off + bit * 3
            return int.from_bytes(b[o:o + 3], "big")
        if self.record_size == 28:
            mid = b[off + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | int.from_bytes(b[off:off + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(b[off + 4:off + 7], "big")
        o = off + bit * 4
        return int.from_bytes(b[o:o + 4], "big")

    def _start_node(self, bits):
        if self.ip_version == 6 and bits == 32:
            if self._ipv4_start is None:
                node = 0
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._read_node(node, 0)
                self._ipv4_start = node
            return self._ipv4_start
        return 0

    def lookup(self, ip):
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self.ip_version == 4:
            return None
        bits = 32 if addr.version == 4 else 128
        value = int(addr)
        node = self._start_node(bits)
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._read_node(node, (value >> (bits - 1 - i)) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MMDBError("invalid search tree")
        offset = node - self.node_count + self._tree_size
        result, _ = self._decode(offset, self._data_start)
        return result

    def _decode(self, off, base):
        b = self._buf
        ctrl = b[off]
        off += 1
        typ = ctrl >> 5
        if typ == 1:                                   # pointer
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                ptr = (vvv << 8) | b[off]; off += 1
            elif ss == 1:
                ptr = ((vvv << 16) | int.from_bytes(b[off:off + 2], "big")) + 2048; off += 2
            elif ss == 2:
                ptr = ((vvv << 24) | int.from_bytes(b[off:off + 3], "big")) + 526336; off += 3
            else:
                ptr = int.from_bytes(b[off:off + 4], "big"); off += 4
            value, _ = self._decode(base + ptr, base)
            return value, off
        if typ == 0:                                   # extended type
            typ = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size >= 29:
            n = size - 28
            extra = int.from_bytes(b[off:off + n], "big")
            off += n
            size = {29: 29, 30: 285, 31: 65821}[ctrl & 0x1F] + extra
        if typ == 2:
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if typ == 3:
            return struct.unpack(">d", b[off:off + 8])[0], off + 8
        if typ == 4:
            return bytes(b[off:off + size]), off + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], "big"), off + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                out[k] = v
            return out, off
        if typ == 8:
            raw = int.from_bytes(b[off:off + size], "big") if size else 0
            if size == 4 and raw & 0x80000000:
                raw -= 1 << 32
            return raw, off + size
        if typ == 11:
            out = []
            for _ in range(size):
                v, off = self._decode(off, base)
                out.append(v)
            return out, off
        if typ == 14:
            return bool(size), off
        if typ == 15:
            return struct.unpack(">f", b[off:off + 4])[0], off + 4
        raise MMDBError(f"unsupported data type {typ}")


# ── site list ─────────────────────────────────────────────────────────────
def load_sites(path=None):
    """[{name, city, country, lat, lon, cidrs:[ip_network]}]; a missing or broken file means no sites."""
    p = Path(path or SITES_FILE)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    sites = []
    for s in raw.get("sites", []):
        try:
            nets = [ipaddress.ip_network(c, strict=False) for c in s.get("cidrs", [])]
            sites.append({"name": str(s["name"]), "city": str(s.get("city", "")),
                          "country": str(s.get("country", "")), "lat": float(s["lat"]),
                          "lon": float(s["lon"]), "cidrs": nets})
        except (KeyError, TypeError, ValueError):
            continue
    return sites


def match_site(ip, sites):
    addr = ipaddress.ip_address(ip)
    best = None
    for s in sites:
        for net in s["cidrs"]:
            if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[1].prefixlen):
                best = (s, net)
    return best


# ── resolver ──────────────────────────────────────────────────────────────
class GeoLocator:
    def __init__(self, db_path=None, sites_path=None):
        self.db_path = Path(db_path or DB_FILE)
        self.sites_path = Path(sites_path or SITES_FILE)
        self._lock = threading.Lock()
        self._reader = None
        self._reader_mtime = None
        self._sites = None
        self._sites_mtime = None

    def _db(self):
        try:
            mtime = self.db_path.stat().st_mtime
        except OSError:
            return None
        if self._reader is None or mtime != self._reader_mtime:
            try:
                reader = MMDBReader(self.db_path)
            except (OSError, MMDBError, KeyError, ValueError):
                return None
            old, self._reader, self._reader_mtime = self._reader, reader, mtime
            self._lookup_db.cache_clear()
            if old:
                old.close()
        return self._reader

    def sites(self):
        try:
            mtime = self.sites_path.stat().st_mtime
        except OSError:
            return []
        if self._sites is None or mtime != self._sites_mtime:
            self._sites, self._sites_mtime = load_sites(self.sites_path), mtime
        return self._sites

    def db_info(self):
        with self._lock:
            r = self._db()
        if not r:
            return {"available": False, "path": str(self.db_path.relative_to(ROOT)) if self.db_path.is_relative_to(ROOT) else str(self.db_path)}
        built = datetime.fromtimestamp(r.metadata.get("build_epoch", 0), timezone.utc)
        return {"available": True, "type": r.metadata.get("database_type"), "built": built.strftime("%Y-%m-%d")}

    @lru_cache(maxsize=4096)
    def _lookup_db(self, ip):
        r = self._reader
        rec = r.lookup(ip) if r else None
        if not rec:
            return None
        loc = rec.get("location") or {}
        if "latitude" not in loc:
            return None
        names = lambda k: ((rec.get(k) or {}).get("names") or {}).get("en", "")
        return {"city": names("city"), "country": names("country"),
                "country_code": (rec.get("country") or {}).get("iso_code", ""),
                "lat": round(loc["latitude"], 4), "lon": round(loc["longitude"], 4)}

    def locate(self, ip, demo=False):
        """{kind: site|synthetic|public|internal|reserved|unknown|invalid, ...location fields}"""
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return {"kind": "invalid"}
        s = str(addr)
        site = match_site(s, self.sites())
        if site:
            st, net = site
            return {"kind": "site", "site": st["name"], "city": st["city"], "country": st["country"],
                    "lat": st["lat"], "lon": st["lon"], "cidr": str(net)}
        if demo and s in DEMO_SYNTHETIC:
            return {"kind": "synthetic", **DEMO_SYNTHETIC[s]}
        if addr.is_loopback or addr.is_link_local or any(addr in n for n in INTERNAL_NETS if n.version == addr.version):
            return {"kind": "internal"}
        if not addr.is_global:
            return {"kind": "reserved"}
        with self._lock:
            if not self._db():
                return {"kind": "unknown", "reason": "database not installed"}
            try:
                hit = self._lookup_db(s)
            except (MMDBError, ValueError, IndexError):
                hit = None
        return {"kind": "public", **hit} if hit else {"kind": "unknown", "reason": "not in database"}


SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def geo_summary(feed, locator, demo=False):
    """Group the alert feed by client IP and attach a location to each."""
    by_ip = {}
    for f in feed:
        ip = f.get("client")
        if not ip:
            continue
        e = by_ip.setdefault(ip, {"ip": ip, "alerts": 0, "new": 0, "max_severity": None, "last_seen": None})
        e["alerts"] += 1
        if f.get("is_new"):
            e["new"] += 1
        sev = f.get("severity")
        if SEV_RANK.get(sev, 0) > SEV_RANK.get(e["max_severity"], 0):
            e["max_severity"] = sev
        t = f.get("time")
        if t and (e["last_seen"] is None or t > e["last_seen"]):
            e["last_seen"] = t
    points = []
    for e in by_ip.values():
        e["geo"] = locator.locate(e["ip"], demo=demo)
        points.append(e)
    # External sources (the map pins) first, then internal hosts; worst severity, then volume, inside each.
    outside = {"public": 0, "synthetic": 0, "unknown": 1, "reserved": 1, "site": 2, "internal": 2, "invalid": 3}
    points.sort(key=lambda p: (outside.get(p["geo"]["kind"], 3), -SEV_RANK.get(p["max_severity"], 0), -p["alerts"], p["ip"]))
    return {"points": points,
            "sites": [{"name": s["name"], "city": s["city"], "country": s["country"], "lat": s["lat"],
                       "lon": s["lon"], "cidrs": [str(c) for c in s["cidrs"]]} for s in locator.sites()],
            "database": locator.db_info(), "attribution": ATTRIBUTION, "demo": demo}
