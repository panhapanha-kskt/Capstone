"""Offline IP geolocation for the SOC overview map (dashboard/geoip.py)."""
import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "dashboard"))
import geoip  # noqa: E402


# ── a tiny hand-built .mmdb: IPv4 tree, 24-bit records, one network 8.0.0.0/8 ──
def _str(s):
    b = s.encode()
    return bytes([0x40 | len(b)]) + b


def _map(pairs):
    out = bytes([0xE0 | len(pairs)])
    for k, v in pairs:
        out += _str(k) + v
    return out


def _uint(n, typ):            # typ 5 = uint16, 6 = uint32
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    return bytes([(typ << 5) | len(b)]) + b


def _double(x):
    return bytes([0x68]) + struct.pack(">d", x)


def build_mmdb(path):
    # tree: 8 nodes walk the bits of 8 = 00001000; leaf at depth 8 -> data record 0
    node_count = 8
    record = _map([("city", _map([("names", _map([("en", _str("Testville"))]))])),
                   ("country", _map([("iso_code", _str("TV")), ("names", _map([("en", _str("Testland"))]))])),
                   ("location", _map([("latitude", _double(12.5)), ("longitude", _double(-45.25))]))])
    data_ptr = node_count + 16                       # first byte of the data section
    tree = b""
    bits = [0, 0, 0, 0, 1, 0, 0, 0]
    for i, bit in enumerate(bits):
        nxt = i + 1 if i + 1 < node_count else data_ptr
        left, right = (nxt, node_count) if bit == 0 else (node_count, nxt)
        tree += left.to_bytes(3, "big") + right.to_bytes(3, "big")
    meta = _map([("node_count", _uint(node_count, 6)), ("record_size", _uint(24, 5)),
                 ("ip_version", _uint(4, 5)), ("build_epoch", bytes([0x04, 0x02]) + (1764547200).to_bytes(4, "big")),
                 ("database_type", _str("Test-City"))])
    path.write_bytes(tree + b"\x00" * 16 + record + geoip.MMDBReader.META_MARKER + meta)


@pytest.fixture()
def locator(tmp_path):
    db = tmp_path / "test.mmdb"
    build_mmdb(db)
    sites = tmp_path / "sites.json"
    sites.write_text(json.dumps({"sites": [
        {"name": "HQ Lab", "city": "Phnom Penh", "country": "Cambodia", "lat": 11.5564, "lon": 104.9282,
         "cidrs": ["10.0.0.0/8", "192.168.0.0/16"]},
        {"name": "SOC Floor", "city": "Phnom Penh", "country": "Cambodia", "lat": 11.56, "lon": 104.93,
         "cidrs": ["10.20.0.0/16"]}]}))
    return geoip.GeoLocator(db_path=db, sites_path=sites)


def test_reader_finds_public_ip(locator):
    g = locator.locate("8.8.8.8")
    assert g == {"kind": "public", "city": "Testville", "country": "Testland", "country_code": "TV",
                 "lat": 12.5, "lon": -45.25}
    assert locator.locate("9.9.9.9") == {"kind": "unknown", "reason": "not in database"}
    assert locator.db_info()["available"] is True


def test_private_ips_use_site_list_longest_prefix(locator):
    assert locator.locate("192.168.197.135")["site"] == "HQ Lab"
    assert locator.locate("10.20.3.4")["site"] == "SOC Floor"        # /16 beats /8
    assert locator.locate("172.18.0.2") == {"kind": "internal"}      # no matching site: never sent to the DB


def test_documentation_ranges_are_reserved_outside_demo(locator):
    assert locator.locate("203.0.113.77") == {"kind": "reserved"}
    demo = locator.locate("203.0.113.77", demo=True)
    assert demo["kind"] == "synthetic" and demo["city"] == "São Paulo"


def test_demo_synthetic_ips_are_documentation_only():
    import ipaddress
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for ip in geoip.DEMO_PUBLIC_CLIENTS:
        assert any(ipaddress.ip_address(ip) in n for n in doc), ip


def test_missing_database_and_sites_degrade(tmp_path):
    loc = geoip.GeoLocator(db_path=tmp_path / "none.mmdb", sites_path=tmp_path / "none.json")
    assert loc.locate("8.8.8.8") == {"kind": "unknown", "reason": "database not installed"}
    assert loc.locate("192.168.1.1") == {"kind": "internal"}
    assert loc.db_info()["available"] is False
    assert loc.locate("not-an-ip") == {"kind": "invalid"}


def test_summary_groups_feed_and_puts_external_first(locator):
    feed = [{"client": "10.0.0.14", "severity": "High", "is_new": True, "time": "2026-12-05T10:00"},
            {"client": "10.0.0.14", "severity": "Medium", "is_new": False, "time": "2026-12-05T11:00"},
            {"client": "8.8.8.8", "severity": "Medium", "is_new": True, "time": "2026-12-05T09:00"},
            {"client": None, "severity": "High"}]
    out = geoip.geo_summary(feed, locator)
    assert [p["ip"] for p in out["points"]] == ["8.8.8.8", "10.0.0.14"]
    hq = out["points"][1]
    assert (hq["alerts"], hq["new"], hq["max_severity"], hq["last_seen"]) == (2, 1, "High", "2026-12-05T11:00")
    assert out["attribution"]["text"] == "IP Geolocation by DB-IP"
    assert out["sites"][0]["cidrs"] == ["10.0.0.0/8", "192.168.0.0/16"]


def test_repo_site_list_is_valid():
    sites = geoip.load_sites(geoip.SITES_FILE)
    assert sites and sites[0]["name"] == "HQ Lab" and sites[0]["city"] == "Phnom Penh"


def test_world_map_asset_is_offline_and_complete():
    p = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "geo" / "world-110m.json"
    world = json.loads(p.read_text(encoding="utf-8"))
    assert world["top"] == 84 and len(world["paths"]) > 150
    assert all(c["d"].startswith("M") for c in world["paths"])
