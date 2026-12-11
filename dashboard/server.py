#!/usr/bin/env python3
"""
Live dashboard server for DNS Traffic Anomaly Detection.

What it does
  1. Watches the Technitium log folder for new or changed *.log files.
  2. When something changes, re-runs the same pipeline as scripts/run_pipeline.sh:
       extractor -> ML bridge -> detection engine -> monitoring
  3. Serves the newest results as JSON (/api/state) and the page (/).

It only reads and runs your existing modules. It changes none of them.
The integrated training console uses FastAPI and Uvicorn from the project requirements.

Run it where the pipeline already works (needs TensorFlow for the ML bridge):

    python dashboard/server.py
    python dashboard/server.py --watch infra/technitium-elk/data/dns_logs
    python dashboard/server.py --demo          # fake alerts, no models needed

Then open http://127.0.0.1:8000
"""

import argparse
import contextvars
import copy
import hashlib
import http.client
import ipaddress
import json
import mimetypes
import os
import random
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import autotriage  # noqa: E402  (dashboard/autotriage.py, stdlib only)
import evidence  # noqa: E402  (dashboard/evidence.py, stdlib only)
import geoip  # noqa: E402  (dashboard/geoip.py, stdlib only: offline IP geolocation)
import technitium_zones  # noqa: E402  (dashboard/technitium_zones.py, stdlib only)
import exporters  # noqa: E402  (dashboard/exporters.py, stdlib only)
import importlib.util as _ilu  # noqa: E402


def _load_pipeline_lock():
    """src/dns_detect/utils/pipeline_lock.py, loaded by path (stdlib only, no package imports)."""
    spec = _ilu.spec_from_file_location(
        "pipeline_lock", Path(__file__).resolve().parent.parent / "src/dns_detect/utils/pipeline_lock.py")
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PIPELINE_LOCK = _load_pipeline_lock()
DATA = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
MODELS = ROOT / "models"
TRAINING_GUI = HERE / "training-gui"
TRAINING_API_PORT = None
TRAINING_PROXY_TIMEOUT = 3600   # seconds per socket operation; big dataset uploads take a while

WEEK3 = DATA / "week3_features_all.json"
WEEK3_ML = DATA / "week3_features_with_ml.json"
ALERTS = DATA / "week4_unified_alerts.json"
CONFIRMED_IMPACTS = (ROOT / "data" / "confirmed_impacts.json")  # analyst/IR confirmations → Critical
MONITOR = DATA / "monitoring_report.json"
METADATA = MODELS / "training_metadata.json"

PATH_B_MODEL = "dns_trafficformer"
HISTORY_LIMIT = 120
FEED_LIMIT = 150


# ──────────────────────────────────────────────────────────────
# Pipeline steps (same commands as scripts/run_pipeline.sh)
# ──────────────────────────────────────────────────────────────
def pipeline_steps(zscore):
    py = sys.executable
    # Path B saves <name>.keras (autoencoder) or <name>_iforest.pkl (Isolation Forest); runs from
    # before Week 3 saved <name>.h5. path_b_predict picks the right one from the threshold file.
    path_b_ready = (
        any((MODELS / f"{PATH_B_MODEL}{suffix}").exists() for suffix in (".keras", ".h5", "_iforest.pkl"))
        and all((MODELS / n).exists() for n in (f"{PATH_B_MODEL}_threshold.json", f"{PATH_B_MODEL}_norm.json"))
    )
    bridge = [py, "-m", "dns_detect.fusion.bridge",
              "--week3", str(WEEK3), "--output", str(WEEK3_ML),
              "--weight-a", "0.6", "--weight-b", "0.4"]
    bridge += ["--path-b-model", PATH_B_MODEL] if path_b_ready else ["--no-path-b"]
    return [
        ("Extract features", [py, "-m", "dns_detect.features.extractor"], True),
        ("Score with ML models", bridge, True),
        ("Run detection rules", [py, "-m", "dns_detect.detection.engine",
                                 "--input", str(WEEK3_ML), "--output", str(ALERTS),
                                 "--zscore", str(zscore), "--csv"], True),
        ("Check drift", [py, "-m", "dns_detect.monitoring.monitor",
                         "--live", str(WEEK3_ML), "--alerts", str(ALERTS),
                         "--output", str(MONITOR)], False),  # informational, never fatal
    ]


# ──────────────────────────────────────────────────────────────
# Shared state
# ──────────────────────────────────────────────────────────────
class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.mode = "live"
        self.mode_generation = 0
        self.watch_dir = str(RAW)
        self.status = "starting"        # starting | idle | running | error
        self.step = ""
        self.error = ""
        self.capture_access = {
            "status": "unlinked",
            "allowed": False,
            "read_only": True,
            "organization_id": None,
            "message": "Link an active access token to connect this workspace to the SOC.",
        }
        self.started_at = time.time()
        self.last_run_at = None
        self.last_duration = None
        self.runs = 0
        self.history = []               # one point per pipeline run
        self.first_seen = {}            # alert fingerprint -> epoch first seen
        self.baseline_loaded = False
        self.alerts_mtime = None
        self.alerts_data = None
        self.version = 0
        self.poll_interval = 3.0  # reflects --interval, set from main()

    def bump(self):
        self.version += 1


STATE = State()
MODE_CHANGED = threading.Event()


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def fingerprint(a):
    # alert_id is a fresh uuid on every engine run, so identify an alert by what it says
    return "|".join(str(a.get(k, "")) for k in ("rule_name", "client_ip", "domain", "query_time")) \
        + "|" + str(a.get("description", ""))[:90]


def fp_hex(a):
    """Short stable hex id derived from fingerprint(). Used as the durable alert key
    for management records so it survives fresh pipeline-run UUIDs."""
    return hashlib.sha1(fingerprint(a).encode("utf-8")).hexdigest()[:16]


def _finite(obj):
    """NaN / ±inf → None so the browser can JSON.parse the state (Python's json writes bare NaN).
    The bridge leaves Path B scores empty for records without a window, and the detection
    engine copies them into alert details as float('nan')."""
    if isinstance(obj, float):
        return obj if obj == obj and obj not in (float("inf"), float("-inf")) else None
    if isinstance(obj, dict):
        return {k: _finite(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_finite(v) for v in obj]
    return obj


# ──────────────────────────────────────────────────────────────
# Persistent store (alert management, use-case prefs, incidents, audit)
# ──────────────────────────────────────────────────────────────
STORE_DIR = Path(os.environ.get("SOC_DASHBOARD_DATA_DIR") or (HERE / "data"))
STORE_FILES = {
    "alerts":   STORE_DIR / "alert_management.json",
    "usecases": STORE_DIR / "usecase_preferences.json",
    "incidents": STORE_DIR / "incident_records.json",
    "audit":    STORE_DIR / "audit_log.json",
    "analysts": STORE_DIR / "analysts.json",
    "config":   STORE_DIR / "response_integrations.json",
    "suppressions": STORE_DIR / "suppressions.json",
    "triage": STORE_DIR / "triage_cases.json",
    "enrich_cache": STORE_DIR / "enrichment_cache.json",
    "dns_test_events": STORE_DIR / "dns_test_events.json",
    "capture_binding": STORE_DIR / "capture_binding.json",
    "dns_zones": STORE_DIR / "dns_zones.json",
}
SCHEMA_VERSIONS = {k: 1 for k in STORE_FILES}
# MIGRATIONS[key][from_version] = fn(data) -> data at from_version + 1
MIGRATIONS = {}
TRIAGE_DEFAULT = {"cases": {}, "escalations": {}, "close_requests": {}, "handover_acks": []}
SCHEMA_VERSION = 1

VALID_STATUSES = ("Open", "Acknowledged", "Investigating", "Escalated", "Resolved", "Closed")
# Reopen = Resolved/Closed → Open
ALLOWED_TRANSITIONS = {
    "Open":          {"Acknowledged", "Investigating", "Escalated", "Closed"},
    "Acknowledged":  {"Investigating", "Escalated", "Resolved", "Closed"},
    "Investigating": {"Escalated", "Resolved", "Closed"},
    "Escalated":     {"Investigating", "Resolved", "Closed"},
    "Resolved":      {"Closed", "Open"},    # Open = Reopen
    "Closed":        {"Open"},               # Open = Reopen
}
VALID_BULK_ACTIONS = ("acknowledge", "assign", "status", "escalate", "close", "verdict", "clearverdict")
VALID_RESPONSE_ACTIONS = (
    "watchlist_ip", "mark_domain", "create_investigation_report",
    "export_evidence", "firewall_block_request", "endpoint_isolation_request",
)
NOTE_MAX_BYTES = 4096
# Analyst disposition. These become training labels via /api/feedback/export.
VALID_VERDICTS = ("true_positive", "benign_positive", "fp_model_logic", "fp_bad_data", "duplicate",
                  "undetermined", "false_positive")   # false_positive = legacy (before 2026-11-18)
FP_VERDICTS = frozenset({"false_positive", "fp_model_logic", "fp_bad_data"})
HIGH_SEVERITIES = ("High", "Critical")
CASE_PER_ALERT_AUDIT_MAX = 200
# Time to close-or-escalate targets (Tier 1 triage clock), separate from the ack clock above.
TRIAGE_SLA_SECONDS = {"Critical": 15 * 60, "High": 3600, "Medium": 4 * 3600, "Low": 8 * 3600}
VALID_SUPPRESSION_FIELDS = ("domain", "client_ip", "rule")
WORKFLOW = {"require_verdict": False}
# Time-to-acknowledge targets per severity (seconds); typical tiered SOC SLAs.
ACK_SLA_SECONDS = {"Critical": 15 * 60, "High": 15 * 60, "Medium": 60 * 60, "Low": 4 * 3600}

# Minimum analyst tier per write. Workflow control only: there is no login, so the actor is self-declared.
PERMISSIONS = {
    "note": 0, "acknowledge": 1, "assign": 1, "status": 1, "escalate": 1, "verdict": 1, "verdict_clear": 1,
    "claim": 1, "release": 1, "checklist": 1, "case_close": 1, "case_escalate": 1, "case_reopen": 1,
    "case_declare": 1, "handover_ack": 1,
    "incident_create": 1, "bulk": 1, "run": 2,
    "approve": 2, "suppress": 2, "incident_action": 2, "usecase_pref": 2, "force_claim": 2,
}


def role_tier(role):
    m = re.search(r"\d", str(role or ""))
    return int(m.group(0)) if m else 0

DEFAULT_ANALYSTS = [
    {"id": "analyst-1", "name": "SOC Analyst 1", "role": "Tier 1"},
    {"id": "analyst-2", "name": "SOC Analyst 2", "role": "Tier 1"},
    {"id": "senior-1",  "name": "Senior SOC Analyst", "role": "Tier 2"},
    {"id": "ir-lead",   "name": "Incident Response Lead", "role": "Tier 3"},
]


def _iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# Record types the DNS Test Lab can ask for, with their DNS type numbers.
DNS_TEST_RECORD_TYPES = {
    "A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "SOA": 6, "SRV": 33, "CAA": 257,
    "PTR": 12, "DNAME": 39, "NAPTR": 35, "SSHFP": 44, "TLSA": 52, "SVCB": 64, "HTTPS": 65, "URI": 256,
}
DNS_TEST_TYPE_NAMES = {number: name for name, number in DNS_TEST_RECORD_TYPES.items()}
DNS_TEST_RECORD_TYPE_ERROR = "Record type must be one of: " + ", ".join(DNS_TEST_RECORD_TYPES) + "."
DNS_TEST_RCODES = {1: "FormErr", 2: "ServFail", 3: "NXDomain", 4: "NotImp", 5: "Refused"}
DNS_TEST_TIMEOUT_S = 4


def dns_test_resolver_address():
    """(host, port) of the DNS server the Test Lab queries: the SOC's Technitium server."""
    value = os.environ.get("SOC_DNS_TEST_RESOLVER", "").strip() or "127.0.0.1:5353"
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("SOC_DNS_TEST_RESOLVER must look like 127.0.0.1:5353.")
    return host.strip("[]"), int(port)


def _dns_wire_name(message, offset):
    """Read a (possibly compressed) domain name. Returns (name, offset after it)."""
    labels, end, jumps = [], None, 0
    while True:
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            jumps += 1
            if jumps > 32:
                raise ValueError("compression loop")
            continue
        if length & 0xC0:
            raise ValueError("unsupported label type")
        offset += 1
        if length == 0:
            break
        labels.append(message[offset:offset + length].decode("ascii", "backslashreplace"))
        offset += length
    return ".".join(labels) or ".", (end if end is not None else offset)


def _dns_wire_rdata(message, offset, length, type_number):
    data = message[offset:offset + length]
    if len(data) != length:
        raise ValueError("truncated record")
    if type_number == 1 and length == 4:
        return str(ipaddress.IPv4Address(data))
    if type_number == 28 and length == 16:
        return str(ipaddress.IPv6Address(data))
    if type_number in (2, 5, 12, 39):
        return _dns_wire_name(message, offset)[0]
    if type_number == 15:
        return f"{int.from_bytes(data[:2], 'big')} {_dns_wire_name(message, offset + 2)[0]}"
    if type_number == 16:
        parts, position = [], 0
        while position < length:
            size = data[position]
            parts.append(data[position + 1:position + 1 + size].decode("utf-8", "backslashreplace"))
            position += 1 + size
        return '"' + "".join(parts) + '"'
    if type_number == 6:
        primary, position = _dns_wire_name(message, offset)
        mailbox, position = _dns_wire_name(message, position)
        numbers = [int.from_bytes(message[position + i:position + i + 4], "big") for i in range(0, 20, 4)]
        return f"{primary} {mailbox} " + " ".join(str(number) for number in numbers)
    if type_number == 33:
        priority, weight, port = (int.from_bytes(data[i:i + 2], "big") for i in (0, 2, 4))
        return f"{priority} {weight} {port} {_dns_wire_name(message, offset + 6)[0]}"
    if type_number == 44 and length >= 2:
        return f"{data[0]} {data[1]} {data[2:].hex().upper()}"
    if type_number == 52 and length >= 3:
        return f"{data[0]} {data[1]} {data[2]} {data[3:].hex().upper()}"
    if type_number == 256 and length >= 4:
        priority, weight = (int.from_bytes(data[i:i + 2], "big") for i in (0, 2))
        return f'{priority} {weight} "{data[4:].decode("utf-8", "backslashreplace")}"'
    if type_number == 35:
        order, preference = (int.from_bytes(data[i:i + 2], "big") for i in (0, 2))
        position, texts = 4, []
        for _ in range(3):
            size = data[position]
            texts.append(data[position + 1:position + 1 + size].decode("utf-8", "backslashreplace"))
            position += 1 + size
        replacement = _dns_wire_name(message, offset + position)[0]
        return f'{order} {preference} "{texts[0]}" "{texts[1]}" "{texts[2]}" {replacement}'
    if type_number == 257:
        tag_length = data[1]
        tag = data[2:2 + tag_length].decode("ascii", "backslashreplace")
        return f'{data[0]} {tag} "{data[2 + tag_length:].decode("utf-8", "backslashreplace")}"'
    return data.hex()


def _dns_wire_exchange(query, address):
    """Send one DNS query over UDP, falling back to TCP when the answer is truncated."""
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(DNS_TEST_TIMEOUT_S)
        udp.connect(address)
        udp.send(query)
        reply = udp.recv(4096)
    if len(reply) >= 12 and reply[:2] == query[:2] and not reply[2] & 0x02:
        return reply
    with socket.create_connection(address, timeout=DNS_TEST_TIMEOUT_S) as tcp:
        tcp.sendall(len(query).to_bytes(2, "big") + query)
        stream = tcp.makefile("rb")
        size = int.from_bytes(stream.read(2), "big")
        return stream.read(size)


def query_dns_server(domain, record_type, address, exchange=_dns_wire_exchange):
    """Ask the DNS server at address for domain/record_type. Returns (rcode, [record strings])."""
    type_number = DNS_TEST_RECORD_TYPES[record_type]
    question = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")
    ) + b"\x00" + type_number.to_bytes(2, "big") + b"\x00\x01"
    query = secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
    reply = exchange(query, address)
    try:
        if len(reply) < 12 or reply[:2] != query[:2] or not reply[2] & 0x80:
            raise ValueError("unexpected reply")
        rcode = reply[3] & 0x0F
        offset = 12
        for _ in range(int.from_bytes(reply[4:6], "big")):
            offset = _dns_wire_name(reply, offset)[1] + 4
        records = []
        for _ in range(int.from_bytes(reply[6:8], "big")):
            offset = _dns_wire_name(reply, offset)[1]
            if offset + 10 > len(reply):
                raise ValueError("truncated record")
            answer_type = int.from_bytes(reply[offset:offset + 2], "big")
            length = int.from_bytes(reply[offset + 8:offset + 10], "big")
            value = _dns_wire_rdata(reply, offset + 10, length, answer_type)
            if answer_type != type_number:
                value = f"{DNS_TEST_TYPE_NAMES.get(answer_type, f'TYPE{answer_type}')} {value}"
            records.append(value)
            offset += 10 + length
    except (IndexError, ValueError) as exc:
        raise OSError(f"the DNS server sent a reply that could not be read ({exc})") from exc
    return rcode, list(dict.fromkeys(records))


def normalize_dns_test_domain(value):
    if not isinstance(value, str):
        raise ValueError("Enter a domain name.")
    domain = value.strip().rstrip(".")
    if not domain or len(domain) > 253 or any(char.isspace() for char in domain):
        raise ValueError("Enter a valid domain name without a URL or path.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a domain name, not an IP address.")
    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Enter a valid internationalized domain name.") from exc
    labels = ascii_domain.split(".")
    # Service labels such as _dmarc or _sip._tcp start with an underscore.
    label_pattern = re.compile(r"^_?[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?$")
    if len(labels) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid fully qualified domain name.")
    return ascii_domain


def perform_dns_test_lookup(domain, record_type, query=None):
    """Resolve domain through the SOC's Technitium DNS server, so the query is also logged there."""
    if record_type not in DNS_TEST_RECORD_TYPES:
        raise ValueError(DNS_TEST_RECORD_TYPE_ERROR)
    address = dns_test_resolver_address()
    resolver_name = f"Technitium DNS ({address[0]}:{address[1]})"
    started = time.perf_counter()
    try:
        rcode, records = (query or query_dns_server)(domain, record_type, address)
    except OSError as exc:
        status, records = "resolver_error", []
        reason = "did not answer in time" if isinstance(exc, TimeoutError) else f"could not be queried: {exc}"
        message = f"{resolver_name} {reason}. Check that the Technitium server is running."
    else:
        if rcode == 0:
            status = "resolved" if records else "no_records"
            message = None if records else f"The domain exists but has no {record_type} record."
        elif rcode == 3:
            status, records, message = "not_found", [], "This domain does not exist (NXDomain)."
        else:
            status, records = "resolver_error", []
            message = f"{resolver_name} answered {DNS_TEST_RCODES.get(rcode, f'RCODE {rcode}')}."
    return {
        "domain": domain,
        "record_type": record_type,
        "status": status,
        "records": records,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        "message": message,
        "resolver": resolver_name,
    }


DNS_ZONE_LOCK = threading.Lock()


def _record_dns_test(organization_id, domain, record_type):
    """Run one DNS Test Lab lookup through Technitium and save it as a test event."""
    lookup = perform_dns_test_lookup(domain, record_type)
    event = {
        "id": f"dns-test-{uuid.uuid4().hex[:12]}",
        "organization_id": organization_id,
        "timestamp": _iso_now(),
        "domain": domain,
        "record_type": record_type,
        "status": lookup["status"],
        "records": lookup["records"],
        "latency_ms": lookup["latency_ms"],
        "message": lookup["message"],
        "source": "DNS Test Lab",
        "resolver": lookup.get("resolver"),
        "label": "DNS TEST LAB — SENT THROUGH TECHNITIUM",
    }
    current_store().add_dns_test_event(event)
    return lookup, event


def _wait_for_soc_receipt(name, timeout_s=2.0):
    """After a Technitium lookup, wait for the query to reach the SOC's log (pushed by the
    PushLogger app, or copied by the log watcher). Returns {"received", "ms"}."""
    started = time.perf_counter()
    # The listener names files by date; check both local and UTC dates around midnight.
    paths = {RAW / f"{datetime.now().strftime('%Y-%m-%d')}.log",
             RAW / f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.log"}
    needle = f"qname: {name.lower()};".encode()
    while True:
        for path in paths:
            try:
                with open(path, "rb") as handle:
                    handle.seek(max(0, path.stat().st_size - 65536))
                    if needle in handle.read().lower():
                        return {"received": True, "ms": round((time.perf_counter() - started) * 1000)}
            except OSError:
                pass
        if time.perf_counter() - started >= timeout_s:
            return {"received": False, "ms": None}
        time.sleep(0.02)


def _workspace_domain(organization_id):
    """The domain saved in the workspace's Settings, normalized, or ""."""
    document = _firestore_get_document("organizations", organization_id)
    domain = _firestore_value((document or {}).get("fields", {}), "domain", "") or ""
    try:
        return normalize_dns_test_domain(domain) if domain else ""
    except ValueError:
        return ""


def _claim_workspace_domain(organization_id, domain):
    """Save domain as the workspace's domain when it has none yet (never overwrites one)."""
    current = _workspace_domain(organization_id)
    if current:
        return current
    _firestore_patch_document("organizations", organization_id, {
        "domain": {"stringValue": domain},
        "domainStatus": {"stringValue": "pending_verification"},
    })
    return domain


def _workspace_zone(organization_id):
    """(zone, entry) of the Technitium zone this workspace created, or (None, None)."""
    for zone, entry in current_store().dns_zones().items():
        if entry.get("organization_id") == organization_id:
            return zone, entry
    return None, None


def _zone_is_reserved(zone):
    template = technitium_zones.template_zone()
    return zone == template or zone.endswith("." + template) or template.endswith("." + zone)


class ZoneConflict(ValueError):
    """The zone can't be created for this workspace (HTTP 409)."""


def _host_workspace_zone(organization_id, domain):
    """Create domain as this workspace's Technitium zone. Call with DNS_ZONE_LOCK held."""
    if "_" in domain:
        raise ValueError("A zone name can't contain underscores.")
    if domain != _workspace_domain(organization_id):
        raise ZoneConflict("Save this domain as your workspace domain first (Settings → Primary domain).")
    zone, _entry = _workspace_zone(organization_id)
    if zone:
        if zone == domain:
            raise ZoneConflict(f"{domain} is already hosted on Technitium.")
        raise ZoneConflict(f"Your workspace already hosts {zone}. Remove that zone first.")
    owners = current_store().dns_zones()
    taken_by_other = domain in owners and owners[domain].get("organization_id") != organization_id
    if _zone_is_reserved(domain) or taken_by_other or domain in technitium_zones.list_zone_names():
        raise ZoneConflict(f"{domain} is already in use on the SOC's DNS server "
                           "and can't be added to your workspace.")
    technitium_zones.ensure_logging_settings()  # Settings → Logging, as the SOC needs it
    result = technitium_zones.create_zone(domain)
    current_store().set_dns_zone(domain, {
        "organization_id": organization_id,
        "created_at": _iso_now(),
        "template": result["template"],
    })
    current_store().record_customer_action(
        "DNS_ZONE_CREATED", f"{organization_id} zone={domain}", actor="dnsguard-website")
    return result


DNS_ZONE_SYNC = {"interval_s": 0, "last_run": None, "created": [], "error": None}


def dns_zone_sync_once():
    """Make sure every subscribed workspace's saved domain is hosted on Technitium.

    Creates the zone for a workspace that has a domain but no zone yet, and re-creates a zone
    DNSGuard created that has gone missing from Technitium (e.g. after Technitium was reset).
    Returns the zones it created.
    """
    created = []
    if not technitium_zones.is_configured():
        return created
    changed = technitium_zones.ensure_logging_settings()
    if changed:
        print(f"[dns-zone-sync] restored Technitium logging settings: {', '.join(changed)}", flush=True)
    if not os.getenv("FIRESTORE_EMULATOR_HOST"):
        return created
    existing = technitium_zones.list_zone_names()
    for document in _firestore_collection_documents("organizations"):
        organization_id = document.get("name", "").rsplit("/", 1)[-1]
        domain = _workspace_domain(organization_id) if organization_id else ""
        if not domain:
            continue
        zone, _entry = _workspace_zone(organization_id)
        missing = zone == domain and domain not in existing
        if zone and not missing:
            continue
        try:
            if not _capture_access_state(organization_id).get("allowed"):
                continue
            with DNS_ZONE_LOCK:
                if missing:
                    current_store().set_dns_zone(domain, None)  # forget it, then host it again
                _host_workspace_zone(organization_id, domain)
            created.append(domain)
        except (ZoneConflict, ValueError):
            continue  # e.g. the domain belongs to another workspace: leave it to the customer
    return created


def dns_zone_sync_loop(interval_s):
    """Background loop: run dns_zone_sync_once every interval_s seconds."""
    DNS_ZONE_SYNC["interval_s"] = interval_s
    while True:
        try:
            created = dns_zone_sync_once()
            DNS_ZONE_SYNC.update(last_run=_iso_now(), error=None)
            if created:
                DNS_ZONE_SYNC["created"] = (created + DNS_ZONE_SYNC["created"])[:20]
                print(f"[dns-zone-sync] hosted on Technitium: {', '.join(created)}", flush=True)
        except (technitium_zones.TechnitiumError, OSError, RuntimeError, ValueError) as exc:
            DNS_ZONE_SYNC.update(last_run=_iso_now(), error=str(exc))
        time.sleep(interval_s)


def _dns_zone_payload(organization_id, access):
    zone, entry = _workspace_zone(organization_id)
    payload = {
        "configured": technitium_zones.is_configured(),
        "template": technitium_zones.template_zone(),
        "allowed": bool(access.get("allowed")),
        "zone": dict(entry, name=zone) if zone else None,
        "records": [],
        "error": None,
        "sync": {"interval_s": DNS_ZONE_SYNC["interval_s"], "last_run": DNS_ZONE_SYNC["last_run"]},
        "record_types": technitium_zones.record_types(),
    }
    if zone:
        try:
            payload["records"] = technitium_zones.zone_records(zone)
        except technitium_zones.TechnitiumError as exc:
            payload["error"] = str(exc)
    return payload


def _allowed_local_origin(origin):
    parsed_origin = urlparse(origin)
    try:
        origin_port = parsed_origin.port
    except ValueError:
        return False
    return (
        parsed_origin.scheme == "http"
        and parsed_origin.hostname in ("127.0.0.1", "localhost")
        and parsed_origin.path in ("", "/")
        and origin_port in (*range(5173, 5191), 4173)
    )


class Store:
    """Thread-safe JSON store with atomic writes and .bak recovery.

    Each file follows: {"schema_version": 1, "records": <dict|list>}.
    """
    def __init__(self, directory=None):
        self.lock = threading.Lock()
        self.directory = Path(directory or STORE_DIR)
        self.files = {key: self.directory / path.name for key, path in STORE_FILES.items()}
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self._cache = {}
        for key, path in self.files.items():
            self._cache[key] = self._migrate(key, self._load(path, default_records=self._default_records(key)))
        for k, v in TRIAGE_DEFAULT.items():
            self._cache["triage"]["records"].setdefault(k, type(v)())
        # seed analysts file if absent
        if not self.files["analysts"].exists():
            self._cache["analysts"] = {"schema_version": SCHEMA_VERSION, "records": DEFAULT_ANALYSTS}
            self._atomic_write(self.files["analysts"], self._cache["analysts"])
        # seed empty integrations config if absent (never auto-populated with creds)
        if not self.files["config"].exists():
            self._cache["config"] = {"schema_version": SCHEMA_VERSION, "records": {
                "fortigate":   {"configured": False, "endpoint": None},
                "fortiedr":    {"configured": False, "endpoint": None},
                "fortisoar":   {"configured": False, "endpoint": None},
                "servicenow":  {"configured": False, "endpoint": None},
                **{k: dict(v) for k, v in exporters.DEFAULTS.items()},
            }}
            self._atomic_write(self.files["config"], self._cache["config"])

    @staticmethod
    def _default_records(key):
        if key in ("audit", "dns_test_events"):
            return []
        if key in ("capture_binding", "dns_zones"):
            return {}
        if key == "triage":
            return {k: type(v)() for k, v in TRIAGE_DEFAULT.items()}
        return {}

    @staticmethod
    def _migrate(key, data):
        target = SCHEMA_VERSIONS.get(key, SCHEMA_VERSION)
        v = int(data.get("schema_version") or 1)
        while v < target:
            data = MIGRATIONS[key][v](data)
            v += 1
            data["schema_version"] = v
        return data

    def _load(self, path, default_records):
        if not path.exists():
            return {"schema_version": SCHEMA_VERSION, "records": default_records}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or "records" not in data:
                raise ValueError("missing records wrapper")
            return data
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"[store] {path.name} unreadable ({exc}); trying .bak\n")
            bak = path.with_suffix(path.suffix + ".bak")
            if bak.exists():
                try:
                    with open(bak, "r", encoding="utf-8") as f:
                        return json.load(f)
                except Exception:
                    pass
            try:
                path.rename(path.with_suffix(path.suffix + f".corrupt-{int(time.time())}"))
            except OSError:
                pass
            return {"schema_version": SCHEMA_VERSION, "records": default_records}

    @staticmethod
    def _atomic_write(path, data):
        tmp = path.with_suffix(path.suffix + ".tmp")
        bak = path.with_suffix(path.suffix + ".bak")
        payload = json.dumps(data, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        with open(tmp, "wb") as f:
            f.write(payload)
            f.flush()
            try:
                os.fsync(f.fileno())
            except (OSError, AttributeError):
                pass
        if path.exists():
            try:
                shutil.copy2(path, bak)
            except OSError:
                pass
        os.replace(tmp, path)

    def dns_test_events(self, limit=50):
        with self.lock:
            records = self._cache["dns_test_events"]["records"]
            if not isinstance(records, list):
                raise ValueError("Stored DNS Test Lab events are invalid.")
            return list(records[:limit])

    def add_dns_test_event(self, event):
        with self.lock:
            records = self._cache["dns_test_events"]["records"]
            if not isinstance(records, list):
                raise ValueError("Stored DNS Test Lab events are invalid.")
            data = {
                "schema_version": SCHEMA_VERSION,
                "records": [event, *records][:100],
            }
            self._atomic_write(self.files["dns_test_events"], data)
            self._cache["dns_test_events"] = data
        return event

    def dns_zones(self):
        """{zone: {"organization_id", "created_at", ...}} for zones DNSGuard created in Technitium."""
        with self.lock:
            records = self._cache["dns_zones"]["records"]
            if not isinstance(records, dict):
                raise ValueError("Stored DNS zones are invalid.")
            return copy.deepcopy(records)

    def set_dns_zone(self, zone, entry):
        """Save (entry) or forget (entry None) the owner of a zone DNSGuard created."""
        with self.lock:
            records = dict(self._cache["dns_zones"]["records"])
            if entry is None:
                records.pop(zone, None)
            else:
                records[zone] = entry
            data = {"schema_version": SCHEMA_VERSION, "records": records}
            self._atomic_write(self.files["dns_zones"], data)
            self._cache["dns_zones"] = data

    def capture_binding(self):
        with self.lock:
            binding = self._cache["capture_binding"]["records"]
            if not isinstance(binding, dict):
                raise ValueError("Stored local capture binding is invalid.")
            return dict(binding)

    def set_capture_binding(self, binding):
        with self.lock:
            data = {
                "schema_version": SCHEMA_VERSION,
                "records": dict(binding),
            }
            self._atomic_write(self.files["capture_binding"], data)
            self._cache["capture_binding"] = data
        return dict(binding)

    def record_customer_action(self, action, organization_id, actor="local-admin"):
        with self.lock:
            self._append_audit(
                action=action,
                actor=actor,
                note=f"organization_id={organization_id}",
            )
            STATE.bump()

    # ── alert management ────────────────────────────────────────
    def get_alert_mgmt(self, fp):
        with self.lock:
            return self._cache["alerts"]["records"].get(fp)

    def all_alert_mgmt(self):
        with self.lock:
            return dict(self._cache["alerts"]["records"])

    def _put_alert_mgmt(self, fp, record):
        self._cache["alerts"]["records"][fp] = record
        self._atomic_write(self.files["alerts"], self._cache["alerts"])

    def ensure_alert_record(self, fp, seed_from_alert=None):
        rec = self._cache["alerts"]["records"].get(fp)
        if rec is not None:
            return rec
        now = _iso_now()
        rec = {
            "fp": fp,
            "status": "Open",
            "assigned_to": None,
            "escalated": False,
            "acknowledged_at": None,
            "assigned_at": None,
            "resolved_at": None,
            "closed_at": None,
            "verdict": None,
            "verdict_reason": None,
            "verdict_by": None,
            "verdict_at": None,
            "notes": [],
            "updated_at": now,
            "created_at": now,
            "last_seen_alert_id": (seed_from_alert or {}).get("alert_id"),
            "rule_name": (seed_from_alert or {}).get("rule_name"),
            "severity": (seed_from_alert or {}).get("severity"),
        }
        self._cache["alerts"]["records"][fp] = rec
        return rec

    def _tier_locked(self, actor):
        for a in self._cache["analysts"]["records"]:
            if a.get("id") == actor:
                return role_tier(a.get("role"))
        return 0

    def _closure_checklist_ready(self, fp, case_key=None):
        """Use the stored checklist of a live case containing this alert."""
        for mode in ("source", "entity"):
            for key, case in triage_cases(mode).items():
                if case_key is not None and key != case_key:
                    continue
                if not any(member_fp == fp for _, member_fp in case["items"]):
                    continue
                trec = self._cache["triage"]["records"]["cases"].get(key) or {}
                checks = trec.get("checklist") or {}
                if all((checks.get(item) or {}).get("checked") for item in REQUIRED_MANUAL):
                    return True
        return False

    def _apply_one_locked(self, fp, action, payload, actor, alert_hint, now):
        """Mutate one alert record in the cache (caller holds self.lock and persists).
        Returns (http_status, body_dict, audit_entries).

        A rejected request never leaves a new record behind (audit fix F5): if this call created the
        record and the action fails, the record is removed again before anything is persisted."""
        created = fp not in self._cache["alerts"]["records"]
        code, body, entries = self._apply_one_inner(fp, action, payload, actor, alert_hint, now)
        if code != 200 and created:
            self._cache["alerts"]["records"].pop(fp, None)
        return code, body, entries

    def _apply_one_inner(self, fp, action, payload, actor, alert_hint, now):
        rec = self.ensure_alert_record(fp, seed_from_alert=alert_hint)
        old_status = rec["status"]
        audit_entries = []
        tier = self._tier_locked(actor)
        severity = rec.get("severity") or (alert_hint or {}).get("severity")

        if action == "acknowledge":
            if rec["status"] in ("Resolved", "Closed"):
                return 409, {"error": f"cannot acknowledge a {rec['status']} alert; reopen it first"}, []
            if rec["status"] == "Open":
                rec["status"] = "Acknowledged"
            rec["acknowledged_at"] = rec["acknowledged_at"] or now
            audit_entries.append(("ACKNOWLEDGED", old_status, rec["status"]))

        elif action == "assign":
            new_analyst = payload.get("analyst_id")
            if new_analyst is not None:
                if not any(a["id"] == new_analyst for a in self._cache["analysts"]["records"]):
                    return 400, {"error": f"unknown analyst {new_analyst}"}, []
            old_assignee = rec["assigned_to"]
            rec["assigned_to"] = new_analyst
            rec["assigned_at"] = now if new_analyst else None
            audit_entries.append(("ASSIGNED", old_assignee, new_analyst))

        elif action == "status":
            new_status = payload.get("status")
            if new_status not in VALID_STATUSES:
                return 400, {"error": f"status must be one of {VALID_STATUSES}"}, []
            if new_status not in ALLOWED_TRANSITIONS.get(old_status, set()) and new_status != old_status:
                return 409, {
                    "error": f"invalid transition {old_status} → {new_status}",
                    "allowed": sorted(ALLOWED_TRANSITIONS.get(old_status, set())),
                }, []
            reopening = new_status == "Open" and old_status in ("Resolved", "Closed")
            # anything auto-triage closed can be reopened by any Tier 1+ analyst (it is meant to be reversible)
            auto_closed = rec.get("closed_by") == autotriage.AUTO_ACTOR and tier >= 1
            if reopening and tier < 2 and rec.get("closed_by") != actor and not auto_closed:
                return 403, {"error": "only Tier 2+ or the analyst who closed it can reopen this alert",
                             "required_tier": 2}, []
            if (WORKFLOW["require_verdict"] and new_status in ("Resolved", "Closed")
                    and new_status != old_status and not rec.get("verdict")):
                return 409, {"error": "set a verdict before resolving or closing this alert",
                             "verdicts": list(VALID_VERDICTS)}, []
            if new_status == "Closed" and new_status != old_status:
                if not rec.get("verdict"):
                    return 409, {"error": "set a verdict before closing this alert",
                                 "verdicts": list(VALID_VERDICTS)}, []
                if (rec["verdict"] in FP_VERDICTS and severity in HIGH_SEVERITIES and tier < 2):
                    return 403, {"error": "Tier 2 approval is required for a High/Critical false-positive closure",
                                 "required_tier": 2}, []
                if not self._closure_checklist_ready(fp, payload.get("_case_key")):
                    return 409, {"error": "complete the triage case checklist before closing this alert"}, []
            rec["status"] = new_status
            if new_status == "Resolved":
                rec["resolved_at"] = now
                rec["closed_by"] = actor
            elif new_status == "Closed":
                rec["closed_at"] = now
                rec["closed_by"] = actor
            elif reopening:
                # reopen: clear resolved/closed stamps, keep history in audit
                rec["resolved_at"] = None
                rec["closed_at"] = None
                rec["closed_by"] = None
                if rec.pop("auto_closed", None):
                    # an analyst overrode auto-triage: it must never close this alert again
                    rec["auto_overridden"] = {"by": actor, "at": now}
            audit_entries.append(("STATUS_CHANGED", old_status, new_status))

        elif action == "escalate":
            if rec["status"] == "Closed":
                return 409, {"error": "cannot escalate a Closed alert"}, []
            rec["escalated"] = True
            if rec["status"] != "Escalated":
                rec["status"] = "Escalated"
            audit_entries.append(("ESCALATED", old_status, rec["status"]))

        elif action == "note":
            text = (payload.get("text") or "").strip()
            if not text:
                return 400, {"error": "note text required"}, []
            if len(text.encode("utf-8")) > NOTE_MAX_BYTES:
                return 400, {"error": f"note exceeds {NOTE_MAX_BYTES} bytes"}, []
            note = {"id": str(uuid.uuid4()), "text": text, "author": actor, "ts": now}
            rec["notes"].append(note)
            audit_entries.append(("NOTE_ADDED", None, note["id"]))

        elif action == "verdict":
            verdict = payload.get("verdict")
            if verdict not in VALID_VERDICTS:
                return 400, {"error": f"verdict must be one of {VALID_VERDICTS}"}, []
            reason = payload.get("reason")
            if reason is not None and (not isinstance(reason, str)
                                       or len(reason.encode("utf-8")) > NOTE_MAX_BYTES):
                return 400, {"error": f"reason must be a string up to {NOTE_MAX_BYTES} bytes"}, []
            if verdict in FP_VERDICTS and severity in HIGH_SEVERITIES and tier < 2:
                return 403, {"error": "Tier 1 cannot mark a High/Critical alert as a false positive; "
                                      "request closure from the Triage page for Tier 2 approval",
                             "required_tier": 2}, []
            old_verdict = rec.get("verdict")
            new_reason = (reason or "").strip() or None
            if old_verdict == verdict and rec.get("verdict_reason") == new_reason:
                # same verdict, same reason: nothing changes, nothing is audited (audit fix F4)
                return 200, {"ok": True, "record": rec, "unchanged": True}, []
            rec["verdict"] = verdict
            rec["verdict_reason"] = new_reason
            rec["verdict_by"] = actor
            rec["verdict_at"] = now
            if payload.get("_approved_by"):
                rec["verdict_approved_by"] = payload["_approved_by"]
            audit_entries.append(("VERDICT_SET", old_verdict, verdict))

        elif action == "verdict_clear":
            # Withdraw a verdict (audit fix F2). The alert drops out of the training export.
            old_verdict = rec.get("verdict")
            if old_verdict is None:
                return 409, {"error": "this alert has no verdict to clear"}, []
            reason = payload.get("reason")
            if reason is not None and (not isinstance(reason, str)
                                       or len(reason.encode("utf-8")) > NOTE_MAX_BYTES):
                return 400, {"error": f"reason must be a string up to {NOTE_MAX_BYTES} bytes"}, []
            if tier < 2 and rec.get("verdict_by") not in (actor, None):
                return 403, {"error": "only Tier 2+ or the analyst who set it can clear this verdict",
                             "required_tier": 2}, []
            if WORKFLOW["require_verdict"] and rec["status"] in ("Resolved", "Closed"):
                return 409, {"error": f"reopen this {rec['status']} alert before clearing its verdict "
                                      "(a verdict is required to resolve or close)"}, []
            for k in ("verdict", "verdict_reason", "verdict_by", "verdict_at", "verdict_approved_by"):
                rec[k] = None
            audit_entries.append(("VERDICT_CLEARED", old_verdict, None))

        else:
            return 400, {"error": f"unknown action {action}"}, []

        rec["updated_at"] = now
        if payload.get("_case_key"):
            rec["case_key"] = payload["_case_key"]
        if alert_hint:
            rec["last_seen_alert_id"] = alert_hint.get("alert_id") or rec.get("last_seen_alert_id")
        return 200, {"ok": True, "record": rec}, audit_entries

    def apply_alert_action(self, fp, action, payload, actor, alert_hint=None):
        """Apply a validated management action to one alert. Returns (http_status, body_dict).

        action ∈ {status, assign, acknowledge, escalate, note, verdict, verdict_clear}."""
        with self.lock:
            code, body, audit_entries = self._apply_one_locked(fp, action, payload, actor, alert_hint, _iso_now())
            if code != 200 or body.get("unchanged"):
                return code, body
            self._atomic_write(self.files["alerts"], self._cache["alerts"])
            for act, old, new in audit_entries:
                self._append_audit(alert_fp=fp, action=act, old=old, new=new, actor=actor,
                                   note=payload.get("reason") if action != "note" else payload.get("text"),
                                   flush=False)
            self._flush_audit()
            STATE.bump()  # tell pollers something changed
            return code, body

    def apply_case_action(self, fps, steps, actor, case_key, hints=None, audit_note=None, audit_action=None,
                          atomic=False):
        """Apply a sequence of (action, payload) steps to every alert in a case with ONE file write
        and one CASE_* audit row (per-alert rows only for small cases). A step that is invalid for a
        member (e.g. acknowledge on an already Closed alert) is skipped for that member, not fatal.
        Returns {"ok": n, "failed": [{"fp", "code", "error"}]}."""
        hints = hints or {}
        now = _iso_now()
        ok, failed = 0, []
        per_alert = len(fps) <= CASE_PER_ALERT_AUDIT_MAX
        changed = False
        with self.lock:
            if atomic:
                original = copy.deepcopy(self._cache["alerts"]["records"])
                preflight_failed = []
                try:
                    for fp in fps:
                        for action, payload in steps:
                            p = dict(payload or {})
                            if case_key:
                                p["_case_key"] = case_key
                            code, body, _ = self._apply_one_locked(fp, action, p, actor, hints.get(fp), now)
                            if code != 200:
                                preflight_failed.append({"fp": fp, "action": action, "code": code,
                                                         "error": body.get("error")})
                finally:
                    self._cache["alerts"]["records"] = original
                if preflight_failed:
                    return {"ok": 0, "failed": preflight_failed, "aborted": True}
            for fp in fps:
                member_ok = True
                for action, payload in steps:
                    p = dict(payload or {})
                    if case_key:
                        p["_case_key"] = case_key
                    code, body, entries = self._apply_one_locked(fp, action, p, actor, hints.get(fp), now)
                    if code != 200:
                        if code == 403:          # a guardrail is never "skipped"; surface it
                            member_ok = False
                        failed.append({"fp": fp, "action": action, "code": code, "error": body.get("error")})
                        continue
                    if not body.get("unchanged"):
                        changed = True
                    if per_alert:
                        for act, old, new in entries:
                            self._append_audit(alert_fp=fp, action=act, old=old, new=new, actor=actor,
                                               note=p.get("reason") if action != "note" else p.get("text"),
                                               flush=False)
                ok += 1 if member_ok else 0
            if not changed:
                # nothing was written for any member: leave the file and the audit log alone (F5)
                return {"ok": ok, "failed": failed}
            self._atomic_write(self.files["alerts"], self._cache["alerts"])
            self._append_audit(action=audit_action or ("CASE_" + "_".join(a.upper() for a, _ in steps)),
                               actor=actor,
                               new={"case_key": case_key, "members": len(fps), "ok": ok, "failed": len(failed)},
                               note=audit_note, flush=False)
            self._flush_audit()
            STATE.bump()
        return {"ok": ok, "failed": failed}

    # ── analysts ────────────────────────────────────────────────
    def analysts(self):
        with self.lock:
            return list(self._cache["analysts"]["records"])

    def upsert_customer_analyst(self, actor_id, name, organization_id):
        """Record a signed-in DNSGuard customer as a SOC user so their actions are attributed."""
        record = {"id": actor_id, "name": name, "role": CUSTOMER_SOC_ROLE,
                  "customer": True, "organization_id": organization_id}
        with self.lock:
            records = self._cache["analysts"]["records"]
            for index, existing in enumerate(records):
                if existing.get("id") == actor_id:
                    if existing == record:
                        return
                    if not existing.get("customer"):
                        raise ValueError("That SOC user id belongs to an analyst.")
                    records[index] = record
                    break
            else:
                records.append(record)
            self._atomic_write(self.files["analysts"], self._cache["analysts"])
            STATE.bump()

    # ── audit ───────────────────────────────────────────────────
    def _flush_audit(self):
        self._atomic_write(self.files["audit"], self._cache["audit"])

    def _append_audit(self, action, actor, alert_fp=None, incident_id=None, old=None, new=None, note=None,
                      flush=True):
        entry = {
            "event_id": str(uuid.uuid4()),
            "timestamp": _iso_now(),
            "action": action,
            "actor": actor,
            "alert_fp": alert_fp,
            "incident_id": incident_id,
            "old_value": old,
            "new_value": new,
            "note": note,
            "authenticated": False,
        }
        self._cache["audit"]["records"].append(entry)
        # cap in-memory audit at 10 000 entries (keep newest)
        if len(self._cache["audit"]["records"]) > 10000:
            self._cache["audit"]["records"] = self._cache["audit"]["records"][-10000:]
        if flush:
            self._atomic_write(self.files["audit"], self._cache["audit"])

    def audit(self, alert_fp=None, incident_id=None, limit=200):
        with self.lock:
            rows = list(self._cache["audit"]["records"])
        if alert_fp:
            rows = [r for r in rows if r.get("alert_fp") == alert_fp]
        if incident_id:
            rows = [r for r in rows if r.get("incident_id") == incident_id]
        return rows[-limit:][::-1]  # newest first

    # ── use-case prefs ──────────────────────────────────────────
    def get_usecase_prefs(self):
        with self.lock:
            return dict(self._cache["usecases"]["records"])

    def set_usecase_pref(self, rule_name, visibility=None, excluded=None, note=None, actor="system"):
        if not rule_name or not isinstance(rule_name, str):
            return 400, {"error": "rule_name required"}
        with self.lock:
            now = _iso_now()
            rec = self._cache["usecases"]["records"].get(rule_name) or {
                "rule_name": rule_name,
                "visibility": True,
                "excluded": False,
                "note": "",
                "updated_at": now,
                "updated_by": actor,
            }
            if visibility is not None:
                rec["visibility"] = bool(visibility)
            if excluded is not None:
                rec["excluded"] = bool(excluded)
            if note is not None:
                if not isinstance(note, str) or len(note.encode("utf-8")) > NOTE_MAX_BYTES:
                    return 400, {"error": "note invalid or too large"}
                rec["note"] = note
            rec["updated_at"] = now
            rec["updated_by"] = actor
            self._cache["usecases"]["records"][rule_name] = rec
            self._atomic_write(self.files["usecases"], self._cache["usecases"])
            self._append_audit(action="USECASE_PREF_CHANGED", actor=actor,
                               old=None, new=rec, note=f"rule={rule_name}")
            STATE.bump()
            return 200, {"ok": True, "record": rec}

    # ── incidents ───────────────────────────────────────────────
    def incidents(self):
        with self.lock:
            return list(self._cache["incidents"]["records"].values())

    def incident(self, incident_id):
        with self.lock:
            return self._cache["incidents"]["records"].get(incident_id)

    def create_incident(self, alert_fps, title, severity, actor, reason=None):
        if not isinstance(alert_fps, list) or any(not isinstance(fp, str) or not fp for fp in alert_fps):
            return 400, {"error": "alert_fps must be a list of nonempty strings"}
        if not title or not isinstance(title, str):
            return 400, {"error": "title required"}
        if not alert_fps and (not isinstance(reason, str) or len(reason.strip()) < 10):
            return 400, {"error": "a manual incident needs a reason of at least 10 characters"}
        severity = severity if severity in ("Low", "Medium", "High", "Critical") else "Medium"
        incident_id = "inc-" + uuid.uuid4().hex[:10]
        now = _iso_now()
        rec = {
            "id": incident_id,
            "title": title[:240],
            "severity": severity,
            "status": "Open",
            "alert_fps": list(dict.fromkeys(alert_fps))[:200],
            "source_type": "alerts" if alert_fps else "manual",
            "declaration_reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
            "created_at": now,
            "created_by": actor,
            "updated_at": now,
            "actions": [],
        }
        with self.lock:
            self._cache["incidents"]["records"][incident_id] = rec
            self._atomic_write(self.files["incidents"], self._cache["incidents"])
            self._append_audit(action="INCIDENT_CREATED", actor=actor,
                               incident_id=incident_id, new=rec)
            STATE.bump()
        return 200, {"ok": True, "record": rec}

    def declare_case_incident(self, case, actor, title, severity, reason, context):
        """Create one incident for a claimed triage case and retain its investigation snapshot.

        The source-case key also lets a retry repair a link after a partial file write.
        """
        key = case["key"]
        with self.lock:
            triage = self._cache["triage"]["records"]["cases"].get(key)
            if not triage:
                return 404, {"error": "triage case not found"}
            if triage.get("claimed_by") != actor:
                return 409, {"error": "claim the case before declaring an incident"}
            records = self._cache["incidents"]["records"]
            linked = next((inc for inc in records.values() if inc.get("source_case_key") == key), None)
            if linked:
                if triage.get("incident_id") != linked["id"]:
                    triage["incident_id"] = linked["id"]
                    self._atomic_write(self.files["triage"], self._cache["triage"])
                    STATE.bump()
                return 200, {"ok": True, "already_declared": True, "record": linked}
            now = _iso_now()
            incident_id = "inc-" + uuid.uuid4().hex[:10]
            rec = {
                "id": incident_id, "title": title[:240], "severity": severity,
                "status": "Investigating", "alert_fps": [fp for _, fp in case["items"]][:200],
                "source_alert_count": len(case["items"]), "source_type": "triage",
                "source_case_key": key, "source_case_mode": case["mode"],
                "source_client": case["client"], "declaration_reason": reason,
                "triage_snapshot": context, "created_at": now, "created_by": actor,
                "updated_at": now, "actions": [],
            }
            records[incident_id] = rec
            self._atomic_write(self.files["incidents"], self._cache["incidents"])
            triage["incident_id"] = incident_id
            self._atomic_write(self.files["triage"], self._cache["triage"])
            self._append_audit(action="INCIDENT_DECLARED_FROM_CASE", actor=actor,
                               incident_id=incident_id, new={"case_key": key, "incident_id": incident_id,
                                                            "members": len(case["items"])}, note=reason)
            STATE.bump()
            return 201, {"ok": True, "record": rec}

    def record_incident_action(self, incident_id, action, payload, actor):
        if action not in VALID_RESPONSE_ACTIONS:
            return 400, {"error": f"action must be one of {VALID_RESPONSE_ACTIONS}"}
        with self.lock:
            rec = self._cache["incidents"]["records"].get(incident_id)
            if not rec:
                return 404, {"error": "incident not found"}
            config = self._cache["config"]["records"]
            # map action → integration key for status resolution
            integration_map = {
                "firewall_block_request": "fortigate",
                "endpoint_isolation_request": "fortiedr",
            }
            integ_key = integration_map.get(action)
            if integ_key and not config.get(integ_key, {}).get("configured"):
                status = "NOT_CONFIGURED"
            else:
                status = "SIMULATED"   # project phase: never EXECUTED
            action_entry = {
                "action_id": str(uuid.uuid4()),
                "action": action,
                "payload": payload or {},
                "status": status,
                "actor": actor,
                "ts": _iso_now(),
            }
            rec["actions"].append(action_entry)
            rec["updated_at"] = action_entry["ts"]
            self._atomic_write(self.files["incidents"], self._cache["incidents"])
            self._append_audit(action="INCIDENT_ACTION_" + status,
                               actor=actor, incident_id=incident_id,
                               new={"action": action, "status": status})
            STATE.bump()
        return 200, {"ok": True, "status": status, "action": action_entry}

    def integrations(self):
        with self.lock:
            return dict(self._cache["config"]["records"])

    # ── triage cases (Tier 1 workbench) ──────────────────────────
    def triage_snapshot(self):
        with self.lock:
            r = self._cache["triage"]["records"]
            return {"cases": dict(r["cases"]), "escalations": dict(r["escalations"]),
                    "close_requests": dict(r["close_requests"]), "handover_acks": list(r["handover_acks"])}

    def triage_touch(self, keys_modes):
        """Persist first_seen_at for cases seen for the first time (one write, only if any are new)."""
        now = _iso_now()
        with self.lock:
            cases = self._cache["triage"]["records"]["cases"]
            new = [(k, m) for k, m in keys_modes if k not in cases]
            for k, m in new:
                cases[k] = {"first_seen_at": now, "mode": m, "claimed_by": None, "claimed_at": None,
                            "checklist": {}, "next_step": None, "escalation_ids": [], "close_request_id": None,
                            "closed_at": None}
            if new:
                self._atomic_write(self.files["triage"], self._cache["triage"])
            return {k: dict(cases[k]) for k, _ in keys_modes}

    def auto_triage_commit(self, decisions):
        """Apply auto-triage decisions with one write per file. Each decision is
        {"key", "mode", "action": "auto_close" | "route", "record", "fps", "hints"}.

        Everything is re-checked under the lock, so a case an analyst claimed or touched between the
        evaluation and this call is left alone. An auto-close sets the member alerts to Closed with
        closed_by = auto-triage and NO verdict: without a verdict the alert can never become a training
        label or count toward the learner's verdict trigger. Returns {"closed": n, "routed": n}."""
        now = _iso_now()
        closed = routed = 0
        alerts_changed = False
        with self.lock:
            cases = self._cache["triage"]["records"]["cases"]
            records = self._cache["alerts"]["records"]
            for d in decisions:
                key = d["key"]
                trec = cases.get(key)
                if trec is None:
                    trec = cases[key] = {"first_seen_at": now, "mode": d["mode"], "claimed_by": None,
                                         "claimed_at": None, "checklist": {}, "next_step": None,
                                         "escalation_ids": [], "close_request_id": None, "closed_at": None}
                prev = trec.get("auto") or {}
                if prev.get("overridden_by") or trec.get("claimed_by") or trec.get("close_request_id"):
                    continue
                record = dict(d["record"], at=now)
                if d["action"] == "route":
                    if prev.get("action") == "route" and prev.get("members") == record.get("members"):
                        continue
                    trec["auto"] = record
                    if not trec.get("next_step"):
                        trec["next_step"] = "Auto-triage: escalation recommended"
                    if prev.get("action") != "route":
                        self._append_audit(action="AUTO_TRIAGE_ROUTE", actor=autotriage.AUTO_ACTOR,
                                           new={"case_key": key, "members": record.get("members"),
                                                "rule": record.get("rule")},
                                           note=record.get("reason"), flush=False)
                    routed += 1
                    continue
                fps = list(d.get("fps") or [])
                hints = d.get("hints") or {}
                untouched = True
                for fp in fps:
                    rec = records.get(fp)
                    if rec and (rec.get("status") != "Open" or rec.get("verdict") or rec.get("assigned_to")
                                or rec.get("notes") or rec.get("auto_overridden")):
                        untouched = False
                        break
                if not fps or not untouched:
                    continue
                for fp in fps:
                    rec = self.ensure_alert_record(fp, seed_from_alert=hints.get(fp))
                    rec["status"] = "Closed"
                    rec["closed_at"] = now
                    rec["closed_by"] = autotriage.AUTO_ACTOR
                    rec["auto_closed"] = {"case_key": key, "rule": record.get("rule"), "at": now}
                    rec["case_key"] = key
                    rec["updated_at"] = now
                alerts_changed = True
                trec["auto"] = record
                trec["closed_at"], trec["closed_by"] = now, autotriage.AUTO_ACTOR
                self._append_audit(action="AUTO_TRIAGE_CLOSE", actor=autotriage.AUTO_ACTOR,
                                   new={"case_key": key, "members": len(fps), "rule": record.get("rule")},
                                   note=record.get("reason"), flush=False)
                closed += 1
            if closed or routed:
                if alerts_changed:
                    self._atomic_write(self.files["alerts"], self._cache["alerts"])
                self._atomic_write(self.files["triage"], self._cache["triage"])
                self._flush_audit()
                STATE.bump()
        return {"closed": closed, "routed": routed}

    def triage_update(self, fn, audit=None):
        """Run fn(records) under the lock, persist once, optionally append one audit row
        (audit = dict of _append_audit kwargs). fn may return (code, body) to abort without writing."""
        with self.lock:
            res = fn(self._cache["triage"]["records"])
            if isinstance(res, tuple) and res and isinstance(res[0], int) and res[0] >= 400:
                return res
            self._atomic_write(self.files["triage"], self._cache["triage"])
            if audit:
                self._append_audit(**audit)
            STATE.bump()
            return res

    # ── enrichment cache ─────────────────────────────────────────
    def enrich_get(self, key):
        with self.lock:
            return self._cache["enrich_cache"]["records"].get(key)

    def enrich_put(self, key, value):
        with self.lock:
            recs = self._cache["enrich_cache"]["records"]
            recs[key] = value
            if len(recs) > 5000:
                for k in sorted(recs, key=lambda k: recs[k].get("fetched_at", 0))[:len(recs) - 5000]:
                    recs.pop(k, None)
            self._atomic_write(self.files["enrich_cache"], self._cache["enrich_cache"])

    # ── suppressions (UI triage only; detection rules are never changed) ──
    def suppressions(self, active_only=False):
        with self.lock:
            rows = list(self._cache["suppressions"]["records"].values())
        if active_only:
            now = time.time()
            rows = [r for r in rows if not r.get("until") or (_parse_ts(r["until"]) or 0) > now]
        return rows

    def add_suppression(self, field, value, until, reason, actor, check=None):
        if field not in VALID_SUPPRESSION_FIELDS:
            return 400, {"error": f"field must be one of {VALID_SUPPRESSION_FIELDS}"}
        if not isinstance(value, str) or not value.strip() or len(value) > 255:
            return 400, {"error": "value required (max 255 chars)"}
        if not isinstance(reason, str) or not reason.strip():
            return 400, {"error": "reason required: say why this is a known false positive"}
        if len(reason.encode("utf-8")) > NOTE_MAX_BYTES:
            return 400, {"error": f"reason exceeds {NOTE_MAX_BYTES} bytes"}
        if until is not None:
            if not isinstance(until, str) or _parse_ts(until) is None:
                return 400, {"error": "until must be an ISO-8601 timestamp or null"}
            if _parse_ts(until) <= time.time():
                return 400, {"error": "until must be in the future"}
        denied = check() if check else None      # validate first, then authorize
        if denied:
            return denied
        sid = "sup-" + uuid.uuid4().hex[:10]
        rec = {"id": sid, "field": field, "value": value.strip().lower().rstrip("."),
               "until": until, "reason": reason.strip(), "created_by": actor, "created_at": _iso_now()}
        with self.lock:
            self._cache["suppressions"]["records"][sid] = rec
            self._atomic_write(self.files["suppressions"], self._cache["suppressions"])
            self._append_audit(action="SUPPRESSION_ADDED", actor=actor, new=rec, note=rec["reason"])
            STATE.bump()
        return 200, {"ok": True, "record": rec}

    def remove_suppression(self, sid, actor):
        with self.lock:
            rec = self._cache["suppressions"]["records"].pop(sid, None)
            if rec is None:
                return 404, {"error": "suppression not found"}
            self._atomic_write(self.files["suppressions"], self._cache["suppressions"])
            self._append_audit(action="SUPPRESSION_REMOVED", actor=actor, old=rec)
            STATE.bump()
        return 200, {"ok": True}


def _parse_ts(value):
    """ISO-8601 (with or without Z / offset; naive = local time) or epoch → epoch seconds, else None."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value).strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return None


def suppression_for(alert, suppressions):
    """Id of the first active suppression matching this alert, else None."""
    dom = str(alert.get("domain") or "").lower().rstrip(".")
    ip = str(alert.get("client_ip") or "")
    rule = str(alert.get("rule_name") or "")
    for s in suppressions:
        v = s.get("value") or ""
        if s["field"] == "domain" and dom and (dom == v or dom.endswith("." + v)):
            return s["id"]
        if s["field"] == "client_ip" and ip == v:
            return s["id"]
        if s["field"] == "rule" and rule.lower() == v:
            return s["id"]
    return None


STORE = Store()
DEMO_STORE = Store(STORE_DIR / "demo")


def current_store():
    with STATE.lock:
        return DEMO_STORE if STATE.mode == "demo" else STORE


class ModeSwitchError(ValueError):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code


def switch_mode(mode):
    if mode not in ("live", "demo"):
        raise ModeSwitchError(400, "mode must be 'live' or 'demo'")

    with STATE.lock:
        if mode == STATE.mode:
            return False
        if STATE.status == "running":
            raise ModeSwitchError(409, "Wait for the current pipeline run to finish before switching modes.")
        if mode == "live" and not Path(STATE.watch_dir).is_dir():
            raise ModeSwitchError(409, f"Live watch folder is unavailable: {STATE.watch_dir}")

        STATE.mode = mode
        STATE.mode_generation += 1
        STATE.status = "idle"
        STATE.step = ""
        STATE.error = ""
        STATE.runs = 0
        STATE.last_run_at = None
        STATE.last_duration = None
        STATE.history.clear()
        STATE.first_seen.clear()
        STATE.baseline_loaded = False
        STATE.alerts_mtime = None
        STATE.alerts_data = None
        STATE.bump()
        MODE_CHANGED.set()

    if mode == "live":
        load_alerts(force=True)
    return True


# ──────────────────────────────────────────────────────────────
# SOC-tool exporters (Elasticsearch / syslog CEF / webhook)
# ──────────────────────────────────────────────────────────────
def _export_config():
    # re-read the file so an edited config takes effect without a restart
    raw = read_json(STORE_FILES["config"]) or {}
    return exporters.merged_config(raw.get("records") if isinstance(raw, dict) else {})


SECRET_FIELD_NAMES = ("api_key", "secret", "token", "password")


def redact_deep(obj):
    """Copy of obj with every secret-looking field replaced by *** (any depth)."""
    if isinstance(obj, dict):
        return {k: ("***" if k in SECRET_FIELD_NAMES and v else redact_deep(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_deep(v) for v in obj]
    return obj


def _redacted_config():
    return exporters.redact(_export_config())


def _export_items():
    mgmt_all = STORE.all_alert_mgmt()
    version = model_info().get("model_version")
    items = []
    for a in _live_alerts():
        fp = fp_hex(a)
        items.append((fp, exporters.to_ecs(a, fp, mgmt_all.get(fp), version)))
    return items


EXPORTS = exporters.ExportManager(_export_config, _export_items, STORE_DIR / "export_state.json",
                                  on_change=lambda: STATE.bump())


def export_status():
    return EXPORTS.status()


_ML_FIELDS = ("ml_score_A", "ml_verdict_A", "ml_score_B", "ml_combined_score", "ml_combined_label",
              "ml_combined_verdict", "ml_threat_score", "ml_confidence", "fusion_method")
_WINDOW_ML_CACHE = {"mtime": None, "by_client": {}}


def _nxdomain_queries_by_client():
    """NXDOMAIN queries with their per-query ML scores (WEEK3_ML), grouped by client, sorted by time.
    Cached on the file's mtime: the pipeline rewrites it together with the alert file."""
    try:
        mtime = WEEK3_ML.stat().st_mtime
    except OSError:
        return {}
    if _WINDOW_ML_CACHE["mtime"] != mtime:
        by_client = {}
        for r in read_json(WEEK3_ML) or []:
            if str(r.get("response_code", "")).lower() != "nxdomain":
                continue
            try:
                ts = datetime.fromisoformat(str(r.get("timestamp")))
            except ValueError:
                continue
            by_client.setdefault(r.get("client_ip"), []).append((ts, r))
        for rows in by_client.values():
            rows.sort(key=lambda x: x[0])
        _WINDOW_ML_CACHE.update(mtime=mtime, by_client=by_client)
    return _WINDOW_ML_CACHE["by_client"]


def enrich_window_alerts(alerts, window=timedelta(minutes=15)):
    """Window rules (Excessive NXDOMAIN) count a client's failed lookups over 15 minutes, so the engine
    attaches no per-query ML score and the ML tab showed N/A. Attach the scores of the
    highest-scoring NXDOMAIN query from that client in that window, plus a summary of all of them,
    and say so in details.ml_window_summary. Alerts that already carry ML scores are untouched."""
    targets = [a for a in alerts if "nxdomain" in str(a.get("rule_name", "")).lower()
               and (a.get("details") or {}).get("ml_score_A") is None
               and (a.get("details") or {}).get("time_window")]
    if not targets:
        return 0
    by_client = _nxdomain_queries_by_client()
    done = 0
    for a in targets:
        d = a.setdefault("details", {})
        try:
            start = datetime.fromisoformat(str(d["time_window"]))
        except ValueError:
            continue
        rows = [r for ts, r in by_client.get(a.get("client_ip"), []) if start <= ts < start + window]
        scored = [r for r in rows if isinstance(r.get("ml_threat_score"), (int, float))]
        if not scored:
            continue
        top = max(scored, key=lambda r: r["ml_threat_score"])
        for k in _ML_FIELDS:
            if top.get(k) is not None:
                d[k] = top[k]
        threats = [r["ml_threat_score"] for r in scored]
        d["ml_window_summary"] = {
            "basis": "highest-scoring NXDOMAIN query from this client in this 15-minute window",
            "top_domain": top.get("domain"), "top_query_time": top.get("timestamp"),
            "queries_scored": len(scored),
            "flagged_by_fusion": sum(1 for r in scored if r.get("ml_combined_label") == 1),
            "mean_threat_score": round(sum(threats) / len(threats), 4),
        }
        done += 1
    return done


def _impact_domain_match(alert_domain, confirmed_domain):
    alert_domain = (alert_domain or "").lower().rstrip(".")
    confirmed_domain = (confirmed_domain or "").lower().rstrip(".")
    return bool(confirmed_domain) and (
        alert_domain == confirmed_domain or alert_domain.endswith("." + confirmed_domain))


def apply_confirmed_impacts(alerts):
    """Raise alerts to Critical where a trusted impact confirmation covers their domain.

    This is the only path to Critical (see docs/SEVERITY_POLICY.md): a confirmation is a
    recorded analyst/IR decision, never attacker-controlled DNS data. Confirmations live in
    data/confirmed_impacts.json (managed by scripts/confirm_impact.py). Re-applied on every
    load, so a pipeline re-run never silently drops a declared incident.
    """
    store = read_json(CONFIRMED_IMPACTS)
    records = store.get("records") if isinstance(store, dict) else None
    if not isinstance(records, list) or not records:
        return 0
    # Same rule as dns_detect.detection.severity.verified_impact, inlined so the dashboard
    # never depends on the detection package being importable at request time.
    def _valid(r):
        return (isinstance(r, dict) and r.get("status") == "confirmed"
                and str(r.get("source", "")).strip()
                and r.get("kind") in {"exfiltration", "service_impairment", "integrity_loss"}
                and bool(str(r.get("evidence", "")).strip()))
    valid = [r for r in records if _valid(r)]
    if not valid:
        return 0
    raised = 0
    for alert in alerts:
        for record in valid:
            if any(_impact_domain_match(alert.get(k), record.get("domain"))
                   for k in ("domain",)) or _impact_domain_match(
                       (alert.get("details") or {}).get("query"), record.get("domain")):
                alert["severity"] = "Critical"
                details = alert.setdefault("details", {})
                details["verified_impact"] = {k: record.get(k) for k in
                                              ("source", "status", "kind", "evidence", "at", "domain")}
                raised += 1
                break
    return raised


def load_alerts(force=False):
    """Reload the alert file when it changed. Marks alerts never seen before."""
    try:
        mtime = ALERTS.stat().st_mtime
    except OSError:
        return
    if not force and mtime == STATE.alerts_mtime:
        return
    data = read_json(ALERTS)
    if not data:
        return
    try:
        raised = apply_confirmed_impacts(data.get("alerts", []))
        if raised:
            print(f"[dashboard] confirmed-impact overlay raised {raised} alert(s) to Critical", flush=True)
    except Exception as e:   # the overlay is additive; never block the feed
        print(f"[dashboard] confirmed-impact overlay skipped: {e}", file=sys.stderr)
    try:
        enrich_window_alerts(data.get("alerts", []))
    except Exception as e:   # enrichment is display-only; never block loading the alert feed
        print(f"[dashboard] window-alert ML enrichment skipped: {e}", file=sys.stderr)
    now = time.time()
    with STATE.lock:
        first_run = not STATE.baseline_loaded
        for a in data.get("alerts", []):
            fp = fingerprint(a)
            if fp not in STATE.first_seen:
                # alerts present at startup are the baseline, not "new"
                STATE.first_seen[fp] = 0 if first_run else now
            a["_first_seen"] = STATE.first_seen[fp]
        STATE.baseline_loaded = True
        STATE.alerts_mtime = mtime
        STATE.alerts_data = data
        STATE.bump()


def _max_psi(monitoring):
    vals = [m.get("psi") for m in ((monitoring or {}).get("drift") or {}).values()
            if isinstance(m, dict) and isinstance(m.get("psi"), (int, float))]
    return round(max(vals), 4) if vals else None


def record_history():
    d = STATE.alerts_data or {}
    sev = Counter(a.get("severity") for a in d.get("alerts", []))
    monitoring = None if STATE.mode == "demo" else read_json(MONITOR)
    STATE.history.append({
        "t": time.time(),
        "total": d.get("total_alerts", 0),
        "high": sev.get("High", 0) + sev.get("Critical", 0),
        "medium": sev.get("Medium", 0),
        "queries": d.get("total_queries_analyzed", 0),
        "max_psi": _max_psi(monitoring),
        "retrain_recommended": (monitoring or {}).get("retrain_recommended"),
    })
    del STATE.history[:-HISTORY_LIMIT]


# ──────────────────────────────────────────────────────────────
# Model information (what produced the ML scores on each alert)
# ──────────────────────────────────────────────────────────────
_MODEL_CACHE = {"sig": None, "info": None}


def _path_b_type(models_dir, name, thr):
    declared = (thr or {}).get("model_type")
    if declared:
        return {"iforest": "IsolationForest", "trafficformer": "Transformer autoencoder"}.get(declared, declared)
    if (models_dir / f"{name}_iforest.pkl").exists():
        return "IsolationForest"
    if any((models_dir / f"{name}{s}").exists() for s in (".keras", ".h5")):
        return "Transformer autoencoder"
    return None


def model_info(models_dir=None):
    """Summary of the deployed models, read from the JSON files training writes. Cached by mtime."""
    models_dir = Path(models_dir or MODELS)
    names = ("dns_threshold.json", f"{PATH_B_MODEL}_threshold.json", "fusion_lr.json",
             "training_metadata.json", "training_provenance.json", "evaluation_metrics.json")
    sig = []
    for n in names:
        try:
            sig.append((n, (models_dir / n).stat().st_mtime))
        except OSError:
            sig.append((n, None))
    sig = tuple(sig) + (str(models_dir),)
    if _MODEL_CACHE["sig"] == sig and _MODEL_CACHE["info"] is not None:
        info = dict(_MODEL_CACHE["info"])
    else:
        thr_a = read_json(models_dir / "dns_threshold.json") or {}
        thr_b = read_json(models_dir / f"{PATH_B_MODEL}_threshold.json") or {}
        fusion = read_json(models_dir / "fusion_lr.json") or {}
        meta = read_json(models_dir / "training_metadata.json") or {}
        prov = read_json(models_dir / "training_provenance.json") or {}
        evalm = read_json(models_dir / "evaluation_metrics.json") or {}
        ident = json.dumps({"a": thr_a, "b": thr_b, "f": fusion, "trained": meta.get("last_trained"),
                            "n": meta.get("total_samples")}, sort_keys=True, default=str)
        info = {
            "models_dir": str(models_dir),
            "model_version": hashlib.sha256(ident.encode("utf-8")).hexdigest()[:12] if (thr_a or meta) else None,
            "path_a": {"model_type": "RandomForest", "threshold": thr_a.get("threshold"),
                       "decision": thr_a.get("decision"), "fpr_budget": thr_a.get("fpr_budget"),
                       "n_features": len(thr_a.get("features") or []) or None,
                       "val_recall": thr_a.get("val_recall"), "val_fpr": thr_a.get("val_fpr"),
                       "dataset_version": (thr_a.get("dataset_version") or "")[:16] or None,
                       "split": thr_a.get("split")},
            "path_b": {"model_type": _path_b_type(models_dir, PATH_B_MODEL, thr_b),
                       "threshold": thr_b.get("threshold"), "threshold_method": thr_b.get("method"),
                       "window_size": thr_b.get("window_size")},
            "fusion": {"method": "logistic_regression" if fusion else None,
                       "threshold": fusion.get("threshold"), "fpr_budget": fusion.get("fpr_budget"),
                       "inputs": fusion.get("inputs"), "coefficients": fusion.get("coefficients")},
            "training": {k: meta.get(k) for k in ("last_trained", "total_samples", "attack_samples",
                                                  "benign_samples", "attack_types_seen", "retrain_mode")},
            "provenance": {k: prov.get(k) for k in ("merged_at", "total_records")},
            "evaluation_available": bool(evalm),
        }
        _MODEL_CACHE.update(sig=sig, info=dict(info))
    monitoring = read_json(MONITOR) if STATE.mode != "demo" else None
    info["drift"] = {"max_psi": _max_psi(monitoring),
                     "retrain_recommended": (monitoring or {}).get("retrain_recommended"),
                     "reasons": (monitoring or {}).get("reasons") or [],
                     "trained_on": (monitoring or {}).get("trained_on")}
    info["mode"] = STATE.mode
    if STATE.mode == "demo":
        info["note"] = "Demo mode: alert ML scores are synthetic; this block still describes the files in models/."
    return info


# ──────────────────────────────────────────────────────────────
# Analyst feedback → training labels
# ──────────────────────────────────────────────────────────────
FEEDBACK_FIELDS = ("fp", "label", "verdict", "verdict_reason", "verdict_by", "verdict_at", "status",
                   "rule", "severity", "client_ip", "domain", "alert_time", "query_time",
                   "ml_score_A", "ml_score_B", "ml_combined_score", "ml_confidence", "ml_threat_score",
                   "row_id", "query_row_time", "model_version", "in_live_feed", "demo")
VERDICT_TO_LABEL = {"true_positive": 1, "false_positive": 0, "fp_model_logic": 0, "fp_bad_data": 0,
                    "benign_positive": 0, "duplicate": None, "undetermined": None}


def feedback_rows():
    """One row per alert an analyst gave a verdict. label: 1 = attack, 0 = benign, None = not usable."""
    mgmt_all = STORE.all_alert_mgmt()
    live = {fp_hex(a): a for a in _live_alerts()}
    version = model_info().get("model_version")
    rows = []
    for fp, rec in mgmt_all.items():
        if not rec.get("verdict"):
            continue
        a = live.get(fp) or {}
        d = a.get("details") or {}
        rows.append({
            "fp": fp, "label": VERDICT_TO_LABEL.get(rec["verdict"]), "verdict": rec["verdict"],
            "verdict_reason": rec.get("verdict_reason"), "verdict_by": rec.get("verdict_by"),
            "verdict_at": rec.get("verdict_at"), "status": rec.get("status"),
            "rule": a.get("rule_name") or rec.get("rule_name"), "severity": a.get("severity") or rec.get("severity"),
            "client_ip": a.get("client_ip"), "domain": a.get("domain"),
            "alert_time": a.get("timestamp"), "query_time": a.get("query_time"),
            "ml_score_A": d.get("ml_score_A"), "ml_score_B": d.get("ml_score_B"),
            "ml_combined_score": d.get("ml_combined_score"), "ml_confidence": d.get("ml_confidence"),
            "ml_threat_score": d.get("ml_threat_score"),
            "row_id": d.get("row_id"), "query_row_time": d.get("query_time"),
            "model_version": version, "in_live_feed": bool(a), "demo": bool(d.get("demo")),
        })
    rows.sort(key=lambda r: r.get("verdict_at") or "")
    return _finite(rows)


def feedback_csv(rows):
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FEEDBACK_FIELDS, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        # neutralise spreadsheet formula injection in free-text cells
        w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v)
                    for k, v in r.items()})
    return buf.getvalue()


# ──────────────────────────────────────────────────────────────
# Running the pipeline
# ──────────────────────────────────────────────────────────────
def sync_logs(watch_dir):
    """The extractor reads data/raw. Copy new or changed logs there (what run_all.sh does)."""
    src = Path(watch_dir)
    if src.resolve() == RAW.resolve():
        return
    RAW.mkdir(parents=True, exist_ok=True)
    for f in src.glob("*.log"):
        dst = RAW / f.name
        try:
            s, d = f.stat(), (dst.stat() if dst.exists() else None)
            if d is None or s.st_size != d.st_size or s.st_mtime > d.st_mtime:
                shutil.copy2(f, dst)
        except OSError:
            pass


def run_custom(cmd):
    return subprocess.run(cmd, shell=True, cwd=ROOT, capture_output=True, text=True, timeout=900)


def run_pipeline(zscore, custom_cmd):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    DATA.mkdir(parents=True, exist_ok=True)

    with STATE.lock:
        if STATE.mode != "live" or STATE.status == "running":
            return False
    if _stop_pipeline_without_entitlement():
        return True
    with STATE.lock:
        STATE.status, STATE.error, STATE.step = "running", "", "Copy logs"
        STATE.bump()
    t0 = time.time()
    # Audit H1: hold the detection lock for the whole run so a promote (part_b.py / the
    # training console) never swaps models/ halfway through scoring.
    with PIPELINE_LOCK.detection_running(ROOT / "runs") as beat:
        _run_pipeline_locked(zscore, custom_cmd, env, t0, beat)


def _run_pipeline_locked(zscore, custom_cmd, env, t0, beat):
    try:
        if _stop_pipeline_without_entitlement():
            return True
        sync_logs(STATE.watch_dir)
        if custom_cmd:
            if _stop_pipeline_without_entitlement():
                return True
            with STATE.lock:
                STATE.step = "Custom command"
                STATE.bump()
            r = run_custom(custom_cmd)
            if r.returncode != 0:
                raise RuntimeError("custom command failed:\n" + tail(r.stdout + r.stderr))
        else:
            for name, cmd, fatal in pipeline_steps(zscore):
                if _stop_pipeline_without_entitlement():
                    return True
                beat()
                with STATE.lock:
                    STATE.step = name
                    STATE.bump()
                r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True,
                                   text=True, timeout=900, encoding="utf-8", errors="replace")
                if r.returncode != 0 and fatal:
                    raise RuntimeError(f"{name} failed:\n" + tail(r.stdout + r.stderr))
        if _stop_pipeline_without_entitlement():
            return True
        load_alerts(force=True)
        auto_triage_pass()
        with STATE.lock:
            STATE.status, STATE.step = "idle", ""
            STATE.last_run_at, STATE.last_duration = time.time(), time.time() - t0
            STATE.runs += 1
            record_history()
            STATE.bump()
        EXPORTS.trigger()
        return True
    except Exception as e:  # keep the watcher alive, show the reason on the page
        with STATE.lock:
            STATE.status, STATE.step, STATE.error = "error", "", str(e)[-1500:]
            STATE.last_run_at, STATE.last_duration = time.time(), time.time() - t0
            STATE.bump()
        return True


def _stop_pipeline_without_entitlement():
    # The standalone lab SOC keeps processing its own logs; a customer workspace
    # being unlinked or suspended only changes what that customer may see.
    if CAPTURE_STOP_REQUEST.is_set() and not _standalone_lab_capture():
        access = dict(STATE.capture_access)
        if access.get("allowed"):
            access.update({
                "allowed": False,
                "read_only": True,
                "status": "suspended",
                "message": "Monitoring is suspended. Any pipeline step already running may finish; existing dashboard results are read-only.",
            })
            _set_cached_capture_access(access)
        with STATE.lock:
            if STATE.status == "running":
                STATE.status, STATE.step = "idle", ""
                STATE.bump()
        return True
    try:
        access = _capture_access_state()
    except (OSError, RuntimeError, ValueError) as exc:
        access = {
            "linked": bool(STORE.capture_binding().get("organization_id")),
            "allowed": False,
            "read_only": True,
            "organization_id": STORE.capture_binding().get("organization_id"),
            "status": "unavailable",
            "message": f"Capture authorization could not be checked: {exc}",
        }
    _set_cached_capture_access(access)
    if access.get("allowed"):
        return False
    with STATE.lock:
        if STATE.status == "running":
            STATE.status, STATE.step = "idle", ""
            STATE.bump()
    return True


def tail(text, n=25):
    return "\n".join(text.strip().splitlines()[-n:])


def log_signature(watch_dir):
    sig = []
    for f in sorted(Path(watch_dir).glob("*.log")):
        try:
            s = f.stat()
            sig.append((f.name, s.st_size, int(s.st_mtime)))
        except OSError:
            pass
    return tuple(sig)


def wait_for_mode_change(timeout):
    MODE_CHANGED.wait(timeout)
    with STATE.lock:
        MODE_CHANGED.clear()


def watch_loop(args):
    # last_run_sig is the log state the newest results were built from.
    # None means "never ran", so the first pass runs the pipeline once.
    prev_sig = log_signature(STATE.watch_dir)
    last_run_sig = prev_sig if args.no_initial_run else None
    last_change = time.time()
    if args.no_initial_run:
        with STATE.lock:
            if STATE.mode == "live":
                STATE.status = "idle"
                STATE.bump()
    while True:
        with STATE.lock:
            live_mode = STATE.mode == "live"
        if not live_mode:
            wait_for_mode_change(args.interval)
            continue
        sig = log_signature(STATE.watch_dir)
        if sig != prev_sig:
            prev_sig, last_change = sig, time.time()
        # run once the log has been quiet for `debounce` seconds, so a burst becomes one run
        if sig != last_run_sig and time.time() - last_change >= args.debounce:
            if run_pipeline(args.zscore, args.pipeline_cmd):
                last_run_sig = sig  # lines added during the run make sig differ again: one more run
        wait_for_mode_change(args.interval)


# ──────────────────────────────────────────────────────────────
# Demo mode: invented alerts so the page can be seen without models
# ──────────────────────────────────────────────────────────────
DEMO_RULES = [
    ("Excessive NXDOMAIN DNS Queries", "Microsoft Sentinel ASIM DNS Solution", ["CommandAndControl"], ["T1568", "T1008"]),
    ("DNS Tunneling Detection", "Project Requirement", ["Exfiltration"], ["T1572", "T1048"]),
    ("Deep Subdomain Detection", "Project Requirement", ["CommandAndControl"], ["T1572"]),
    ("ML Model Attack Detection", "ML Bridge (Path A + Path B)", ["CommandAndControl", "Exfiltration"], ["T1572", "T1568", "T1048"]),
    ("ML High Threat Score", "ML Bridge (combined threat score)", ["CommandAndControl", "Exfiltration"], ["T1572", "T1568"]),
    ("Z-score Statistical Detection - query_length", "NetSleuthXplorer + Microsoft Sentinel", ["CommandAndControl", "Exfiltration"], ["T1071.004", "T1568"]),
]
DEMO_CLIENTS = ["192.168.197.135", "192.168.223.132", "10.0.0.14", "172.18.0.2"]
DEMO_DOMAINS = ["x7k2.dns2tcp-key.com", "aGVsbG8gd29ybGQ.daumel.xyz", "apa-www.lab.local",
                "q9z1v8.exfil.example", "a.b.c.d.e.f.lab.local", "mail-ng.lab.local"]


def demo_loop(args):
    rng = random.Random(7)
    alerts = []
    queries = 0

    def demo_details(sev):
        # synthetic scores shaped like the bridge's output, flagged demo=True everywhere they surface
        a = round(rng.uniform(0.82, 0.999) if sev == "High" else rng.uniform(0.45, 0.85), 4)
        has_b = rng.random() > 0.15
        b = round(rng.uniform(0.5, 3.0), 4) if has_b else None
        comb = round(min(0.9999, 0.55 * a + (0.35 if has_b and b > 1 else 0.1) + rng.uniform(-0.05, 0.05)), 4)
        conf = "HIGH" if comb >= 0.9 else "MEDIUM" if comb >= 0.7 else "LOW"
        return {"demo": True, "ml_score_A": a, "ml_score_B": b, "has_score_B": int(has_b),
                "ml_combined_score": comb, "ml_combined_label": int(comb >= 0.4875),
                "ml_confidence": conf, "ml_threat_score": round(comb * 100, 1),
                "fusion_method": "demo", "query_type": rng.choice(["TXT", "A", "CNAME", "NULL"])}

    def make():
        name, src, tac, tech = rng.choice(DEMO_RULES)
        sev = rng.choices(["High", "Medium"], [0.45, 0.55])[0]
        dom = rng.choice(DEMO_DOMAINS)
        return {
            "alert_id": str(uuid.uuid4()), "timestamp": datetime.now().isoformat(),
            "rule_name": name, "rule_source": src, "severity": sev,
            "client_ip": rng.choice(DEMO_CLIENTS), "domain": dom,
            "details": demo_details(sev), "description": f"Demo alert for {dom} ({rng.randint(1, 999)})",
            "mitre_tactics": tac, "mitre_techniques": tech,
            "investigation_priority": "High" if sev == "High" else "Normal",
            "query_time": datetime.now().isoformat(timespec="seconds"),
        }

    noise_rng = random.Random(11)    # separate stream: the alerts above stay the same as before
    geo_rng = random.Random(23)      # separate stream: ~1 in 4 demo alerts from a synthetic public client

    def with_geo_client(alert):
        if geo_rng.random() < 0.25:
            alert["client_ip"] = geo_rng.choice(geoip.DEMO_PUBLIC_CLIENTS)
        return alert

    def make_noise(host):
        # low-risk internal update traffic, so the demo also shows what auto-triage closes on its own
        comb = round(noise_rng.uniform(0.05, 0.3), 4)
        dom = f"{host}.lab.local"
        return {
            "alert_id": str(uuid.uuid4()), "timestamp": datetime.now().isoformat(),
            "rule_name": DEMO_RULES[5][0], "rule_source": DEMO_RULES[5][1], "severity": "Low",
            "client_ip": noise_rng.choice(DEMO_CLIENTS), "domain": dom,
            "details": {"demo": True, "ml_score_A": comb, "ml_score_B": None, "has_score_B": 0,
                        "ml_combined_score": comb, "ml_combined_label": 0, "ml_confidence": "LOW",
                        "ml_threat_score": round(comb * 100, 1), "fusion_method": "demo", "query_type": "A"},
            "description": f"Demo alert for {dom} ({noise_rng.randint(1, 999)})",
            "mitre_tactics": DEMO_RULES[5][2], "mitre_techniques": DEMO_RULES[5][3],
            "investigation_priority": "Normal",
            "query_time": datetime.now().isoformat(timespec="seconds"),
        }

    active_generation = None
    first = False
    while True:
        with STATE.lock:
            demo_mode = STATE.mode == "demo"
            generation = STATE.mode_generation
            capture_access = dict(STATE.capture_access)
        if not demo_mode:
            wait_for_mode_change(max(args.interval, 2.5))
            continue
        if capture_access.get("linked") and not capture_access.get("allowed"):
            wait_for_mode_change(max(args.interval, 2.5))
            continue
        if generation != active_generation:
            alerts = [with_geo_client(make()) for _ in range(14)] + [make_noise("windowsupdate"), make_noise("cdn-cache")]
            queries = 3200
            first = True
            active_generation = generation
        if not first:
            queries += rng.randint(40, 160)
            for _ in range(rng.choice([0, 1, 1, 2, 3])):
                alerts.append(with_geo_client(make()))
        now = time.time()
        with STATE.lock:
            if STATE.mode != "demo" or STATE.mode_generation != generation:
                continue
            STATE.status = "idle"
            STATE.error = ""
            for a in alerts:
                fp = fingerprint(a)
                if fp not in STATE.first_seen:
                    STATE.first_seen[fp] = 0 if first else now
                a["_first_seen"] = STATE.first_seen[fp]
            sev = Counter(a["severity"] for a in alerts)
            STATE.alerts_data = {
                "generated": datetime.now().isoformat(), "total_queries_analyzed": queries,
                "total_alerts": len(alerts), "ml_rules_active": True,
                "alerts_by_rule": dict(Counter(a["rule_name"] for a in alerts)),
                "alerts_by_severity": dict(sev), "alerts": alerts,
            }
            STATE.runs += 1
            STATE.last_run_at, STATE.last_duration = now, 0.4
            record_history()
            STATE.baseline_loaded = True
            STATE.bump()
        auto_triage_pass()
        EXPORTS.trigger()
        first = False
        wait_for_mode_change(max(args.interval, 2.5))


# ──────────────────────────────────────────────────────────────
# API
# ──────────────────────────────────────────────────────────────
def _collection_sources(alerts):
    """Honest 'collection source' signal: unique source_file values seen in alerts
    (from pipeline details) + current data/raw directory listing.
    No invented device inventory."""
    seen = Counter()
    for a in alerts:
        details = a.get("details") or {}
        sf = details.get("source_file")
        if sf:
            seen[sf] += 1
    sources = []
    for name, count in seen.most_common():
        sources.append({"name": name, "event_count": count, "kind": "pipeline-source_file"})
    try:
        for f in sorted(RAW.glob("*.log")):
            try:
                st = f.stat()
                sources.append({
                    "name": f.name,
                    "event_count": seen.get(f.name, 0),
                    "size_bytes": st.st_size,
                    "mtime": st.st_mtime,
                    "kind": "raw-log-file",
                })
            except OSError:
                pass
    except OSError:
        pass
    return sources


def _health_band(pipeline_status, alerts_age, monitoring, has_alerts_file, interval):
    """Transparent rules for health band. Never claims Healthy just because HTTP is up."""
    reasons = []
    if not has_alerts_file:
        return "Unknown", ["No alerts file produced yet"]
    if pipeline_status == "error":
        return "Critical", ["Pipeline reported an error on its last run"]
    if alerts_age is not None and alerts_age > (10 * max(interval, 1.0)):
        reasons.append(f"Alerts file is {int(alerts_age)}s old (>10× poll interval)")
    if monitoring:
        if monitoring.get("retrain_recommended"):
            reasons.append("Monitoring report recommends retraining")
        drift = (monitoring.get("drift") or {})
        for feat, meta in drift.items():
            if isinstance(meta, dict) and meta.get("band") in ("major", "high"):
                reasons.append(f"Drift {meta.get('band')} on {feat} (PSI={meta.get('psi')})")
    if reasons:
        return "Warning", reasons
    return "Healthy", ["Pipeline idle and alerts file is fresh"]


def _alert_feed_record(a, now, mgmt_all, active_sup):
    fs = a.get("_first_seen", 0)
    fp = fp_hex(a)
    return {
        "id": a.get("alert_id"), "fp": fp, "time": a.get("timestamp"),
        "rule": a.get("rule_name"), "event_time": event_time_iso(a),
        "source": a.get("rule_source"), "severity": a.get("severity"),
        "client": a.get("client_ip"), "domain": a.get("domain"),
        "description": a.get("description"), "tactics": a.get("mitre_tactics", []),
        "techniques": a.get("mitre_techniques", []), "details": a.get("details") or {},
        "query_time": a.get("query_time"),
        "investigation_priority": a.get("investigation_priority"),
        "is_new": bool(fs) and now - fs < 45,
        "management": mgmt_all.get(fp),
        "suppressed": suppression_for(a, active_sup),
    }


def build_state(t_from=None, t_to=None):
    mgmt_all = STORE.all_alert_mgmt()
    active_sup = STORE.suppressions(active_only=True)
    model_version = model_info().get("model_version")
    integrations_status = export_status()
    with STATE.lock:
        mode = STATE.mode
        store = DEMO_STORE if mode == "demo" else STORE
        mgmt_all = store.all_alert_mgmt()
        d = scope_data(STATE.alerts_data or {})
        alerts = list(d.get("alerts", []))
        now = time.time()
        alerts.sort(key=lambda a: (a.get("_first_seen", 0), a.get("timestamp", "")), reverse=True)
        feed = []
        # The time range is applied before the feed cap, so a bounded range is not limited to
        # the newest FEED_LIMIT alerts overall.
        in_range = [a for a in alerts if in_time_range(a, t_from, t_to)]
        feed_matched = len(in_range)
        for a in in_range[:FEED_LIMIT]:
            feed.append(_alert_feed_record(a, now, mgmt_all, active_sup))
        ips = Counter(a.get("client_ip") for a in alerts if a.get("client_ip") not in (None, "multiple", "unknown"))
        doms = Counter(a.get("domain") for a in alerts if a.get("domain") not in (None, "N/A", "unknown"))
        techs = Counter(t for a in alerts for t in a.get("mitre_techniques", []))
        meta = (read_json(METADATA) or {}) if mode == "live" else {}
        monitoring = read_json(MONITOR) if mode == "live" else None
        try:
            alerts_mtime = ALERTS.stat().st_mtime
            alerts_age = now - alerts_mtime
            has_alerts_file = True
        except OSError:
            alerts_mtime = None
            alerts_age = None
            has_alerts_file = bool(STATE.alerts_data)  # demo mode synthesises in-memory
        # In demo mode we build alerts in memory with no file; treat as fresh
        if mode == "demo":
            has_alerts_file = bool(STATE.alerts_data)
            alerts_mtime = None
            alerts_age = 0 if has_alerts_file else None
        band, band_reasons = _health_band(STATE.status, alerts_age, monitoring,
                                          has_alerts_file, STATE.poll_interval)
        sources = [] if mode == "demo" else _collection_sources(alerts)

        return {
            "version": STATE.version,
            "now": now,
            "mode": mode,
            "watch_dir": STATE.watch_dir,
            "capture": dict(STATE.capture_access),
            "pipeline": {
                "status": STATE.status, "step": STATE.step, "error": STATE.error,
                "last_run_at": STATE.last_run_at, "last_duration": STATE.last_duration, "runs": STATE.runs,
            },
            "totals": {
                "alerts": d.get("total_alerts", 0),
                "queries": d.get("total_queries_analyzed", 0),
                "by_severity": dict(Counter(a.get("severity") for a in alerts)),
                "by_rule": dict(Counter(a.get("rule_name") for a in alerts)),
                "ml_active": d.get("ml_rules_active"),
                "generated": d.get("generated"),
                "new_alerts": sum(1 for f in feed if f["is_new"]),
            },
            "top_clients": ips.most_common(6),
            "top_domains": doms.most_common(6),
            "top_techniques": techs.most_common(6),
            "feed": feed,
            "feed_matched": feed_matched,
            # The query-rate history is SOC-wide, so a customer view leaves it out.
            "history": STATE.history[-HISTORY_LIMIT:] if REQUEST_SCOPE.get() is None else [],
            "scope": None if REQUEST_SCOPE.get() is None else {"domains": list(REQUEST_SCOPE.get())},
            "monitoring": monitoring,
            "models": {k: meta.get(k) for k in ("last_trained", "total_samples", "attack_samples", "benign_samples")},
            "model_version": model_version,
            "integrations": integrations_status,
            "sources": sources,
            "health": {
                "band": band,
                "reasons": band_reasons,
                "pipeline_status": STATE.status,
                "pipeline_last_run_at": STATE.last_run_at,
                "pipeline_last_duration": STATE.last_duration,
                "pipeline_runs": STATE.runs,
                "pipeline_error": STATE.error,
                "alerts_file_mtime": alerts_mtime,
                "alerts_file_age_seconds": alerts_age,
                "has_alerts_file": has_alerts_file,
                "retrain_recommended": (monitoring or {}).get("retrain_recommended") if monitoring else None,
            },
        }


# ──────────────────────────────────────────────────────────────
# Request helpers / routing for management APIs
# ──────────────────────────────────────────────────────────────
MAX_BODY_BYTES = 64 * 1024   # 64 KiB per POST
PAGE_ROUTES = {
    "/": "soc.html",
    "/soc": "soc.html", "/soc.html": "soc.html",
    "/alerts": "alerts.html", "/alerts.html": "alerts.html",
    "/events": "events.html", "/events.html": "events.html",
    "/devices": "devices.html", "/devices.html": "devices.html",
    "/triage": "triage.html", "/triage.html": "triage.html",
}

ALERT_FP_RE = re.compile(r"^/api/alerts/([0-9a-f]{8,32})(/[a-z]+)?$")
EVENT_FP_RE = re.compile(r"^/api/events/([0-9a-f]{8,32})$")
INCIDENT_RE = re.compile(r"^/api/incidents/(inc-[0-9a-f]{6,12})(/action)?$")
SUPPRESSION_RE = re.compile(r"^/api/suppressions/(sup-[0-9a-f]{10})/delete$")


def _qfloat(query, key, default, lo, hi):
    try:
        v = float((query.get(key) or [default])[0])
    except (TypeError, ValueError):
        return default
    if v != v:
        return default
    return max(lo, min(hi, v))


def event_epoch(a):
    """When the DNS activity behind an alert happened, as epoch seconds (None if unknown).

    `timestamp` is when the pipeline wrote the alert, so a re-run stamps old traffic with today's
    date. Time-range filters use the query time (or the rule's time window) and fall back to the
    alert timestamp only when the alert carries neither.
    """
    d = a.get("details") or {}
    # Overflow summaries carry the last summarised query time. The engine labels that log-local
    # time as +00:00, so the label is dropped to keep it on the same clock as query_time.
    last = str(d.get("last_time") or "").replace("+00:00", "")
    for v in (a.get("query_time"), d.get("query_time"), d.get("time_window"), last, a.get("timestamp")):
        t = _parse_ts(v) if v else None
        if t is not None:
            return t
    return None


def event_time_iso(a):
    t = event_epoch(a)
    try:
        return None if t is None else datetime.fromtimestamp(t).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def time_bounds(query):
    """Parse ?from=&to= (epoch seconds or ISO-8601). Returns (lo, hi, error)."""
    out = []
    for key in ("from", "to"):
        raw = (query.get(key) or [""])[0].strip()
        if not raw:
            out.append(None)
            continue
        t = _parse_ts(raw)
        if t is None or t != t or t in (float("inf"), float("-inf")):
            return None, None, f"{key} must be epoch seconds or an ISO-8601 timestamp"
        out.append(t)
    lo, hi = out
    if lo is not None and hi is not None and lo >= hi:
        return None, None, "from must be earlier than to"
    return lo, hi, None


def in_time_range(a, lo, hi):
    """from is inclusive, to is exclusive. Alerts with no usable time never match a bounded range."""
    if lo is None and hi is None:
        return True
    t = event_epoch(a)
    if t is None:
        return False
    return (lo is None or t >= lo) and (hi is None or t < hi)


def _json_body(req):
    """Read JSON POST body with a size cap. Returns (ok, value|error_dict)."""
    length = req.headers.get("Content-Length")
    if length is None:
        return False, {"error": "Content-Length required"}
    try:
        n = int(length)
    except ValueError:
        return False, {"error": "Content-Length invalid"}
    if n < 0 or n > MAX_BODY_BYTES:
        return False, {"error": f"body must be 0..{MAX_BODY_BYTES} bytes"}
    if n == 0:
        return True, {}
    raw = req.rfile.read(n)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        return False, {"error": f"invalid JSON: {e}"}
    if not isinstance(value, dict):
        return False, {"error": "body must be a JSON object"}
    # keys starting with "_" are internal (e.g. _approved_by set by the four-eyes flow); never from clients
    return True, {k: v for k, v in value.items() if not str(k).startswith("_")}


def _actor(body, default="unknown-analyst"):
    # No login on this localhost tool: only accept actor ids that exist in analysts.json so the
    # audit trail cannot be filled with arbitrary names.
    actor = body.get("actor") if isinstance(body, dict) else None
    if not isinstance(actor, str) or not actor.strip():
        return default
    actor = actor.strip()[:80]
    if not any(a.get("id") == actor for a in STORE.analysts()):
        return default
    return actor


def actor_tier(actor):
    for a in current_store().analysts():
        if a.get("id") == actor:
            return role_tier(a.get("role"))
    return 0


def authorize(actor, perm):
    """None when allowed, else (403, body). Tier comes from the actor's role in analysts.json."""
    need = PERMISSIONS.get(perm, 2)
    have = actor_tier(actor)
    if have >= need:
        return None
    return 403, {"error": f"'{perm}' needs Tier {need}+ (you are acting as {actor}, Tier {have})",
                 "required_tier": need, "actor_tier": have,
                 "note": "Tier guardrails are a workflow control; this dashboard has no login."}


# ──────────────────────────────────────────────────────────────
# Request security (CSRF / DNS-rebinding / headers)
# ──────────────────────────────────────────────────────────────
SECURITY = {
    "allowed_hosts": {"127.0.0.1", "localhost", "::1"},
    "csp_report_only": False,
    "run_min_gap": 10.0,
}
_RUN_GATE = {"last": 0.0, "lock": threading.Lock()}

CSP_TEMPLATE = ("default-src 'self'; script-src 'self' 'nonce-{nonce}'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
BASE_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)
_SCRIPT_TAG_RE = re.compile(rb"<script(?=[\s>])", re.IGNORECASE)


def _host_name(host_header):
    if not host_header:
        return None
    try:
        return urlparse("//" + host_header.strip()).hostname
    except ValueError:
        return None


def is_training_api(path):
    return path == "/training/api" or path.startswith("/training/api/")


def check_request(method, headers, path=""):
    """Returns None when the request may proceed, else (http_status, error_message)."""
    internal_token = os.environ.get("SOC_INTERNAL_TOKEN", "")
    if internal_token and not secrets.compare_digest(
            headers.get("X-SOC-Internal-Token", ""), internal_token):
        return 403, "gateway authentication required"
    host = headers.get("Host") or ""
    if _host_name(host) not in SECURITY["allowed_hosts"]:
        return 403, "Host header not allowed"
    if method != "POST":
        return None
    training = is_training_api(path)
    ctype = (headers.get("Content-Type") or "").split(";")[0].strip().lower()
    # the training console uploads datasets (multipart) and sends body-less POSTs (cancel, rollback)
    # (/training/api/datasets/upload streams the raw file as application/octet-stream)
    allowed = (("application/json", "multipart/form-data", "application/octet-stream", "")
               if training else ("application/json",))
    if ctype not in allowed:
        return 415, "Content-Type must be application/json"
    origin = headers.get("Origin")
    local_demo_post_paths = {
        "/api/dns-test/run",
        "/api/dns-zone/create",
        "/api/dns-zone/record",
        "/api/dns-zone/delete",
        "/api/dns-zone/simulate",
        "/api/capture/register",
        "/api/capture/unlink",
    }
    if origin is not None and origin not in (f"http://{host}", f"https://{host}"):
        if path not in local_demo_post_paths or not _allowed_local_origin(origin):
            return 403, "cross-origin request rejected"
    site = headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("same-origin", "none"):
        local_site = (
            site == "same-site"
            and path in local_demo_post_paths
            and _allowed_local_origin(origin or "")
        )
        if not local_site:
            return 403, "cross-site request rejected"
    if training:
        # its own custom X-Admin-Token header forces a CORS preflight just like X-SOC-Request;
        # the training API then checks the token value itself
        if not headers.get("X-Admin-Token"):
            return 403, "X-Admin-Token header required"
        return None
    if headers.get("X-SOC-Request") != "1":
        return 403, "X-SOC-Request: 1 header required"
    return None


def inject_nonce(html_bytes, nonce):
    return _SCRIPT_TAG_RE.sub(b'<script nonce="' + nonce.encode("ascii") + b'"', html_bytes)


def run_gate_allows(now=None):
    now = time.time() if now is None else now
    with _RUN_GATE["lock"]:
        wait = SECURITY["run_min_gap"] - (now - _RUN_GATE["last"])
        if wait > 0:
            return False, wait
        _RUN_GATE["last"] = now
        return True, 0.0


# ── per-customer view ─────────────────────────────────────────────
# None = an analyst (sees everything). A tuple of domains = a DNSGuard website customer, who
# sees only alerts for their own domain(s). Set per request from the gateway's
# X-SOC-Customer-Org header (trusted only with the gateway's internal token).
REQUEST_SCOPE = contextvars.ContextVar("REQUEST_SCOPE", default=None)
_SCOPE_CACHE = {}          # org id → (expires, domains)
_SCOPED_QUERY_CACHE = {}   # (domains, file signature) → count


def customer_scope_domains(organization_id):
    """The domains a customer workspace may see: its simulated zone and its saved domain."""
    cached = _SCOPE_CACHE.get(organization_id)
    if cached and cached[0] > time.time():
        return cached[1]
    domains = set()
    zone, _entry = _workspace_zone(organization_id)
    if zone:
        domains.add(zone)
    try:
        saved = _workspace_domain(organization_id)
    except (OSError, RuntimeError, ValueError):
        saved = ""
    if saved:
        domains.add(saved)
    result = tuple(sorted(domains))
    _SCOPE_CACHE[organization_id] = (time.time() + 30, result)
    return result


def _name_in(name, domains):
    if not isinstance(name, str):
        return False
    name = name.lower().rstrip(".")
    return any(name == d or name.endswith("." + d) for d in domains)


def alert_in_scope(alert, domains):
    details = alert.get("details") or {}
    if any(_name_in(n, domains) for n in (
            alert.get("domain"), alert.get("query"), alert.get("qname"),
            details.get("query"), details.get("qname"), details.get("domain"))):
        return True
    # Aggregate alerts (e.g. the NXDOMAIN rule) keep domain "N/A" and list the real
    # names under details.sample_domains; match the workspace against those.
    samples = details.get("sample_domains")
    return isinstance(samples, list) and any(_name_in(n, domains) for n in samples)


def scoped_query_count(domains):
    """DNS queries to domains in the SOC's raw logs (cached until the logs change)."""
    files = sorted(RAW.glob("*.log"))
    signature = tuple((f.name, f.stat().st_size) for f in files)
    key = (domains, signature)
    if key not in _SCOPED_QUERY_CACHE:
        count = 0
        for f in files:
            with open(f, "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    start = line.find("QNAME: ")
                    if start >= 0 and _name_in(line[start + 7:line.find(";", start)], domains):
                        count += 1
        _SCOPED_QUERY_CACHE.clear()
        _SCOPED_QUERY_CACHE[key] = count
    return _SCOPED_QUERY_CACHE[key]


def scope_data(data):
    """STATE.alerts_data as the current request may see it."""
    domains = REQUEST_SCOPE.get()
    if domains is None or not data:
        return data
    alerts = [a for a in data.get("alerts", []) if alert_in_scope(a, domains)]
    view = dict(data, alerts=alerts, total_alerts=len(alerts))
    try:
        view["total_queries_analyzed"] = scoped_query_count(domains)
    except OSError:
        view["total_queries_analyzed"] = None
    return view


def _find_alert_by_fp(fp):
    """Locate a live alert dict by its fp_hex in the current alerts_data."""
    with STATE.lock:
        d = scope_data(STATE.alerts_data or {})
        for a in d.get("alerts", []):
            if fp_hex(a) == fp:
                return a
    return None


FP_HEX_RE = re.compile(r"^[0-9a-f]{8,32}$")


def alert_known(fp, live=None):
    """True if fp is an alert the dashboard knows (audit fix F1): in the live feed, or it already has
    a management record (so an alert that has aged out of the feed can still be updated)."""
    if not isinstance(fp, str) or not FP_HEX_RE.match(fp):
        return False
    if live is not None:
        if fp in live:
            return True
    elif _find_alert_by_fp(fp) is not None:
        return True
    return STORE.get_alert_mgmt(fp) is not None


def _match_event(a, q):
    """Substring filters for /api/events."""
    def has(field, key):
        v = q.get(key)
        if not v:
            return True
        want = v[0].lower()
        got = str(a.get(field, "") or "").lower()
        return want in got
    if q.get("severity") and (a.get("severity") not in q.get("severity")):
        return False
    if q.get("source") and (a.get("rule_source") not in q.get("source")):
        return False
    if not (has("domain", "domain") and has("client_ip", "ip")
            and has("rule_name", "rule")):
        return False
    if q.get("technique"):
        want = q["technique"][0].lower()
        techs = [str(t).lower() for t in (a.get("mitre_techniques") or [])]
        if not any(want in t for t in techs):
            return False
    if q.get("q"):
        hay = " ".join(str(a.get(k, "") or "") for k in (
            "rule_name", "rule_source", "client_ip", "domain", "description")).lower()
        det = str(a.get("details") or "").lower()
        if q["q"][0].lower() not in hay + " " + det:
            return False
    return True


def _derive_devices():
    """Honest client-IP + collection-source summary. NOT a device inventory."""
    with STATE.lock:
        alerts = list(scope_data(STATE.alerts_data or {}).get("alerts", []))
    now = time.time()
    by_ip = {}
    for a in alerts:
        ip = a.get("client_ip")
        if not ip or ip in ("multiple", "unknown"):
            continue
        rec = by_ip.setdefault(ip, {
            "ip": ip, "event_count": 0, "domains": set(),
            "first_seen": None, "last_seen": None,
            "severity": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "enriched_dns": None, "enriched_reputation": None,
        })
        rec["event_count"] += 1
        if a.get("domain"):
            rec["domains"].add(a["domain"])
        ts = a.get("timestamp") or ""
        try:
            epoch = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except Exception:
            epoch = a.get("_first_seen") or now
        if rec["first_seen"] is None or epoch < rec["first_seen"]:
            rec["first_seen"] = epoch
        if rec["last_seen"] is None or epoch > rec["last_seen"]:
            rec["last_seen"] = epoch
        sev = a.get("severity")
        if sev in rec["severity"]:
            rec["severity"][sev] += 1
        details = a.get("details") or {}
        if details.get("enriched_dns"):
            rec["enriched_dns"] = details["enriched_dns"]
        if details.get("enriched_reputation"):
            rec["enriched_reputation"] = details["enriched_reputation"]
    out = []
    interval = STATE.poll_interval or 3.0
    for rec in by_ip.values():
        rec["domain_count"] = len(rec["domains"])
        rec.pop("domains", None)
        age = now - (rec["last_seen"] or now)
        if age <= interval * 5:
            rec["status"] = "Active"
        elif age <= interval * 20:
            rec["status"] = "Quiet"
        else:
            rec["status"] = "Unknown"
        out.append(rec)
    out.sort(key=lambda r: r["event_count"], reverse=True)
    return out


OPEN_STATUSES = ("Open", "Acknowledged", "Investigating", "Escalated")


def _stats(values):
    vals = sorted(v for v in values if v is not None and v >= 0)
    if not vals:
        return {"n": 0, "mean": None, "median": None, "p90": None}
    n = len(vals)
    mid = vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2
    return {"n": n, "mean": round(sum(vals) / n, 1), "median": round(mid, 1),
            "p90": round(vals[min(n - 1, int(round(0.9 * (n - 1))))], 1)}


def _live_alerts():
    with STATE.lock:
        return list(scope_data(STATE.alerts_data or {}).get("alerts", []))


def compute_metrics(hours=24.0):
    """SOC KPIs over alerts detected in the last `hours`.
    MTTD = alert time − DNS query time (pipeline latency); MTTA/MTTR = analyst ack/resolve − alert time.
    Alerts no analyst has touched count as Open."""
    now = time.time()
    cutoff = now - hours * 3600
    mgmt_all = STORE.all_alert_mgmt()
    analysts = {a["id"]: a for a in STORE.analysts()}
    active_sup = STORE.suppressions(active_only=True)
    ttd, tta, ttr = [], [], []
    open_by_sev, status_counts, verdicts = Counter(), Counter(), Counter()
    matrix = {}
    if REQUEST_SCOPE.get() is not None:
        analysts = {}  # a customer doesn't see analyst workload
    workload = {aid: {"analyst": aid, "name": a.get("name"), "open": 0, "total": 0} for aid, a in analysts.items()}
    sla_breached = 0
    in_window = 0
    suppressed = 0
    escalated = dispositioned = 0
    auto_alerts, auto_case_keys = 0, set()
    by_rule = {}
    for a in _live_alerts():
        t_alert = _parse_ts(a.get("timestamp"))
        if t_alert is not None and t_alert < cutoff:
            continue
        in_window += 1
        fp = fp_hex(a)
        rec = mgmt_all.get(fp) or {}
        status = rec.get("status") or "Open"
        sev = a.get("severity") or "Medium"
        status_counts[status] += 1
        if suppression_for(a, active_sup):
            suppressed += 1
        if status in OPEN_STATUSES:
            open_by_sev[sev] += 1
        t_query = _parse_ts(a.get("query_time"))
        if t_alert is not None and t_query is not None:
            ttd.append(t_alert - t_query)
        t_ack = _parse_ts(rec.get("acknowledged_at"))
        t_done = _parse_ts(rec.get("resolved_at")) or _parse_ts(rec.get("closed_at"))
        if t_alert is not None:
            if t_ack is not None:
                tta.append(t_ack - t_alert)
            if t_done is not None and not rec.get("auto_closed"):   # MTTR stays an analyst measure
                ttr.append(t_done - t_alert)
            target = ACK_SLA_SECONDS.get(sev, ACK_SLA_SECONDS["Medium"])
            # acknowledged late, or still unacknowledged and open past the target
            waited = t_ack if t_ack is not None else (now if status in OPEN_STATUSES else None)
            if waited is not None and waited - t_alert > target:
                sla_breached += 1
        if rec.get("auto_closed"):
            auto_alerts += 1
            auto_case_keys.add((rec["auto_closed"] or {}).get("case_key"))
        if rec.get("verdict"):
            verdicts[rec["verdict"]] += 1
            by_rule.setdefault(a.get("rule_name") or "?", Counter())[rec["verdict"]] += 1
        if rec.get("escalated") or status == "Escalated":
            escalated += 1
        if rec.get("escalated") or rec.get("verdict") or status in ("Resolved", "Closed"):
            dispositioned += 1
        who = rec.get("assigned_to")
        if who:
            w = workload.setdefault(who, {"analyst": who, "name": None, "open": 0, "total": 0})
            w["total"] += 1
            if status in OPEN_STATUSES:
                w["open"] += 1
        for tac in a.get("mitre_tactics") or ["Unmapped"]:
            row = matrix.setdefault(tac, {})
            for tech in a.get("mitre_techniques") or ["—"]:
                row[tech] = row.get(tech, 0) + 1
    judged = sum(verdicts.values())
    fp_n = sum(n for v, n in verdicts.items() if v in FP_VERDICTS)
    rule_rows = []
    for rule, c in by_rule.items():
        tot = sum(c.values())
        rule_rows.append({"rule": rule, "judged": tot, "false_positive": sum(n for v, n in c.items() if v in FP_VERDICTS),
                          "true_positive": c.get("true_positive", 0),
                          "fp_rate": round(sum(n for v, n in c.items() if v in FP_VERDICTS) / tot, 4)})
    rule_rows.sort(key=lambda r: (-r["false_positive"], r["rule"]))
    tsnap = STORE.triage_snapshot()
    pending = sum(1 for r in tsnap["close_requests"].values() if r.get("status") == "pending")
    # Auto-triage funnel over the domain-level cases currently in the feed (the grouping it works on).
    entity = triage_cases("entity")
    auto_cases = len(auto_case_keys & set(entity))
    routed = 0
    for key, case in entity.items():
        rec_auto = (tsnap["cases"].get(key) or {}).get("auto") or {}
        if rec_auto.get("action") == "route" and not rec_auto.get("overridden_by") and any(
                _member_status(mgmt_all, fp) in ("Open", "Acknowledged", "Investigating") for _, fp in case["items"]):
            routed += 1
    policy = auto_policy()
    minutes = float(policy.get("minutes_saved_per_case") or 0)
    incidents = len(current_store().incidents())
    return {
        "auto_triage": {
            "enabled": bool(policy.get("enabled")),
            "funnel": {"alerts_ingested": in_window, "cases": len(entity), "auto_closed_cases": auto_cases,
                       "auto_closed_alerts": auto_alerts, "routed_cases": routed,
                       "needs_review_cases": max(0, len(entity) - auto_cases - routed)},
            "incidents": incidents,
            "alert_to_incident_ratio": (round(in_window / incidents, 1) if incidents else None),
            "analyst_hours_saved": round(auto_cases * minutes / 60.0, 2),
            "minutes_saved_per_case": minutes,
            "note": ("Hours saved is an estimate: auto-closed cases times minutes_saved_per_case. "
                     "Auto-closed alerts carry no analyst verdict and are left out of MTTR."),
        },
        "window_hours": hours,
        "generated_at": _iso_now(),
        "alerts_in_window": in_window,
        "suppressed_in_window": suppressed,
        "mttd_seconds": _stats(ttd),
        "mtta_seconds": _stats(tta),
        "mttr_seconds": _stats(ttr),
        "ack_sla_seconds": ACK_SLA_SECONDS,
        "ack_sla_breached": sla_breached,
        "open_by_severity": dict(open_by_sev),
        "status_counts": dict(status_counts),
        "verdicts": dict(verdicts),
        "false_positive_rate": (round(fp_n / judged, 4) if judged else None),
        "verdicts_by_rule": rule_rows,
        "escalated": escalated,
        "escalation_rate": (round(escalated / dispositioned, 4) if dispositioned else None),
        "pending_close_approvals": pending,
        "workload": sorted(workload.values(), key=lambda w: (-w["open"], w["analyst"])),
        "attack_matrix": matrix,
        "notes": ("MTTD is pipeline latency (alert time minus DNS query time), not attacker dwell time. "
                  "Untouched alerts count as Open."),
    }


def _registered_domain(domain):
    # approximation (no public-suffix list): last two labels
    labels = [l for l in str(domain or "").lower().rstrip(".").split(".") if l]
    return ".".join(labels[-2:]) if len(labels) >= 2 else None


def related_alerts(fp, window=900.0, limit=50):
    alerts = _live_alerts()
    base = next((a for a in alerts if fp_hex(a) == fp), None)
    if base is None:
        return None
    t0 = _parse_ts(base.get("timestamp"))
    ip = base.get("client_ip")
    ip = None if ip in (None, "multiple", "unknown") else ip
    reg = _registered_domain(base.get("domain"))
    out = []
    for a in alerts:
        afp = fp_hex(a)
        if afp == fp:
            continue
        reasons = []
        if ip and a.get("client_ip") == ip:
            reasons.append("same client IP")
        if reg and _registered_domain(a.get("domain")) == reg:
            reasons.append("same registered domain")
        if not reasons:
            continue
        t = _parse_ts(a.get("timestamp"))
        dt = None if (t is None or t0 is None) else t - t0
        if dt is not None and abs(dt) > window:
            continue
        out.append({"fp": afp, "rule": a.get("rule_name"), "severity": a.get("severity"),
                    "client": a.get("client_ip"), "domain": a.get("domain"), "time": a.get("timestamp"),
                    "delta_seconds": None if dt is None else round(dt, 1), "reasons": reasons})
    out.sort(key=lambda r: abs(r["delta_seconds"]) if r["delta_seconds"] is not None else float("inf"))
    return {"fp": fp, "window_seconds": window, "client_ip": ip, "registered_domain": reg,
            "records": out[:limit], "total": len(out),
            "note": "Registered domain = last two labels (no public-suffix list), so treat it as an approximation."}


def handover_report(hours=8.0):
    now = time.time()
    cutoff = now - hours * 3600
    audit = [r for r in STORE.audit(limit=10000) if (_parse_ts(r.get("timestamp")) or 0) >= cutoff]
    mgmt_all = STORE.all_alert_mgmt()
    alerts = {fp_hex(a): a for a in _live_alerts()}
    escalated, unassigned_high = [], []
    for fp, a in alerts.items():
        rec = mgmt_all.get(fp) or {}
        status = rec.get("status") or "Open"
        if status not in OPEN_STATUSES:
            continue
        row = {"fp": fp, "rule": a.get("rule_name"), "severity": a.get("severity"),
               "client": a.get("client_ip"), "domain": a.get("domain"), "status": status,
               "assigned_to": rec.get("assigned_to")}
        if status == "Escalated" or rec.get("escalated"):
            escalated.append(row)
        elif a.get("severity") in ("High", "Critical") and not rec.get("assigned_to"):
            unassigned_high.append(row)
    open_incidents = [{"id": i["id"], "title": i["title"], "severity": i["severity"], "status": i["status"]}
                      for i in STORE.incidents() if i.get("status") != "Closed"]
    return {
        "window_hours": hours,
        "generated_at": _iso_now(),
        "pipeline": {"status": STATE.status, "runs": STATE.runs, "error": STATE.error or None},
        "activity": {"by_action": dict(Counter(r["action"] for r in audit)),
                     "by_actor": dict(Counter(r["actor"] for r in audit))},
        "escalated_open": escalated[:100],
        "unassigned_high_open": unassigned_high[:100],
        "open_incidents": open_incidents,
        "metrics": compute_metrics(hours),
    }


def handover_markdown(rep):
    def md(s):
        if isinstance(s, dict):
            s = ", ".join(f"{k} {v}" for k, v in sorted(s.items())) or "none"
        return str(s if s is not None else "—").replace("|", "\\|").replace("\n", " ")
    m = rep["metrics"]
    lines = [f"# SOC shift handover ({md(rep['generated_at'])}, last {rep['window_hours']:g} h)", "",
             f"- Pipeline: {md(rep['pipeline']['status'])}, {rep['pipeline']['runs']} runs"
             + (f", last error: {md(rep['pipeline']['error'])}" if rep["pipeline"]["error"] else ""),
             f"- Alerts in window: {m['alerts_in_window']} (suppressed {m['suppressed_in_window']}); "
             f"open by severity: {md(m['open_by_severity'])}",
             f"- MTTA median: {md(m['mtta_seconds']['median'])} s; MTTR median: {md(m['mttr_seconds']['median'])} s; "
             f"ack-SLA breaches: {m['ack_sla_breached']}",
             f"- Verdicts: {md(m['verdicts'])}", "",
             "## Escalated, still open", ""]
    rows = rep["escalated_open"] or []
    lines += (["| fp | severity | rule | client | domain | assigned |", "|---|---|---|---|---|---|"]
              + [f"| {r['fp'][:8]} | {md(r['severity'])} | {md(r['rule'])} | {md(r['client'])} | {md(r['domain'])} | {md(r['assigned_to'])} |" for r in rows]
              if rows else ["None."])
    lines += ["", "## High severity, open and unassigned", ""]
    rows = rep["unassigned_high_open"] or []
    lines += (["| fp | rule | client | domain |", "|---|---|---|---|"]
              + [f"| {r['fp'][:8]} | {md(r['rule'])} | {md(r['client'])} | {md(r['domain'])} |" for r in rows]
              if rows else ["None."])
    lines += ["", "## Open incidents", ""]
    lines += ([f"- {md(i['id'])} [{md(i['severity'])}] {md(i['title'])} ({md(i['status'])})" for i in rep["open_incidents"]]
              or ["None."])
    lines += ["", "## Analyst activity", ""]
    lines += ([f"- {md(k)}: {v}" for k, v in sorted(rep["activity"]["by_action"].items())] or ["No actions recorded."])
    return "\n".join(lines) + "\n"


# ──────────────────────────────────────────────────────────────
# Tier 1 triage workbench: cases = groups of alerts (see dashboard/evidence.py)
# ──────────────────────────────────────────────────────────────
TRIAGE_DEFAULTS = {"internal_zones": ["lab.local"], "resolvers": [], "default_group": "source",
                   "tranco_path": str(HERE / "data" / "tranco.csv"), "tranco_top_n": 100000,
                   "auto": dict(autotriage.DEFAULT_POLICY)}
ENRICH_DEFAULTS = {"virustotal": {"enabled": False, "api_key": None, "ttl_hours": 24, "min_interval_seconds": 15},
                   "abuseipdb": {"enabled": False, "api_key": None, "ttl_hours": 24, "min_interval_seconds": 2}}
SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
STATUS_RANK = {"Open": 0, "Acknowledged": 1, "Investigating": 2, "Escalated": 3, "Resolved": 4, "Closed": 5}
CLOSE_CLASSES = ("true_positive", "benign_positive", "fp_model_logic", "fp_bad_data", "duplicate", "undetermined")
ESCALATION_FIELDS = ("summary", "evidence", "checks_done", "hypothesis", "recommended_action")
REQUIRED_MANUAL = tuple(c[0] for c in evidence.CHECKLIST if c[3])
TRIAGE_CASE_RE = re.compile(r"^/api/triage/case/(c-[0-9a-f]{12})(/[a-z]+)?$")
TRIAGE_REQ_RE = re.compile(r"^/api/triage/requests/(cr-[0-9a-f]{10})/(approve|reject)$")
ENRICH_RE = re.compile(r"^/api/enrich/(domain|ip)/([A-Za-z0-9._:\-]{1,253})$")


def _config_records():
    raw = read_json(STORE_FILES["config"]) or {}
    return raw.get("records") if isinstance(raw, dict) and isinstance(raw.get("records"), dict) else {}


def triage_config():
    user = _config_records().get("triage")
    return {**TRIAGE_DEFAULTS, **(user if isinstance(user, dict) else {})}


def auto_policy():
    user = triage_config().get("auto")
    return {**autotriage.DEFAULT_POLICY, **(user if isinstance(user, dict) else {})}


def enrichment_config():
    user = _config_records().get("enrichment")
    user = user if isinstance(user, dict) else {}
    return {k: {**v, **(user.get(k) if isinstance(user.get(k), dict) else {})} for k, v in ENRICH_DEFAULTS.items()}


FEATURES = evidence.FeatureIndex(WEEK3_ML)
_TRANCO = {"obj": None}
_CASE_CACHE = {"sig": None, "cases": None, "lock": threading.Lock()}
_EVIDENCE_CACHE = {}
_EVIDENCE_LOCK = threading.Lock()


def tranco():
    cfg = triage_config()
    t = _TRANCO["obj"]
    if t is None or str(t.path) != str(cfg["tranco_path"]) or t.top_n != int(cfg["tranco_top_n"]):
        t = _TRANCO["obj"] = evidence.Tranco(cfg["tranco_path"], cfg["tranco_top_n"])
    return t


GEO = geoip.GeoLocator()   # offline: config/geo_sites.json + data/geo/dbip-city-lite.mmdb
ENRICHER = evidence.OnlineEnricher(enrichment_config, STORE.enrich_get, STORE.enrich_put,
                                   lambda: triage_config()["internal_zones"])


def _feature_snapshot():
    return None if STATE.mode == "demo" else FEATURES.get()


def triage_cases(mode):
    """{key: case} for the live alerts, cached per (alert data identity, mode, zones)."""
    zones = tuple(triage_config()["internal_zones"])
    with STATE.lock:
        data = STATE.alerts_data or {}
        alerts = list(data.get("alerts", []))
        sig = (id(data), len(alerts), STATE.alerts_mtime, mode, zones)
    if REQUEST_SCOPE.get() is not None:  # a customer: group only their own alerts, uncached
        alerts = scope_data({"alerts": alerts})["alerts"]
        return evidence.group_alerts([(a, fp_hex(a)) for a in alerts], mode, zones)
    with _CASE_CACHE["lock"]:
        if _CASE_CACHE["sig"] == sig:
            return _CASE_CACHE["cases"]
        cases = evidence.group_alerts([(a, fp_hex(a)) for a in alerts], mode, zones)
        _CASE_CACHE.update(sig=sig, cases=cases)
        return cases


def find_case(key):
    for mode in ("source", "entity"):
        c = triage_cases(mode).get(key)
        if c:
            return c
    return None


def _member_status(mgmt_all, fp):
    return (mgmt_all.get(fp) or {}).get("status") or "Open"


def case_summary(case, mgmt_all, trec, requests, now):
    statuses = [_member_status(mgmt_all, fp) for _, fp in case["items"]]
    open_items = [(a, fp) for (a, fp), st in zip(case["items"], statuses) if st in OPEN_STATUSES]
    req = requests.get(trec.get("close_request_id") or "") if trec.get("close_request_id") else None
    if req and req.get("status") == "pending":
        status = "PendingApproval"
    elif any(st == "Escalated" for st in statuses):
        status = "Escalated"
    elif not open_items:
        status = "Closed"
    else:
        status = min((st for st in statuses if st in OPEN_STATUSES), key=lambda s: STATUS_RANK[s])
    pool = [a for a, _ in open_items] or [a for a, _ in case["items"]]
    priority = max((a.get("severity") or "Medium" for a in pool), key=lambda s: SEV_RANK.get(s, 0))
    ml = [x for x in (_finite_num((a.get("details") or {}).get("ml_combined_score")) for a in pool) if x is not None]
    start = max(_parse_ts(trec.get("first_seen_at")) or now, _parse_ts(trec.get("closed_at")) or 0)
    claimed = _parse_ts(trec.get("claimed_at"))
    ack_target = ACK_SLA_SECONDS.get(priority, ACK_SLA_SECONDS["Medium"])
    tri_target = TRIAGE_SLA_SECONDS.get(priority, TRIAGE_SLA_SECONDS["Medium"])
    done = status in ("Closed", "Escalated", "PendingApproval")
    ack_due, tri_due = start + ack_target, start + tri_target
    auto = trec.get("auto") or {}
    auto_members = sum(1 for _, fp in case["items"] if (mgmt_all.get(fp) or {}).get("auto_closed"))
    # ack clock stops at the claim; triage clock stops at close / escalate / close request
    ack_breached = (claimed > ack_due) if claimed is not None else (not done and now > ack_due)
    tri_breached = (not done) and now > tri_due
    return {
        "key": case["key"], "mode": case["mode"], "client": case["client"], "group": case["group"],
        "label": case["label"], "rules": sorted({a.get("rule_name") for a, _ in case["items"]}),
        "priority": priority, "members": len(case["items"]), "open_members": len(open_items),
        "status": status, "owner": trec.get("claimed_by"), "claimed_at": trec.get("claimed_at"),
        "first_seen_at": trec.get("first_seen_at"), "sla_start": start,
        "ack_due": ack_due, "triage_due": tri_due, "ack_met": claimed is not None and claimed <= ack_due,
        "ack_breached": ack_breached, "triage_breached": tri_breached,
        "ml_max": round(max(ml), 4) if ml else None,
        "next_step": trec.get("next_step"), "incident_id": trec.get("incident_id"),
        "pending_close": ({"id": req["id"], "classification": req["classification"],
                           "requested_by": req["requested_by"]} if req and req.get("status") == "pending" else None),
        "source_flags": evidence.ip_flags(case["client"], triage_config()["resolvers"]),
        "checklist_manual": {k: bool((trec.get("checklist") or {}).get(k, {}).get("checked")) for k in REQUIRED_MANUAL},
        # auto-triage: members it closed (any grouping), and what it decided for this case
        "auto_closed_members": auto_members,
        "auto_closed": status == "Closed" and auto_members > 0 and auto_members == len(case["items"]),
        "auto": ({k: auto.get(k) for k in ("action", "rule", "reason", "at", "overridden_by", "overridden_at")}
                 if auto else None),
    }


def _finite_num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if x == x and x not in (float("inf"), float("-inf")) else None


def case_detail_evidence(case):
    """Evidence + checklist + ML for one case; cached per (case, members, feature-file load)."""
    snap = _feature_snapshot()
    cfg = triage_config()
    sig = (case["key"], len(case["items"]), (snap or {}).get("loaded_at"), tuple(cfg["internal_zones"]),
           tuple(cfg["resolvers"]), STATE.mode)
    with _EVIDENCE_LOCK:
        hit = _EVIDENCE_CACHE.get(case["key"])
        if hit and hit[0] == sig:
            return hit[1]
    rows = evidence.case_rows(snap, case, cfg["internal_zones"])
    ev = evidence.case_evidence(case, rows, demo=STATE.mode == "demo")
    ipf = evidence.ip_flags(case["client"], cfg["resolvers"])
    tr = tranco()
    tr_ok = tr.available()
    apexes = Counter(evidence.case_apex(a.get("domain"), cfg["internal_zones"])
                     for a, _ in case["items"] if evidence.has_domain(a.get("domain")))
    top_apex = apexes.most_common(1)[0][0] if apexes else None
    tr_hit = tr.rank(top_apex) if (tr_ok and top_apex) else None
    rep = None
    if top_apex:
        look = ENRICHER.lookup("domain", top_apex)
        if look.get("status") == "ok":
            rep = {"result": look.get("result"), "detail": look.get("detail")}
        elif look.get("status") in ("pending", "not_sent", "error"):
            rep = {"result": None, "detail": f"{look['provider']}: {look['status']}"
                                             + (f" ({look.get('detail')})" if look.get("detail") else "")}
    auto = evidence.auto_checklist(case, ev, rows, ipf, tr_hit, tr_ok, rep)
    mi = model_info()
    ml = evidence.ml_panel(case, rows, snap, thresholds={"path_a": mi["path_a"].get("threshold"),
                                                          "fusion": mi["fusion"].get("threshold")},
                           demo=STATE.mode == "demo")
    sug = evidence.suggestion(auto, ml)
    pivots = {"top_domains": [{"apex": k, "alerts": v} for k, v in apexes.most_common(8)]}
    if snap and case["mode"] == "entity" and case["group"] not in ("nxdomain", "(no domain)"):
        hosts = Counter()
        apex = case["group"]
        for (ip, dom), rs in snap["by_pair"].items():
            if dom == apex or dom.endswith("." + apex):
                hosts[ip] += len(rs)
        pivots["domain_hosts"] = [{"client": ip, "queries": n} for ip, n in hosts.most_common(20)]
    out = {"evidence": ev, "auto": auto, "ml": ml, "suggestion": sug, "ip": ipf, "pivots": pivots,
           "tranco_available": tr_ok, "top_apex": top_apex}
    with _EVIDENCE_LOCK:
        _EVIDENCE_CACHE[case["key"]] = (sig, out)
        if len(_EVIDENCE_CACHE) > 3000:
            _EVIDENCE_CACHE.clear()
    return out


def _checklist_view(auto, trec):
    manual = trec.get("checklist") or {}
    items, done = [], 0
    for cid, label, kind, required in evidence.CHECKLIST:
        a = auto.get(cid) or {}
        m = manual.get(cid) or {}
        complete = bool(m.get("checked")) or (kind != "manual" and a.get("result") is not None)
        done += 1 if complete else 0
        items.append({"id": cid, "label": label, "kind": kind, "required": required,
                      "auto": None if kind == "manual" else {"result": a.get("result"), "detail": a.get("detail")},
                      "checked": bool(m.get("checked")), "by": m.get("by"), "at": m.get("at"), "note": m.get("note")})
    return items, done, len(evidence.CHECKLIST)


def triage_queue(mode, actor=None, mine=False, status=None, severity=None, q=None, offset=0, limit=100):
    cases = triage_cases(mode)
    trecs = STORE.triage_touch([(k, mode) for k in cases])
    snap = STORE.triage_snapshot()
    mgmt_all = STORE.all_alert_mgmt()
    now = time.time()
    rows = [case_summary(c, mgmt_all, trecs.get(k) or {}, snap["close_requests"], now) for k, c in cases.items()]
    counts = {"total": len(rows),
              "by_status": dict(Counter(r["status"] for r in rows)),
              "by_severity": dict(Counter(r["priority"] for r in rows if r["status"] not in ("Closed",))),
              "mine": sum(1 for r in rows if actor and r["owner"] == actor and r["status"] not in ("Closed",)),
              "unassigned": sum(1 for r in rows if not r["owner"] and r["status"] in ("Open", "Acknowledged", "Investigating")),
              "sla_breached": sum(1 for r in rows if r["triage_breached"] or (r["ack_breached"] and not r["owner"])),
              "pending_approval": sum(1 for r in rows if r["status"] == "PendingApproval"),
              "auto_closed": sum(1 for r in rows if r["auto_closed"]),
              "routed": sum(1 for r in rows if _routed(r)),
              "alerts": sum(r["members"] for r in rows)}
    if mine and actor:
        rows = [r for r in rows if r["owner"] == actor]
    if status == "open":
        rows = [r for r in rows if r["status"] not in ("Closed",)]
    elif status == "auto_closed":
        rows = [r for r in rows if r["auto_closed"]]
    elif status == "routed":
        rows = [r for r in rows if _routed(r)]
    elif status:
        rows = [r for r in rows if r["status"] == status]
    if severity:
        rows = [r for r in rows if r["priority"] == severity]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["client"] + " " + str(r["group"]) + " " + r["label"] + " " +
                                          " ".join(str(x) for x in r["rules"])).lower()]
    closed_last = lambda r: 1 if r["status"] == "Closed" else 0
    # within one severity, cases auto-triage recommends for escalation come first
    rows.sort(key=lambda r: (closed_last(r), -SEV_RANK.get(r["priority"], 0), 0 if _routed(r) else 1,
                             r["triage_due"], -r["members"]))
    page = rows[offset:offset + limit]
    for r in page:   # checklist progress only for the visible page (evidence is computed lazily)
        det = case_detail_evidence(cases[r["key"]])
        _, done, total = _checklist_view(det["auto"], trecs.get(r["key"]) or {})
        r["checklist_done"], r["checklist_total"] = done, total
        r["suggestion"] = det["suggestion"]["action"]
    return {"now": now, "group": mode, "counts": counts, "total": len(rows), "offset": offset, "limit": limit,
            "cases": page, "sla": {"ack_seconds": ACK_SLA_SECONDS, "triage_seconds": TRIAGE_SLA_SECONDS},
            "mode": STATE.mode}


def _routed(summary):
    """Auto-triage recommends escalation and nobody has closed or escalated the case yet."""
    return ((summary.get("auto") or {}).get("action") == "route"
            and summary["status"] not in ("Closed", "Escalated", "PendingApproval"))


_AUTO_SEEN = {}     # case key -> (members, open members) already evaluated; reset when it grows large
_AUTO_LOCK = threading.Lock()


def _analyst_touch(case, mgmt_all, trec):
    """'' when no analyst has worked on this case, else a short reason. Members auto-triage closed
    earlier do not count as analyst work."""
    if trec.get("claimed_by"):
        return f"claimed by {trec['claimed_by']}"
    if trec.get("close_request_id"):
        return "a close request exists"
    if trec.get("escalation_ids"):
        return "already escalated once"
    if trec.get("incident_id"):
        return "linked to an incident"
    if any((v or {}).get("checked") for v in (trec.get("checklist") or {}).values()):
        return "checklist items ticked"
    for _, fp in case["items"]:
        rec = mgmt_all.get(fp)
        if not rec or rec.get("auto_closed"):
            continue
        if rec.get("auto_overridden"):
            return "an analyst reopened an auto-closed alert"
        if (rec.get("status") or "Open") != "Open" or rec.get("verdict") or rec.get("assigned_to") or rec.get("notes"):
            return "alerts already handled by an analyst"
    return ""


def auto_triage_pass():
    """Evaluate the cases that are new or changed since the last pass and act on the clear ones.
    Works on domain-level cases (one client + one domain), so a trusted domain can never carry an
    unrelated one into an auto-close. Never raises: a failure here must not break a pipeline run."""
    try:
        return _auto_triage_pass()
    except Exception as exc:    # noqa: BLE001
        print(f"[auto-triage] pass failed: {exc!r}", file=sys.stderr)
        return {"closed": 0, "routed": 0, "evaluated": 0, "error": str(exc)}


def _auto_triage_pass():
    policy = auto_policy()
    if not policy.get("enabled"):
        return {"closed": 0, "routed": 0, "evaluated": 0, "enabled": False}
    with _AUTO_LOCK:
        cases = triage_cases("entity")
        snap = STORE.triage_snapshot()
        mgmt_all = STORE.all_alert_mgmt()
        zones = triage_config()["internal_zones"]
        labels = {c[0]: c[1] for c in evidence.CHECKLIST}
        now = time.time()
        if len(_AUTO_SEEN) > 20000:
            _AUTO_SEEN.clear()
        decisions, evaluated = [], 0
        for key, case in cases.items():
            if case["group"] in ("nxdomain", "(no domain)"):
                continue
            trec = snap["cases"].get(key) or {}
            if (trec.get("auto") or {}).get("overridden_by"):
                continue
            open_items = [(a, fp) for a, fp in case["items"] if _member_status(mgmt_all, fp) in OPEN_STATUSES]
            if not open_items:
                continue
            sig = (len(case["items"]), len(open_items))
            if _AUTO_SEEN.get(key) == sig:
                continue
            if evaluated >= int(policy["max_cases_per_pass"]):
                break
            evaluated += 1
            _AUTO_SEEN[key] = sig
            summary = case_summary(case, mgmt_all, trec, snap["close_requests"], now)
            if summary["status"] in ("Escalated", "PendingApproval"):
                continue
            det = case_detail_evidence(case)
            touch = _analyst_touch(case, mgmt_all, trec)
            apex = case["group"]
            internal = evidence.is_internal(apex, zones)
            popular = (det["auto"].get("popular") or {}).get("result") is True
            trust = ("internal zone" if internal else
                     "in the Tranco top list" if popular else "not in the Tranco list and not an internal zone")
            facts = {"client": case["client"], "label": case["label"], "members": len(case["items"]),
                     "priority": summary["priority"], "evidence_source": det["evidence"]["source"],
                     "total_queries": det["evidence"]["total_queries"], "untouched": not touch,
                     "touch_detail": touch or "none", "trusted": internal or popular,
                     "trust_detail": f"{apex}: {trust}"}
            dec = autotriage.decide(facts, det["auto"], det["ml"], det["suggestion"], policy, labels)
            if dec["action"] == "review":
                continue
            record = {"action": dec["action"], "rule": dec["rule"], "reason": dec["reason"],
                      "steps": dec["steps"], "draft": dec["draft"], "members": len(case["items"]),
                      "priority": summary["priority"], "demo": STATE.mode == "demo"}
            decisions.append({"key": key, "mode": "entity", "action": dec["action"], "record": record,
                              "fps": [fp for _, fp in open_items], "hints": _hints(case)})
        res = STORE.auto_triage_commit(decisions) if decisions else {"closed": 0, "routed": 0}
    if res["closed"]:
        EXPORTS.trigger()
    return dict(res, evaluated=evaluated)


def _auto_record(case, trec, mgmt_all, snap_cases):
    """The full auto-triage record (with its investigation steps) for a case view. A case in the other
    grouping has no record of its own, so follow the link stored on the alerts auto-triage closed."""
    if trec.get("auto"):
        return trec["auto"]
    for _, fp in case["items"]:
        origin = ((mgmt_all.get(fp) or {}).get("auto_closed") or {}).get("case_key")
        if origin and (snap_cases.get(origin) or {}).get("auto"):
            return snap_cases[origin]["auto"]
    return None


def allowed_actions(summary, actor):
    tier = actor_tier(actor)
    st = summary["status"]
    closed = st == "Closed"
    pending = summary["pending_close"]
    owner = summary["owner"]
    l2 = st == "Escalated"      # escalated cases belong to Tier 2+
    acts = {
        "claim": tier >= (2 if l2 else 1) and not closed and (owner is None or (owner != actor and tier >= 2)),
        "release": not closed and owner is not None and (owner == actor or tier >= 2),
        "checklist": tier >= 1 and not closed,
        "close": tier >= (2 if l2 else 1) and not closed and not pending,
        "escalate": tier >= 1 and st not in ("Closed", "Escalated") and not pending,
        "declare": tier >= 1 and st in ("Acknowledged", "Investigating") and owner == actor
                   and not pending and not summary.get("incident_id"),
        "approve": tier >= 2 and bool(pending) and pending["requested_by"] != actor,
        "fp_needs_approval": tier < 2 and summary["priority"] in HIGH_SEVERITIES,
        "suppress": tier >= 2,
        "reopen": tier >= 1 and summary.get("auto_closed_members", 0) > 0,
    }
    return [k for k, v in acts.items() if v]


def triage_case_view(key, actor=None, offset=0, limit=50):
    case = find_case(key)
    if not case:
        return None
    trecs = STORE.triage_touch([(key, case["mode"])])
    trec = trecs[key]
    snap = STORE.triage_snapshot()
    mgmt_all = STORE.all_alert_mgmt()
    summary = case_summary(case, mgmt_all, trec, snap["close_requests"], time.time())
    det = case_detail_evidence(case)
    checklist, done, total = _checklist_view(det["auto"], trec)
    summary["checklist_done"], summary["checklist_total"] = done, total
    members = []
    items = sorted(case["items"], key=lambda it: (-SEV_RANK.get(it[0].get("severity"), 0), str(it[0].get("domain"))))
    for a, fp in items[offset:offset + limit]:
        m = mgmt_all.get(fp) or {}
        d = a.get("details") or {}
        members.append({"fp": fp, "rule": a.get("rule_name"), "severity": a.get("severity"),
                        "domain": a.get("domain"), "query_time": a.get("query_time"),
                        "status": m.get("status") or "Open", "verdict": m.get("verdict"),
                        "ml_combined_score": _finite_num(d.get("ml_combined_score")),
                        "description": str(a.get("description") or "")[:240]})
    host_cases = []
    for other in triage_cases(case["mode"]).values():
        if other["client"] == case["client"] and other["key"] != key:
            host_cases.append({"key": other["key"], "label": other["label"], "members": len(other["items"])})
    pivots = dict(det["pivots"], host_cases=sorted(host_cases, key=lambda x: -x["members"])[:20])
    esc = [snap["escalations"][e] for e in trec.get("escalation_ids") or [] if e in snap["escalations"]]
    req = snap["close_requests"].get(trec.get("close_request_id") or "")
    history = [r for r in STORE.audit(limit=10000)
               if isinstance(r.get("new_value"), dict) and r["new_value"].get("case_key") == key][:100]
    return {"case": summary, "members": members, "members_total": len(case["items"]),
            "evidence": det["evidence"], "checklist": checklist, "ml": det["ml"], "suggestion": det["suggestion"],
            "auto_triage": _auto_record(case, trec, mgmt_all, snap["cases"]),
            "source": det["ip"], "pivots": pivots, "escalations": esc, "close_request": req,
            "history": history, "allowed_actions": allowed_actions(summary, actor),
            "actor": actor, "actor_tier": actor_tier(actor) if actor else None,
            "close_classes": CLOSE_CLASSES, "escalation_fields": ESCALATION_FIELDS,
            "tranco_available": det["tranco_available"], "top_apex": det["top_apex"],
            "guardrail_note": "Tier guardrails are a workflow control; this dashboard has no login."}


def _open_fps(case):
    mgmt_all = STORE.all_alert_mgmt()
    return [fp for _, fp in case["items"] if _member_status(mgmt_all, fp) in OPEN_STATUSES]


def _hints(case):
    return {fp: a for a, fp in case["items"]}


def _text(body, key, max_bytes=NOTE_MAX_BYTES, min_len=1):
    v = body.get(key)
    if isinstance(v, list):
        v = "\n".join(f"- {str(x).strip()}" for x in v if str(x).strip())
    if not isinstance(v, str) or len(v.strip()) < min_len:
        return None, f"{key} is required" + (f" (at least {min_len} characters)" if min_len > 1 else "")
    if len(v.encode("utf-8")) > max_bytes:
        return None, f"{key} exceeds {max_bytes} bytes"
    return v.strip(), None


def triage_action(key, action, body):
    """POST /api/triage/case/{key}/{action}. Returns (http_status, body)."""
    case = find_case(key)
    if not case:
        return 404, {"error": "case not found (alerts may have aged out)"}
    actor = _actor(body)
    STORE.triage_touch([(key, case["mode"])])
    snap = STORE.triage_snapshot()
    trec = snap["cases"][key]
    summary = case_summary(case, STORE.all_alert_mgmt(), trec, snap["close_requests"], time.time())
    open_fps = _open_fps(case)

    if action == "reopen":
        # Undo an auto-triage close. Only alerts auto-triage closed are reopened; a close an analyst
        # made keeps its own rules (Alerts page).
        denied = authorize(actor, "case_reopen")
        if denied:
            return denied
        mgmt_all = STORE.all_alert_mgmt()
        fps = [fp for _, fp in case["items"]
               if (mgmt_all.get(fp) or {}).get("auto_closed") and _member_status(mgmt_all, fp) == "Closed"]
        if not fps:
            return 409, {"error": "nothing to reopen: no alert in this case was closed by auto-triage"}
        origins = {(mgmt_all[fp]["auto_closed"] or {}).get("case_key") for fp in fps} | {key}
        note = body.get("comment") if isinstance(body.get("comment"), str) else None
        res = STORE.apply_case_action(fps, [("status", {"status": "Open"})], actor, key, hints=_hints(case),
                                      audit_action="AUTO_TRIAGE_REOPENED", audit_note=(note or "")[:500] or None)
        now = _iso_now()

        def upd(r):
            for k in origins:
                c = r["cases"].get(k)
                if c is None:
                    continue
                c["auto"] = dict(c.get("auto") or {}, overridden_by=actor, overridden_at=now)
                c["closed_at"], c["closed_by"] = now, None     # the triage clock restarts at the reopen
        STORE.triage_update(upd)
        EXPORTS.trigger()
        return 200, {"ok": True, "reopened": True, "members": res}

    if action == "claim":
        denied = authorize(actor, "claim")
        if denied:
            return denied
        owner = trec.get("claimed_by")
        if owner and owner != actor:
            if not body.get("force"):
                return 409, {"error": f"already claimed by {owner}", "owner": owner}
            denied = authorize(actor, "force_claim")
            if denied:
                return denied
        if summary["status"] == "Closed":
            return 409, {"error": "case is closed"}
        if summary["status"] == "Escalated" and actor_tier(actor) < 2:
            return 403, {"error": "escalated cases are worked by Tier 2+", "required_tier": 2}
        res = STORE.apply_case_action(open_fps, [("acknowledge", {}), ("assign", {"analyst_id": actor}),
                                                 ("status", {"status": "Investigating"})], actor, key,
                                      hints=_hints(case), audit_action="CASE_CLAIM")
        now = _iso_now()

        def upd(r):
            c = r["cases"][key]
            c["claimed_by"], c["claimed_at"] = actor, c.get("claimed_at") if c.get("claimed_by") == actor else now
        STORE.triage_update(upd)
        EXPORTS.trigger()
        return 200, {"ok": True, "claimed_by": actor, "members": res}

    if action == "declare":
        denied = authorize(actor, "case_declare")
        if denied:
            return denied
        if summary["status"] not in ("Acknowledged", "Investigating") or summary["pending_close"]:
            return 409, {"error": "claim and investigate an open case before declaring an incident"}
        if summary["owner"] != actor:
            return 409, {"error": "claim the case before declaring an incident"}
        title, err = _text(body, "title", max_bytes=240, min_len=3)
        if err:
            return 400, {"error": err}
        reason, err = _text(body, "reason", min_len=10)
        if err:
            return 400, {"error": err}
        severity = body.get("severity") or summary["priority"]
        if severity not in ("Low", "Medium", "High", "Critical"):
            return 400, {"error": "severity must be Low, Medium, High, or Critical"}
        view = triage_case_view(key, actor=actor, limit=200)
        context = {"case": view["case"], "evidence": view["evidence"], "ml": view["ml"],
                   "suggestion": view["suggestion"], "checklist": view["checklist"],
                   "history": view["history"], "sample_members": view["members"]}
        return STORE.declare_case_incident(case, actor, title, severity, reason, context)

    if action == "release":
        owner = trec.get("claimed_by")
        if not owner:
            return 409, {"error": "case is not claimed"}
        if owner != actor:
            denied = authorize(actor, "force_claim")
            if denied:
                return denied
        next_step, _ = _text(body, "next_step")
        res = STORE.apply_case_action(open_fps, [("assign", {"analyst_id": None})], actor, key,
                                      hints=_hints(case), audit_action="CASE_RELEASE", audit_note=next_step)

        def upd(r):
            c = r["cases"][key]
            c["claimed_by"], c["claimed_at"] = None, None
            if next_step:
                c["next_step"] = next_step
        STORE.triage_update(upd)
        return 200, {"ok": True, "members": res}

    if action == "checklist":
        denied = authorize(actor, "checklist")
        if denied:
            return denied
        item = body.get("item_id")
        if item not in {c[0] for c in evidence.CHECKLIST}:
            return 400, {"error": "unknown checklist item"}
        note = body.get("note")
        if note is not None and (not isinstance(note, str) or len(note.encode("utf-8")) > NOTE_MAX_BYTES):
            return 400, {"error": "note invalid or too large"}
        entry = {"checked": bool(body.get("checked")), "by": actor, "at": _iso_now(), "note": (note or "").strip() or None}

        def upd(r):
            r["cases"][key].setdefault("checklist", {})[item] = entry
        STORE.triage_update(upd, audit={"action": "CASE_CHECKLIST", "actor": actor,
                                        "new": {"case_key": key, "item": item, "checked": entry["checked"]},
                                        "note": entry["note"]})
        return 200, {"ok": True, "item": item, "entry": entry}

    if action in ("close", "escalate"):
        denied = authorize(actor, "case_close" if action == "close" else "case_escalate")
        if denied:
            return denied
        if summary["status"] == "Closed":
            return 409, {"error": "case is already closed"}
        if summary["pending_close"]:
            return 409, {"error": "a close request is waiting for Tier 2 approval"}
        if summary["status"] == "Escalated" and actor_tier(actor) < 2:
            return 403, {"error": "escalated cases are worked by Tier 2+", "required_tier": 2}
        missing = [k for k in REQUIRED_MANUAL if not ((trec.get("checklist") or {}).get(k) or {}).get("checked")]
        if missing:
            labels = {c[0]: c[1] for c in evidence.CHECKLIST}
            return 400, {"error": "complete the required checklist items first",
                         "missing": [{"id": m, "label": labels[m]} for m in missing]}

    if action == "close":
        cls = body.get("classification")
        if cls not in CLOSE_CLASSES:
            return 400, {"error": f"classification must be one of {CLOSE_CLASSES}"}
        comment, err = _text(body, "comment", min_len=10)
        if err:
            return 400, {"error": err}
        if cls in FP_VERDICTS and summary["priority"] in HIGH_SEVERITIES and actor_tier(actor) < 2:
            rid = "cr-" + uuid.uuid4().hex[:10]
            req = {"id": rid, "case_key": key, "classification": cls, "comment": comment,
                   "requested_by": actor, "requested_at": _iso_now(), "status": "pending",
                   "member_fps": open_fps, "decided_by": None, "decided_at": None, "decision_note": None,
                   "priority": summary["priority"], "label": case["label"], "client": case["client"]}

            def upd(r):
                r["close_requests"][rid] = req
                r["cases"][key]["close_request_id"] = rid
            STORE.triage_update(upd, audit={"action": "CASE_CLOSE_REQUESTED", "actor": actor,
                                            "new": {"case_key": key, "request_id": rid, "classification": cls,
                                                    "members": len(open_fps)}, "note": comment})
            return 202, {"ok": True, "pending_approval": True, "close_request": req,
                         "message": "High/Critical false-positive closures need a Tier 2 approval (four-eyes)."}
        return _close_case(key, case, open_fps, cls, comment, actor)

    if action == "escalate":
        fields = {}
        for f in ESCALATION_FIELDS:
            val, err = _text(body, f, min_len=3)
            if err:
                return 400, {"error": err, "required": list(ESCALATION_FIELDS)}
            fields[f] = val
        eid = "esc-" + uuid.uuid4().hex[:10]
        rec = dict(fields, id=eid, case_key=key, actor=actor, ts=_iso_now(), member_fps=open_fps,
                   priority=summary["priority"], label=case["label"], client=case["client"])
        res = STORE.apply_case_action(open_fps, [("escalate", {"reason": f"case {key} escalation {eid}"})],
                                      actor, key, hints=_hints(case), audit_action="CASE_ESCALATE",
                                      audit_note=fields["summary"][:500])

        def upd(r):
            r["escalations"][eid] = rec
            c = r["cases"][key]
            c.setdefault("escalation_ids", []).append(eid)
            c["claimed_by"], c["claimed_at"] = None, None     # back in the queue for Tier 2
            c["next_step"] = "Tier 2: " + fields["recommended_action"][:200]
        STORE.triage_update(upd)
        EXPORTS.trigger()
        return 200, {"ok": True, "escalation": rec, "members": res}

    return 404, {"error": "unknown action"}


def _close_case(key, case, fps, cls, comment, actor, approved_by=None, request_id=None):
    payload = {"verdict": cls, "reason": comment}
    if approved_by:
        payload["_approved_by"] = approved_by
    res = STORE.apply_case_action(fps, [("verdict", payload), ("status", {"status": "Closed"})], actor, key,
                                  hints=_hints(case), audit_note=comment,
                                  audit_action="CASE_CLOSE_APPROVED" if approved_by else "CASE_CLOSE")
    now = _iso_now()

    def upd(r):
        c = r["cases"][key]
        c["closed_at"], c["closed_by"], c["classification"] = now, actor, cls
        c["claimed_by"], c["claimed_at"] = None, None
        c["close_request_id"] = None
        if request_id and request_id in r["close_requests"]:
            r["close_requests"][request_id].update(status="approved", decided_by=approved_by, decided_at=now)
    STORE.triage_update(upd)
    EXPORTS.trigger()
    return 200, {"ok": True, "closed": True, "classification": cls, "members": res}


def triage_decide(rid, decision, body):
    actor = _actor(body)
    denied = authorize(actor, "approve")
    if denied:
        return denied
    snap = STORE.triage_snapshot()
    req = snap["close_requests"].get(rid)
    if not req:
        return 404, {"error": "close request not found"}
    if req["status"] != "pending":
        return 409, {"error": f"request already {req['status']}"}
    if req["requested_by"] == actor:
        return 403, {"error": "four-eyes: the requester cannot approve their own close request"}
    note = body.get("note") if isinstance(body.get("note"), str) else None
    case = find_case(req["case_key"])
    if decision == "approve":
        if not case:
            return 409, {"error": "the case is no longer in the live feed"}
        mgmt_all = STORE.all_alert_mgmt()
        fps = [fp for fp in req["member_fps"] if _member_status(mgmt_all, fp) in OPEN_STATUSES]
        code, resp = _close_case(req["case_key"], case, fps, req["classification"],
                                 req["comment"] + (f"\n[approved by {actor}: {note}]" if note else f"\n[approved by {actor}]"),
                                 actor, approved_by=actor, request_id=rid)
        return code, dict(resp, request_id=rid, decision="approved")
    now = _iso_now()

    def upd(r):
        r["close_requests"][rid].update(status="rejected", decided_by=actor, decided_at=now, decision_note=note)
        c = r["cases"].get(req["case_key"])
        if c and c.get("close_request_id") == rid:
            c["close_request_id"] = None
    STORE.triage_update(upd, audit={"action": "CASE_CLOSE_REJECTED", "actor": actor,
                                    "new": {"case_key": req["case_key"], "request_id": rid}, "note": note})
    return 200, {"ok": True, "request_id": rid, "decision": "rejected"}


def triage_requests(status="pending"):
    reqs = list(STORE.triage_snapshot()["close_requests"].values())
    if status:
        reqs = [r for r in reqs if r.get("status") == status]
    return sorted(reqs, key=lambda r: r.get("requested_at") or "", reverse=True)


def triage_me(actor, hours=8.0):
    cutoff = time.time() - hours * 3600
    rows = [r for r in STORE.audit(limit=10000)
            if r.get("actor") == actor and (_parse_ts(r.get("timestamp")) or 0) >= cutoff]
    acts = Counter(r["action"] for r in rows)
    snap = STORE.triage_snapshot()
    ttas = []
    for r in rows:
        if r["action"] == "CASE_CLAIM":
            k = (r.get("new_value") or {}).get("case_key")
            c = snap["cases"].get(k) or {}
            t0, t1 = _parse_ts(c.get("first_seen_at")), _parse_ts(r.get("timestamp"))
            if t0 and t1 and t1 >= t0:
                ttas.append(t1 - t0)
    owned = [k for k, c in snap["cases"].items() if c.get("claimed_by") == actor]
    return {"actor": actor, "tier": actor_tier(actor), "window_hours": hours,
            "claimed": acts.get("CASE_CLAIM", 0),
            "closed": acts.get("CASE_CLOSE", 0) + acts.get("CASE_CLOSE_APPROVED", 0),
            "close_requested": acts.get("CASE_CLOSE_REQUESTED", 0),
            "escalated": acts.get("CASE_ESCALATE", 0),
            "approved": acts.get("CASE_CLOSE_APPROVED", 0), "rejected": acts.get("CASE_CLOSE_REJECTED", 0),
            "alert_actions": sum(v for k, v in acts.items() if not k.startswith("CASE_")),
            "mtta_seconds": _stats(ttas), "open_owned": len(owned)}


def triage_handover(hours=8.0):
    rep = handover_report(hours)
    mode = triage_config()["default_group"]
    q = triage_queue(mode if mode in ("source", "entity") else "source", status="open", limit=200)
    rep["open_cases"] = [{"key": c["key"], "label": c["label"], "client": c["client"], "priority": c["priority"],
                          "status": c["status"], "owner": c["owner"], "next_step": c["next_step"],
                          "members": c["members"], "triage_breached": c["triage_breached"]} for c in q["cases"]]
    rep["pending_close_requests"] = triage_requests("pending")[:50]
    acks = STORE.triage_snapshot()["handover_acks"]
    rep["last_ack"] = acks[-1] if acks else None
    return rep


def triage_handover_ack(body):
    actor = _actor(body)
    denied = authorize(actor, "handover_ack")
    if denied:
        return denied
    note = body.get("note") if isinstance(body.get("note"), str) else ""
    if len(note.encode("utf-8")) > NOTE_MAX_BYTES:
        return 400, {"error": "note too large"}
    entry = {"actor": actor, "ts": _iso_now(), "note": note.strip() or None,
             "report_generated_at": body.get("report_generated_at") if isinstance(body.get("report_generated_at"), str) else None}

    def upd(r):
        r["handover_acks"].append(entry)
        del r["handover_acks"][:-200]
    STORE.triage_update(upd, audit={"action": "HANDOVER_ACKNOWLEDGED", "actor": actor, "new": entry})
    return 200, {"ok": True, "ack": entry}


def enrich(kind, value):
    cfg = triage_config()
    if kind == "domain":
        value = value.lower().rstrip(".")
        tr = tranco()
        ok = tr.available()
        return {"kind": kind, "value": value,
                "offline": {"internal": evidence.is_internal(value, cfg["internal_zones"]),
                            "apex": evidence.case_apex(value, cfg["internal_zones"]),
                            "tranco": tr.rank(value) if ok else None, "tranco_available": ok},
                "online": ENRICHER.lookup("domain", value)}
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return None
    return {"kind": kind, "value": value, "offline": evidence.ip_flags(value, cfg["resolvers"]),
            "online": ENRICHER.lookup("ip", value)}


def _safe_static(rel):
    """Resolve a /static/... request safely to a file inside HERE/static."""
    base = (HERE / "static").resolve()
    target = (base / rel.lstrip("/\\")).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return None
    if not target.is_file():
        return None
    return target


def _firestore_document_root():
    emulator_host = os.getenv("FIRESTORE_EMULATOR_HOST", "").strip()
    if not emulator_host:
        raise RuntimeError("This action requires the local Firestore emulator.")
    if "://" not in emulator_host:
        emulator_host = f"http://{emulator_host}"
    parsed_host = urlparse(emulator_host)
    if (
        parsed_host.scheme != "http"
        or parsed_host.hostname not in ("127.0.0.1", "localhost", "::1")
        or not parsed_host.port
        or parsed_host.path
        or parsed_host.query
        or parsed_host.fragment
    ):
        raise RuntimeError("This action only supports a localhost Firestore emulator.")

    project_id = os.getenv("GCLOUD_PROJECT", "dnsguard-9e0e1").strip()
    if not re.fullmatch(r"[a-z0-9-]+", project_id):
        raise RuntimeError("GCLOUD_PROJECT is not a valid Firebase project id.")

    return (
        f"{parsed_host.scheme}://{parsed_host.netloc}/v1/projects/"
        f"{project_id}/databases/(default)/documents"
    )


def _firestore_collection_documents(collection):
    base_url = f"{_firestore_document_root()}/{collection}"
    documents = []
    page_token = ""
    while True:
        query = {"pageSize": 100}
        if page_token:
            query["pageToken"] = page_token
        request = Request(
            f"{base_url}?{urlencode(query)}",
            headers={"Authorization": "Bearer owner"},
        )
        with urlopen(request, timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
        documents.extend(payload.get("documents", []))
        page_token = payload.get("nextPageToken", "")
        if not page_token:
            break
    return documents


def _firestore_get_document(collection, document_id):
    document_url = (
        f"{_firestore_document_root()}/{collection}/"
        f"{quote(document_id, safe='')}"
    )
    request = Request(document_url, headers={"Authorization": "Bearer owner"})
    try:
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 404:
            return None
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Local Firestore request failed ({exc.code}): {detail}") from exc


def _firestore_patch_document(collection, document_id, fields):
    document_url = (
        f"{_firestore_document_root()}/{collection}/"
        f"{quote(document_id, safe='')}"
    )
    query = urlencode([("updateMask.fieldPaths", name) for name in fields])
    payload = json.dumps({"fields": fields}).encode("utf-8")
    request = Request(
        f"{document_url}?{query}",
        data=payload,
        method="PATCH",
        headers={
            "Authorization": "Bearer owner",
            "Content-Type": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Local Firestore update failed ({exc.code}): {detail}") from exc


def _firestore_value(fields, name, default=None):
    value = fields.get(name)
    if not isinstance(value, dict):
        return default
    for key in ("stringValue", "booleanValue", "timestampValue", "integerValue", "doubleValue"):
        if key in value:
            return value[key]
    return default


def _valid_workspace_id(value):
    return isinstance(value, str) and re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,159}", value
    ) is not None


def _firestore_datetime(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _subscription_access(fields, now=None):
    now = now or datetime.now(timezone.utc)
    status = _firestore_value(fields, "status", "")
    expiry = _firestore_datetime(_firestore_value(fields, "expiryDate"))
    if expiry is None:
        return False, "inactive", "The subscription has no valid expiry date."
    if status in ("Active", "Trialing") and expiry > now:
        return True, "active", "Subscription is active."
    if status == "Past due" and expiry + timedelta(days=7) > now:
        return True, "past_due_grace", "Subscription is in its seven-day grace period."
    if status == "Cancelled" and _firestore_value(fields, "cancelAtPeriodEnd") is True and expiry > now:
        return True, "cancelled_until_period_end", "Cancelled subscription remains active through its period end."
    if expiry <= now or status == "Past due":
        return False, "expired", "The subscription entitlement has expired."
    return False, "inactive", "The subscription is not active."


def _standalone_lab_capture():
    return os.environ.get("SOC_STANDALONE_CAPTURE") == "1" and STATE.mode == "live"


def _capture_access_state(organization_id=None):
    # Standalone lab mode lets the SOC's own pipeline run without a customer
    # entitlement. A customer workspace (organization_id given) is still checked
    # against its access token, subscription, and suspension state.
    if organization_id is None and _standalone_lab_capture():
        return {
            "linked": False,
            "allowed": True,
            "read_only": False,
            "organization_id": None,
            "status": "local_lab",
            "message": "Local Capstone SOC capture is active.",
        }
    binding = STORE.capture_binding()
    automatic = False
    if organization_id and _standalone_lab_capture():
        # The SOC's own pipeline is running, so a workspace with a working access token sees its
        # results without a separate link step (even if an older token of its was linked).
        # Everything below still checks that token.
        subscribed = _subscribed_workspace_binding(organization_id)
        if subscribed:
            binding, automatic = subscribed, True
    bound_org = binding.get("organization_id")
    if not bound_org:
        return {
            "linked": False,
            "allowed": False,
            "read_only": True,
            "organization_id": None,
            "status": "unlinked",
            "message": "Link an active access token to connect this workspace to the SOC.",
        }
    if organization_id and organization_id != bound_org:
        return {
            "linked": False,
            "allowed": False,
            "read_only": True,
            "organization_id": None,
            "status": "unlinked",
            "message": "This workspace is not linked to the local capture.",
        }

    key_document_id = binding.get("key_document_id")
    subscription_id = binding.get("subscription_id")
    if not key_document_id or not subscription_id:
        raise ValueError("Stored local capture binding is incomplete.")

    organization = _firestore_get_document("organizations", bound_org)
    if not organization:
        return {
            "linked": True,
            "allowed": False,
            "read_only": True,
            "organization_id": bound_org,
            "status": "inactive",
            "message": "The linked organization no longer exists in the local emulator.",
        }
    organization_fields = organization.get("fields", {})
    if _firestore_value(organization_fields, "monitoringSuspended", False) is True:
        return {
            "linked": True,
            "allowed": False,
            "read_only": True,
            "organization_id": bound_org,
            "status": "suspended",
            "message": "Monitoring is suspended. Any pipeline step already running may finish; existing dashboard results are read-only.",
        }

    key_document = _firestore_get_document("activation_keys", key_document_id)
    key_fields = (key_document or {}).get("fields", {})
    if (
        not key_document
        or _firestore_value(key_fields, "status") != "active"
        or _firestore_value(key_fields, "orgId") != bound_org
        or _firestore_value(key_fields, "subscriptionId") != subscription_id
    ):
        return {
            "linked": True,
            "allowed": False,
            "read_only": True,
            "organization_id": bound_org,
            "status": "key_inactive",
            "message": "The linked access token is revoked or no longer matches this workspace.",
        }

    subscription = _firestore_get_document("subscriptions", subscription_id)
    subscription_fields = (subscription or {}).get("fields", {})
    if (
        not subscription
        or _firestore_value(subscription_fields, "orgId") != bound_org
    ):
        allowed, entitlement_status, message = (
            False,
            "inactive",
            "The linked subscription is unavailable.",
        )
    else:
        allowed, entitlement_status, message = _subscription_access(subscription_fields)
    return {
        "linked": True,
        "allowed": allowed,
        "read_only": not allowed,
        "organization_id": bound_org,
        "status": entitlement_status,
        "plan": _firestore_value(subscription_fields, "planName"),
        "automatic": automatic,
        "message": message if allowed else f"{message} Existing results are read-only.",
    }


def _subscribed_workspace_binding(organization_id):
    """A binding for the workspace's working access token (active, subscription current), or None."""
    if not _valid_workspace_id(organization_id):
        return None
    for document in _firestore_collection_documents("activation_keys"):
        fields = document.get("fields", {})
        subscription_id = _firestore_value(fields, "subscriptionId")
        key_document_id = document.get("name", "").rsplit("/", 1)[-1]
        if (
            _firestore_value(fields, "orgId") == organization_id
            and _firestore_value(fields, "status") == "active"
            and subscription_id
            and _workspace_entitlement(organization_id, key_document_id, subscription_id)[0]
        ):
            return {
                "organization_id": organization_id,
                "key_document_id": key_document_id,
                "subscription_id": subscription_id,
            }
    return None


# Access tokens issued by the DNSGuard website: DNSG- plus 32 hex characters in groups of four.
# The shorter DEMO- form is the older format and is still accepted.
CUSTOMER_TOKEN_RE = re.compile(r"DNSG(?:-[A-F0-9]{4}){8}|DEMO(?:-[A-F0-9]{4}){3}")
CUSTOMER_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,29}")
# A signed-in customer works in the SOC with the same reach as the most senior analyst role.
CUSTOMER_SOC_ROLE = "Customer · Tier 3"
CUSTOMER_LOGIN_INVALID = "Invalid credentials. Check your username, password, and access token."


def _auth_emulator_root():
    emulator_host = os.getenv("FIREBASE_AUTH_EMULATOR_HOST", "").strip()
    if not emulator_host:
        raise RuntimeError("Customer sign-in requires the local Firebase Auth emulator.")
    if "://" not in emulator_host:
        emulator_host = f"http://{emulator_host}"
    parsed_host = urlparse(emulator_host)
    if (
        parsed_host.scheme != "http"
        or parsed_host.hostname not in ("127.0.0.1", "localhost", "::1")
        or not parsed_host.port
        or parsed_host.path
        or parsed_host.query
        or parsed_host.fragment
    ):
        raise RuntimeError("Customer sign-in only supports a localhost Firebase Auth emulator.")
    return f"{parsed_host.scheme}://{parsed_host.netloc}/identitytoolkit.googleapis.com/v1"


def _auth_emulator_password_matches(email, password, uid):
    """True when the website account `uid` signs in with this email and password."""
    request = Request(
        f"{_auth_emulator_root()}/accounts:signInWithPassword?key=local-soc",
        data=json.dumps({"email": email, "password": password, "returnSecureToken": False}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 400:       # wrong password, unknown or disabled account
            return False
        raise RuntimeError(f"Local Firebase Auth request failed ({exc.code}).") from exc
    return isinstance(payload, dict) and secrets.compare_digest(str(payload.get("localId", "")), uid)


def _workspace_entitlement(organization_id, key_document_id, subscription_id):
    """(allowed, message) for a customer workspace: not suspended, token active, subscription current."""
    organization = _firestore_get_document("organizations", organization_id)
    if not organization:
        return False, "This workspace no longer exists."
    if _firestore_value(organization.get("fields", {}), "monitoringSuspended", False) is True:
        return False, "This workspace is suspended by the SOC administrator."
    key_document = _firestore_get_document("activation_keys", key_document_id)
    key_fields = (key_document or {}).get("fields", {})
    if (
        not key_document
        or _firestore_value(key_fields, "status") != "active"
        or _firestore_value(key_fields, "orgId") != organization_id
        or _firestore_value(key_fields, "subscriptionId") != subscription_id
    ):
        return False, "Your access token is revoked or no longer active."
    subscription = _firestore_get_document("subscriptions", subscription_id)
    subscription_fields = (subscription or {}).get("fields", {})
    if not subscription or _firestore_value(subscription_fields, "orgId") != organization_id:
        return False, "Your subscription is unavailable."
    allowed, _, message = _subscription_access(subscription_fields)
    return allowed, message


def _verify_customer_login(username, password, access_token):
    """Check a DNSGuard website customer's username, password, and access token.

    Returns the SOC identity for the session. Raises PermissionError with a message that is safe to
    show on the sign-in page: generic until the username and password are proven, specific after.
    """
    if (
        not isinstance(username, str) or not isinstance(password, str) or not isinstance(access_token, str)
        or not CUSTOMER_USERNAME_RE.fullmatch(username.strip())
        or not 1 <= len(password) <= 256
        or not CUSTOMER_TOKEN_RE.fullmatch(access_token.strip())
    ):
        raise PermissionError(CUSTOMER_LOGIN_INVALID)
    username, access_token = username.strip(), access_token.strip()

    name_document = _firestore_get_document("usernames", username.lower())
    uid = _firestore_value((name_document or {}).get("fields", {}), "uid")
    if not _valid_workspace_id(uid):
        raise PermissionError(CUSTOMER_LOGIN_INVALID)
    user_fields = (_firestore_get_document("users", uid) or {}).get("fields", {})
    email = _firestore_value(user_fields, "email")
    organization_id = _firestore_value(user_fields, "orgId")
    if not email or not _valid_workspace_id(organization_id):
        raise PermissionError(CUSTOMER_LOGIN_INVALID)
    if not _auth_emulator_password_matches(email, password, uid):
        raise PermissionError(CUSTOMER_LOGIN_INVALID)

    member = _firestore_get_document(f"organizations/{organization_id}/members", uid)
    if not member or _firestore_value(member.get("fields", {}), "active") is not True:
        raise PermissionError("Your account is no longer an active member of its workspace.")

    key_document = next(
        (
            document for document in _firestore_collection_documents("activation_keys")
            if _firestore_value(document.get("fields", {}), "orgId") == organization_id
            and secrets.compare_digest(
                str(_firestore_value(document.get("fields", {}), "key", "")), access_token)
        ),
        None,
    )
    if not key_document:
        raise PermissionError("That access token does not belong to your workspace.")
    key_document_id = key_document.get("name", "").rsplit("/", 1)[-1]
    subscription_id = _firestore_value(key_document.get("fields", {}), "subscriptionId")
    if not key_document_id or not subscription_id:
        raise PermissionError("That access token does not belong to your workspace.")
    allowed, message = _workspace_entitlement(organization_id, key_document_id, subscription_id)
    if not allowed:
        raise PermissionError(message)

    display_name = _firestore_value(user_fields, "username") or username
    actor = f"customer-{username.lower()}"
    STORE.upsert_customer_analyst(actor, f"{display_name} (customer)", organization_id)
    STORE.record_customer_action("CUSTOMER_SOC_SIGN_IN", organization_id, actor=actor)
    return {
        "ok": True,
        "actor": actor,
        "organization_id": organization_id,
        "key_document_id": key_document_id,
        "subscription_id": subscription_id,
    }


def _register_capture(organization_id, activation_key):
    if not _valid_workspace_id(organization_id):
        raise ValueError("Workspace identifier is invalid.")
    if not isinstance(activation_key, str) or not CUSTOMER_TOKEN_RE.fullmatch(activation_key):
        raise ValueError("Enter an active access token from this workspace.")

    existing = STORE.capture_binding()
    if existing.get("organization_id") not in (None, organization_id):
        raise RuntimeError(
            "The local capture is already linked to another workspace. Unlink it before changing organizations."
        )

    key_document = next(
        (
            document for document in _firestore_collection_documents("activation_keys")
            if _firestore_value(document.get("fields", {}), "key") == activation_key
        ),
        None,
    )
    key_fields = (key_document or {}).get("fields", {})
    key_document_id = key_document.get("name", "").rsplit("/", 1)[-1] if key_document else ""
    subscription_id = _firestore_value(key_fields, "subscriptionId")
    if (
        not key_document
        or _firestore_value(key_fields, "status") != "active"
        or _firestore_value(key_fields, "orgId") != organization_id
        or not subscription_id
    ):
        raise PermissionError("That access token is invalid, revoked, or belongs to another workspace.")

    organization = _firestore_get_document("organizations", organization_id)
    if not organization:
        raise PermissionError("The workspace is unavailable in the local emulator.")
    organization_fields = organization.get("fields", {})
    if _firestore_value(organization_fields, "monitoringSuspended", False) is True:
        raise PermissionError("Monitoring is suspended by the local administrator.")
    if not _firestore_value(organization_fields, "domain"):
        raise PermissionError("Add a customer domain before linking the local capture.")
    if _firestore_value(organization_fields, "domainStatus") != "verified_demo":
        raise PermissionError("Verify your domain before linking the local capture.")

    subscription = _firestore_get_document("subscriptions", subscription_id)
    subscription_fields = (subscription or {}).get("fields", {})
    if not subscription or _firestore_value(subscription_fields, "orgId") != organization_id:
        raise PermissionError("The access token does not have a matching workspace subscription.")
    allowed, _, message = _subscription_access(subscription_fields)
    if not allowed:
        raise PermissionError(message)

    binding = {
        "organization_id": organization_id,
        "key_document_id": key_document_id,
        "subscription_id": subscription_id,
        "linked_at": _iso_now(),
    }
    STORE.set_capture_binding(binding)
    STORE.record_customer_action("LOCAL_CAPTURE_LINKED", organization_id)
    return _capture_access_state(organization_id)


def _set_cached_capture_access(access):
    # In standalone lab mode the cached state describes the lab pipeline only;
    # per-customer answers must not overwrite it.
    if _standalone_lab_capture() and access.get("status") != "local_lab":
        return
    with STATE.lock:
        updated = dict(access)
        if STATE.capture_access != updated:
            STATE.capture_access = updated
            STATE.bump()


def load_customer_workspaces():
    documents = _firestore_collection_documents("organizations")
    subscription_documents = _firestore_collection_documents("subscriptions")
    key_documents = _firestore_collection_documents("activation_keys")
    binding = STORE.capture_binding()

    subscriptions_by_org = {}
    for document in subscription_documents:
        fields = document.get("fields", {})
        org_id = _firestore_value(fields, "orgId")
        if org_id:
            subscription = dict(fields)
            subscription["_document_id"] = document.get("name", "").rsplit("/", 1)[-1]
            subscriptions_by_org.setdefault(org_id, []).append(subscription)
    keys_by_org = {}
    for document in key_documents:
        fields = document.get("fields", {})
        org_id = _firestore_value(fields, "orgId")
        if org_id:
            keys_by_org.setdefault(org_id, []).append(fields)

    records = []
    for document in documents:
        fields = document.get("fields", {})
        organization_id = document.get("name", "").rsplit("/", 1)[-1]
        if not organization_id:
            continue
        name_value = fields.get("name", {}).get("stringValue")
        domain_value = fields.get("domain", {}).get("stringValue")
        name = name_value if isinstance(name_value, str) and name_value else "Unnamed organization"
        domain = domain_value if isinstance(domain_value, str) else ""
        domain_status = _firestore_value(fields, "domainStatus")
        if not domain:
            domain_status = "No domain added"
        elif domain_status == "verified_demo":
            domain_status = "Verified (simulated)"
        elif domain_status == "verified":
            domain_status = "Verified"
        else:
            domain_status = "Pending verification"
        org_subscriptions = subscriptions_by_org.get(organization_id, [])
        org_subscriptions.sort(
            key=lambda item: _firestore_value(item, "createdAt", ""),
            reverse=True,
        )
        subscription = org_subscriptions[0] if org_subscriptions else {}
        subscription_active, subscription_state, _ = _subscription_access(subscription)
        active_key = any(
            _firestore_value(key, "status") == "active"
            and _firestore_value(key, "subscriptionId")
            == subscription.get("_document_id")
            for key in keys_by_org.get(organization_id, [])
        )
        suspended = _firestore_value(fields, "monitoringSuspended", False) is True
        linked = binding.get("organization_id") == organization_id
        if suspended:
            monitoring = "Suspended"
        elif linked and subscription_active and active_key:
            monitoring = "Active"
        elif not linked:
            monitoring = "Not linked"
        else:
            monitoring = "Read-only"
        subscription_status = _firestore_value(subscription, "status", "Not active")
        if subscription and subscription_state == "expired":
            subscription_status = "Expired"
        elif (
            subscription
            and subscription_state == "inactive"
            and subscription_status in ("Active", "Trialing", "Past due")
        ):
            subscription_status = "Inactive"
        records.append({
            "id": organization_id,
            "organization": name,
            "domain": domain,
            "status": domain_status,
            "plan": _firestore_value(subscription, "planName", "No plan"),
            "subscription": subscription_status,
            "subscription_state": subscription_state,
            "key_status": "Active" if active_key else "No active key",
            "capture_linked": linked,
            "monitoring": monitoring,
            "suspended": suspended,
        })
    return sorted(records, key=lambda record: record["organization"].casefold())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _is_local_admin_request(self):
        try:
            server_is_local = ipaddress.ip_address(self.server.server_address[0]).is_loopback
            client_is_local = ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False
        if not server_is_local or not client_is_local:
            return False
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed_origin = urlparse(origin)
        try:
            origin_port = parsed_origin.port
        except ValueError:
            return False
        return (
            parsed_origin.scheme == "http"
            and parsed_origin.hostname in ("127.0.0.1", "localhost", "::1")
            and parsed_origin.path in ("", "/")
            and origin_port == self.server.server_address[1]
        )

    def _dns_test_request_is_local(self):
        try:
            server_is_local = ipaddress.ip_address(self.server.server_address[0]).is_loopback
            client_is_local = ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False
        origin = self.headers.get("Origin")
        return server_is_local and client_is_local and (
            not origin or _allowed_local_origin(origin)
        )

    def _security_headers(self):
        for k, v in BASE_SECURITY_HEADERS:
            self.send_header(k, v)

    def send(self, code, body, ctype, extra_headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, raw):
        nonce = secrets.token_urlsafe(16)
        csp_name = ("Content-Security-Policy-Report-Only" if SECURITY["csp_report_only"]
                    else "Content-Security-Policy")
        self.send(200, inject_nonce(raw, nonce), "text/html; charset=utf-8",
                  extra_headers=((csp_name, CSP_TEMPLATE.format(nonce=nonce)),))

    def _guarded(self, method):
        bad = check_request(method, self.headers, urlparse(self.path).path)
        if bad is None:
            return True
        code, msg = bad
        if method == "POST":
            # drain the body so the connection is left in a sane state
            try:
                n = min(int(self.headers.get("Content-Length") or 0), MAX_BODY_BYTES)
                if n > 0:
                    self.rfile.read(n)
            except ValueError:
                pass
        self.send_json(code, {"error": msg})
        return False

    def send_json(self, code, obj):
        body = json.dumps(_finite(obj), default=str, allow_nan=False).encode("utf-8")
        origin = self.headers.get("Origin", "")
        cors_headers = (
            [
                ("Access-Control-Allow-Origin", origin),
                ("Vary", "Origin"),
            ]
            if _allowed_local_origin(origin)
            else []
        )
        self.send(
            code,
            body,
            "application/json; charset=utf-8",
            extra_headers=cors_headers,
        )

    def send_405(self, allow):
        self.send_response(405)
        self.send_header("Allow", allow)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()

    @staticmethod
    def _simulate_record(organization_id, body, zone):
        """One step from the website's Input Domain form: host the workspace's domain on
        Technitium if needed, then add the record (domain, type, value). Call with
        DNS_ZONE_LOCK held. Returns {"added": ..., "hosted": ...}."""
        name = normalize_dns_test_domain(body.get("domain"))
        record_type = str(body.get("record_type") or "").upper()
        if record_type not in technitium_zones.RECORD_PARAMS:
            raise ValueError("To simulate a record, choose one of: "
                             + ", ".join(technitium_zones.RECORD_PARAMS) + ".")
        wanted = technitium_zones.zone_for(name)
        workspace_domain = _claim_workspace_domain(organization_id, wanted)
        hosted = None
        if not zone:
            if workspace_domain != wanted:
                raise ZoneConflict(f"Your workspace domain is {workspace_domain}. "
                                   f"Simulate records under {workspace_domain}.")
            hosted = _host_workspace_zone(organization_id, wanted)
            zone = wanted
        if name != zone and not name.endswith("." + zone):
            raise ZoneConflict(f"Your simulated domain is {zone}. Use {zone} or a name under it, "
                               f"e.g. www.{zone}.")
        params = technitium_zones.record_params(record_type, body, zone)
        alias = params.get("cname") or params.get("aname") or params.get("dname")
        if alias and alias.lower() == name:
            raise ValueError(f"{record_type} {name} can't point to itself. Use another name for the "
                             f"alias, e.g. blog.{zone} → www.{zone}.")
        ttl = technitium_zones.ttl_value(body.get("ttl"))
        try:
            technitium_zones.add_record(zone, name, record_type, ttl, params)
        except technitium_zones.TechnitiumError as exc:
            if exc.status == 503 or "already exists" not in str(exc).lower():
                raise  # an identical record already there is fine: it's simulated already
        return {"added": {"name": name, "type": record_type}, "hosted": hosted}

    def handle_dns_zone(self, path):
        """Create/remove the workspace's own Technitium zone and add/delete its records."""
        if not self._dns_test_request_is_local():
            self.send_json(403, {"error": "DNS zones can be managed only from the DNSGuard website."})
            return
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        organization_id = body.get("org_id")
        if not isinstance(organization_id, str) or not organization_id:
            self.send_json(400, {"error": "org_id is required."})
            return
        try:
            access = _capture_access_state(organization_id)
        except (OSError, RuntimeError, ValueError) as exc:
            self.send_json(503, {"error": f"Unable to verify your subscription: {exc}"})
            return
        if not access.get("allowed"):
            self.send_json(403, {"error": access.get("message") or "An active subscription is required."})
            return
        result = {}
        try:
            with DNS_ZONE_LOCK:
                zone, _entry = _workspace_zone(organization_id)
                if path == "/api/dns-zone/simulate":
                    result = self._simulate_record(organization_id, body, zone)
                elif path == "/api/dns-zone/create":
                    domain = normalize_dns_test_domain(body.get("domain"))
                    result = _host_workspace_zone(organization_id, domain)
                elif not zone:
                    self.send_json(404, {"error": "Your workspace doesn't host a zone yet. Create one first."})
                    return
                elif path == "/api/dns-zone/delete":
                    technitium_zones.delete_zone(zone)
                    current_store().set_dns_zone(zone, None)
                    current_store().record_customer_action(
                        "DNS_ZONE_DELETED", f"{organization_id} zone={zone}", actor="dnsguard-website")
                else:
                    record_type = str(body.get("type") or "").upper()
                    if record_type not in technitium_zones.RECORD_PARAMS:
                        raise ValueError("Record type must be one of: "
                                         + ", ".join(technitium_zones.RECORD_PARAMS) + ".")
                    name = technitium_zones.record_name(body.get("name"), zone)
                    if body.get("action") == "add":
                        params = technitium_zones.record_params(record_type, body, zone)
                        ttl = technitium_zones.ttl_value(body.get("ttl"))
                        technitium_zones.add_record(zone, name, record_type, ttl, params)
                        result = {"added": {"name": name, "type": record_type}}
                    elif body.get("action") == "delete":
                        rdata = body.get("rdata")
                        keys = technitium_zones.RECORD_PARAMS[record_type]
                        if not isinstance(rdata, dict) or set(rdata) != set(keys) or \
                                not all(isinstance(rdata[key], (str, int)) for key in keys):
                            raise ValueError("The record to delete is incomplete.")
                        technitium_zones.delete_record(zone, name, record_type,
                                                       {key: str(rdata[key]) for key in keys})
                        result = {"deleted": {"name": name, "type": record_type}}
                    else:
                        raise ValueError("action must be add or delete.")
        except ZoneConflict as exc:
            self.send_json(409, {"error": str(exc)})
            return
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
            return
        except technitium_zones.TechnitiumError as exc:
            self.send_json(exc.status, {"error": str(exc)})
            return
        except (OSError, RuntimeError) as exc:
            self.send_json(503, {"error": f"The DNS zone could not be updated: {exc}"})
            return

        added = result.get("added")
        if added and "*" not in added["name"]:
            lookup_type = "A" if added["type"] == "ANAME" else added["type"]
            try:
                result["lookup"], result["event"] = _record_dns_test(
                    organization_id, added["name"], lookup_type)
                result["soc"] = _wait_for_soc_receipt(added["name"])
            except (OSError, ValueError):
                pass
        try:
            payload = _dns_zone_payload(organization_id, access)
        except (OSError, RuntimeError, ValueError) as exc:
            payload = {"error": str(exc)}
        self.send_json(200, {**payload, **result})

    def do_OPTIONS(self):
        path = urlparse(self.path).path
        cors_post_paths = {
            "/api/dns-test/run",
            "/api/dns-zone/create",
            "/api/dns-zone/record",
            "/api/dns-zone/delete",
            "/api/dns-zone/simulate",
            "/api/capture/register",
            "/api/capture/unlink",
        }
        requested_method = self.headers.get("Access-Control-Request-Method", "").upper()
        requested_headers = {
            header.strip().lower()
            for header in self.headers.get("Access-Control-Request-Headers", "").split(",")
            if header.strip()
        }
        origin = self.headers.get("Origin", "")
        if (
            path not in cors_post_paths
            or not self._dns_test_request_is_local()
            or not origin
            or requested_method != "POST"
            or not requested_headers.issubset({"content-type", "x-soc-request"})
        ):
            self.send_json(403, {"error": "This action is available only from the local demo website."})
            return
        self.send(
            204,
            b"",
            "text/plain; charset=utf-8",
            extra_headers=[
                ("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Methods", "POST, OPTIONS"),
                ("Access-Control-Allow-Headers", "Content-Type, X-SOC-Request"),
                ("Access-Control-Max-Age", "600"),
                ("Vary", "Origin"),
            ],
        )

    def proxy_training_api(self):
        if TRAINING_API_PORT is None:
            self.send_json(503, {"detail": "Training API is not available"})
            return

        parsed = urlparse(self.path)
        target = parsed.path[len("/training"):] or "/"
        if parsed.query:
            target += "?" + parsed.query
        length_header = self.headers.get("Content-Length")
        if length_header is None and self.headers.get("Transfer-Encoding"):
            self.send_json(411, {"detail": "Content-Length is required"})
            return
        try:
            remaining = int(length_header or 0)
        except ValueError:
            self.send_json(400, {"detail": "Invalid Content-Length"})
            return
        if remaining < 0:
            self.send_json(400, {"detail": "Invalid Content-Length"})
            return

        connection = http.client.HTTPConnection("127.0.0.1", TRAINING_API_PORT, timeout=TRAINING_PROXY_TIMEOUT)
        try:
            connection.putrequest(self.command, target, skip_accept_encoding=True)
            hop_by_hop = {
                "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
                "te", "trailer", "transfer-encoding", "upgrade",
            }
            for name, value in self.headers.items():
                if name.lower() != "host" and name.lower() not in hop_by_hop:
                    connection.putheader(name, value)
            connection.endheaders()
            while remaining:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    # The browser cancelled or lost the upload: nobody is left to answer.
                    self.close_connection = True
                    return
                try:
                    connection.send(chunk)
                except OSError:
                    # The training API answered early (e.g. rejected the upload) and closed its side.
                    # Stop forwarding and relay its answer below.
                    self.close_connection = True
                    break
                remaining -= len(chunk)

            response = connection.getresponse()
            body = response.read()
            self._send_quietly(response.status, body, response.getheader("Content-Type", "application/json"))
        except (OSError, http.client.HTTPException) as exc:
            self._send_quietly(502, json.dumps({"detail": f"Training API request failed: {exc}"}).encode(),
                               "application/json; charset=utf-8")
        finally:
            connection.close()

    def _send_quietly(self, code, body, ctype):
        """Send a response, but don't print a traceback if the browser has already gone away."""
        try:
            self.send(code, body, ctype)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    # ── GET ────────────────────────────────────────────────────
    def _request_scope(self):
        """None for analysts; the customer's domains when the gateway says it's a customer."""
        organization_id = (self.headers.get("X-SOC-Customer-Org") or "").strip()
        if not organization_id or not os.environ.get("SOC_INTERNAL_TOKEN"):
            return None  # only the gateway (holding the internal token) can mark a customer
        try:
            return customer_scope_domains(organization_id)
        except (OSError, RuntimeError, ValueError):
            return ()   # can't tell which domain: show nothing rather than everything

    def do_GET(self):
        token = REQUEST_SCOPE.set(self._request_scope())
        try:
            self._do_GET()
        finally:
            REQUEST_SCOPE.reset(token)

    def do_POST(self):
        token = REQUEST_SCOPE.set(self._request_scope())
        try:
            self._do_POST()
        finally:
            REQUEST_SCOPE.reset(token)

    def _do_GET(self):
        if not self._guarded("GET"):
            return
        url = urlparse(self.path)
        path = url.path
        query = parse_qs(url.query) if url.query else {}

        if path in ("/training", "/training/"):
            try:
                page = (TRAINING_GUI / "api" / "static" / "index.html").read_bytes()
            except OSError:
                self.send(500, b"Training console page not found", "text/plain")
                return
            self.send_html(page)          # CSP + a fresh nonce on every <script>, like the SOC pages
            return

        if path == "/training/api" or path.startswith("/training/api/"):
            self.proxy_training_api()
            return

        # HTML pages
        if path in PAGE_ROUTES:
            page = PAGE_ROUTES[path]
            try:
                self.send_html((HERE / page).read_bytes())
            except OSError:
                self.send(500, f"dashboard/{page} not found".encode(), "text/plain")
            return

        # Static assets
        if path.startswith("/static/"):
            target = _safe_static(path[len("/static/"):])
            if not target:
                self.send(404, b"not found", "text/plain")
                return
            ctype, _ = mimetypes.guess_type(str(target))
            if ctype is None:
                ctype = "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype += "; charset=utf-8"
            self.send(200, target.read_bytes(), ctype)
            return

        if path == "/api/state":
            try:
                _set_cached_capture_access(_capture_access_state())
            except (OSError, RuntimeError, ValueError) as exc:
                binding = STORE.capture_binding()
                _set_cached_capture_access({
                    "linked": bool(binding.get("organization_id")),
                    "allowed": False,
                    "read_only": True,
                    "organization_id": binding.get("organization_id"),
                    "status": "unavailable",
                    "message": f"Capture authorization could not be checked: {exc}",
                })
            t_from, t_to, terr = time_bounds(query)
            if terr:
                self.send_json(400, {"error": terr})
                return
            etag = f'"v{STATE.version}-{int(time.time() // 30)}-{t_from}-{t_to}"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-cache")
                self._security_headers()
                self.end_headers()
                return
            body = json.dumps(_finite(build_state(t_from, t_to)), default=str, allow_nan=False).encode("utf-8")
            self.send(200, body, "application/json; charset=utf-8",
                      extra_headers=(("ETag", etag),))
            return

        if path == "/api/dns-test/events":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "DNS Test Lab is available only on this computer."})
                return
            organization_id = (query.get("org_id") or [None])[0]
            if self.headers.get("Origin") and not organization_id:
                self.send_json(400, {"error": "org_id is required for customer DNS test events."})
                return
            try:
                limit = max(1, min(50, int((query.get("limit") or ["20"])[0])))
            except ValueError:
                self.send_json(400, {"error": "limit must be a number from 1 to 50."})
                return
            try:
                records = current_store().dns_test_events(limit)
            except (OSError, ValueError) as exc:
                self.send_json(500, {"error": f"Unable to load DNS Test Lab events: {exc}"})
                return
            if organization_id:
                try:
                    access = _capture_access_state(organization_id)
                except (OSError, RuntimeError, ValueError) as exc:
                    self.send_json(503, {"error": f"Unable to verify capture access: {exc}"})
                    return
                _set_cached_capture_access(access)
                if not access.get("linked"):
                    self.send_json(403, {"error": access.get("message")})
                    return
                records = [
                    record for record in records
                    if record.get("organization_id") == organization_id
                ]
            self.send_json(200, {
                "records": records,
                "source": "synthetic-test-events",
                "note": "These local test records are separate from live detections and are not scored by ML.",
            })
            return

        if path == "/api/customer-workspaces":
            if self.server.server_address[0] not in ("127.0.0.1", "localhost", "::1"):
                self.send_json(403, {"detail": "Customer workspace summaries are local-only."})
                return
            try:
                records = load_customer_workspaces()
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"detail": str(exc), "records": []})
                return
            self.send_json(200, {"records": records, "source": "local-emulator"})
            return

        if path == "/api/dns-zone":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "DNS zones can be managed only from the DNSGuard website."})
                return
            organization_id = (query.get("org_id") or [""])[0]
            if not organization_id:
                self.send_json(400, {"error": "org_id is required."})
                return
            try:
                access = _capture_access_state(organization_id)
                payload = _dns_zone_payload(organization_id, access)
                payload["domain"] = _workspace_domain(organization_id)
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Unable to load the DNS zone: {exc}"})
                return
            self.send_json(200, payload)
            return

        if path == "/api/customer-state":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "Customer detection data is available only to the local demo website."})
                return
            organization_id = (query.get("org_id") or [""])[0]
            if not organization_id:
                self.send_json(400, {"error": "org_id is required."})
                return
            try:
                access = _capture_access_state(organization_id)
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Unable to verify capture access: {exc}"})
                return
            _set_cached_capture_access(access)
            self.send_json(200, {
                "access": access,
                "read_only": access.get("read_only", True),
                "state": build_state() if access.get("linked") else None,
            })
            return

        if path == "/api/customers":
            state = build_state()
            health = state.get("health", {})
            totals = state.get("totals", {})
            pipeline = state.get("pipeline", {})
            customers = [{
                "id": "local-demo",
                "name": "Local DNS environment",
                "plan": "Demo",
                "status": health.get("band", "Unknown"),
                "health_reasons": health.get("reasons", []),
                "alerts": totals.get("alerts", 0),
                "queries": totals.get("queries", 0),
                "new_alerts": totals.get("new_alerts", 0),
                "mode": state.get("mode", "live"),
                "pipeline_status": pipeline.get("status", "unknown"),
                "last_run_at": pipeline.get("last_run_at"),
                "last_seen": state.get("now"),
            }]
            self.send_json(200, {"records": customers})
            return

        if path == "/api/analysts":
            scope = REQUEST_SCOPE.get()
            self.send_json(200, {"records": current_store().analysts(), "authenticated": False,
                                 "scope": None if scope is None else {"domains": list(scope)}})
            return

        if path == "/api/alerts":
            t_from, t_to, terr = time_bounds(query)
            if terr:
                self.send_json(400, {"error": terr})
                return
            self.send_json(200, self._list_alerts(query, t_from, t_to))
            return

        m = ALERT_FP_RE.match(path)
        if m:
            fp, sub = m.group(1), m.group(2)
            if sub == "/related":
                rel = related_alerts(fp, window=_qfloat(query, "window", 900.0, 1.0, 7 * 86400.0))
                if rel is None:
                    self.send_json(404, {"error": "alert not in the current feed", "fp": fp})
                else:
                    self.send_json(200, rel)
                return
            if sub:
                self.send(404, b"not found", "text/plain")
                return
            self.send_json(200, self._one_alert(fp))
            return

        if path == "/api/geo":
            st = build_state()
            self.send_json(200, geoip.geo_summary(st.get("feed") or [], GEO, demo=st.get("mode") == "demo"))
            return

        if path == "/api/metrics":
            self.send_json(200, compute_metrics(_qfloat(query, "hours", 24.0, 0.25, 24 * 90.0)))
            return

        if path == "/api/reports/handover":
            rep = handover_report(_qfloat(query, "hours", 8.0, 0.25, 24 * 14.0))
            if (query.get("format") or ["json"])[0] == "md":
                self.send(200, handover_markdown(rep), "text/markdown; charset=utf-8",
                          extra_headers=(("Content-Disposition",
                                          'attachment; filename="soc_handover.md"'),))
            else:
                self.send_json(200, rep)
            return

        if path.startswith("/api/triage/") or path.startswith("/api/enrich/"):
            self._triage_get(path, query)
            return

        if path == "/api/model":
            self.send_json(200, model_info())
            return

        if path == "/api/feedback/export":
            rows = feedback_rows()
            fmt = (query.get("format") or ["json"])[0]
            if fmt == "csv":
                self.send(200, feedback_csv(rows), "text/csv; charset=utf-8",
                          extra_headers=(("Content-Disposition", 'attachment; filename="feedback_labels.csv"'),))
            elif fmt == "ndjson":
                body = "".join(json.dumps(r, default=str) + "\n" for r in rows)
                self.send(200, body, "application/x-ndjson; charset=utf-8",
                          extra_headers=(("Content-Disposition", 'attachment; filename="feedback_labels.ndjson"'),))
            else:
                self.send_json(200, {"records": rows, "total": len(rows),
                                     "labels": {"1": "attack (true_positive)",
                                                "0": "benign (false_positive / benign_positive)",
                                                "null": "duplicate: not used for training"}})
            return

        if path == "/api/integrations":
            self.send_json(200, {"status": export_status(), "config": _redacted_config(),
                                 "triage": triage_config(), "enrichment": redact_deep(enrichment_config())})
            return

        if path == "/api/suppressions":
            self.send_json(200, {"records": STORE.suppressions(),
                                 "note": "Suppressions hide alerts in this UI only; detection rules still fire."})
            return

        if path == "/api/events":
            t_from, t_to, terr = time_bounds(query)
            if terr:
                self.send_json(400, {"error": terr})
                return
            self.send_json(200, self._list_events(query, t_from, t_to))
            return

        m = EVENT_FP_RE.match(path)
        if m:
            fp = m.group(1)
            self.send_json(200, self._one_event(fp))
            return

        if path == "/api/devices":
            with STATE.lock:
                mode = STATE.mode
                alerts = list(scope_data(STATE.alerts_data or {}).get("alerts", []))
            self.send_json(200, {
                "clients": _derive_devices(),
                "sources": [] if mode == "demo" else _collection_sources(alerts),
                "disclaimer": (
                    "This project does not ship a device-agent inventory. "
                    "Hostname/OS/last-seen are not available from DNS logs alone. "
                    "Fields below are derived from DNS query client IPs and pipeline source_file only."
                ),
            })
            return

        if path == "/api/health":
            s = build_state()
            self.send_json(200, {"health": s["health"], "monitoring": s["monitoring"],
                                 "pipeline": s["pipeline"], "history": s["history"][-30:],
                                 "mode": s["mode"], "watch_dir": s["watch_dir"]})
            return

        if path == "/api/usecases":
            store = current_store()
            self.send_json(200, {
                "preferences": store.get_usecase_prefs(),
                "note": ("Dashboard Visibility toggles affect only this UI. "
                         "They do not disable detection rules in the pipeline."),
            })
            return

        if path == "/api/incidents":
            store = current_store()
            integrations = {k: v for k, v in STORE.integrations().items() if isinstance(v, dict)}
            records = store.incidents()
            if REQUEST_SCOPE.get() is not None:  # a customer: incidents made of their own alerts only
                visible = {fp_hex(a) for a in _live_alerts()}
                records = [r for r in records if r.get("alert_fps") and set(r["alert_fps"]) <= visible]
                integrations = {}
            self.send_json(200, {"records": records,
                                 "integrations": redact_deep(integrations)})
            return

        m = INCIDENT_RE.match(path)
        if m and not m.group(2):
            inc = current_store().incident(m.group(1))
            if not inc:
                self.send_json(404, {"error": "incident not found"})
                return
            self.send_json(200, {"record": inc})
            return

        if path == "/api/audit":
            limit = 200
            try:
                if query.get("limit"):
                    limit = max(1, min(1000, int(query["limit"][0])))
            except ValueError:
                pass
            fp = query.get("alert_fp", [None])[0]
            inc = query.get("incident_id", [None])[0]
            self.send_json(200, {"records": current_store().audit(alert_fp=fp, incident_id=inc, limit=limit),
                                 "authenticated": False})
            return

        if path == "/api/run":
            self.send_405("POST")
            return

        self.send(404, b"not found", "text/plain")

    # ── POST ───────────────────────────────────────────────────
    def _do_POST(self):
        if not self._guarded("POST"):
            return
        url = urlparse(self.path)
        path = url.path

        if path == "/training/api" or path.startswith("/training/api/"):
            self.proxy_training_api()
            return

        if path == "/api/dns-test/run":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "DNS Test Lab is available only from the local demo website."})
                return
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            organization_id = body.get("org_id")
            if not organization_id:
                self.send_json(400, {"error": "org_id is required."})
                return
            try:
                access = _capture_access_state(organization_id)
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Unable to verify capture access: {exc}"})
                return
            _set_cached_capture_access(access)
            if not access.get("allowed"):
                self.send_json(403, {"error": access.get("message"), "access": access})
                return
            try:
                domain = normalize_dns_test_domain(body.get("domain"))
                record_type = body.get("record_type")
                if not isinstance(record_type, str) or record_type.upper() not in DNS_TEST_RECORD_TYPES:
                    raise ValueError(DNS_TEST_RECORD_TYPE_ERROR)
                record_type = record_type.upper()
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return

            try:
                lookup, event = _record_dns_test(organization_id, domain, record_type)
            except (OSError, ValueError) as exc:
                self.send_json(500, {"error": f"DNS lookup completed, but its test event could not be saved: {exc}"})
                return
            self.send_json(200, {
                "lookup": lookup,
                "event": event,
                "disclaimer": "The query was sent to the SOC's Technitium DNS server, so it is also logged there "
                              "and analyzed by the SOC like any other DNS query.",
            })
            return

        if path in ("/api/dns-zone/create", "/api/dns-zone/record", "/api/dns-zone/delete",
                    "/api/dns-zone/simulate"):
            self.handle_dns_zone(path)
            return

        if path in ("/api/customer-login", "/api/customer-login/check"):
            # Called only by the SOC gateway (never proxied from browsers); it needs the gateway token.
            if not os.environ.get("SOC_INTERNAL_TOKEN"):
                self.send_json(403, {"error": "Customer sign-in is only available through the SOC gateway."})
                return
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            try:
                if path == "/api/customer-login":
                    result = _verify_customer_login(
                        body.get("username"), body.get("password"), body.get("access_token"))
                else:
                    ids = [body.get(k) for k in ("organization_id", "key_document_id", "subscription_id")]
                    if not all(_valid_workspace_id(value) for value in ids):
                        self.send_json(400, {"error": "Session identifiers are invalid."})
                        return
                    allowed, message = _workspace_entitlement(*ids)
                    result = {"ok": allowed, "message": message}
            except PermissionError as exc:
                self.send_json(401, {"error": str(exc)})
                return
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Customer sign-in is unavailable: {exc}"})
                return
            self.send_json(200, result)
            return

        if path == "/api/capture/register":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "Capture registration is available only from the local demo website."})
                return
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            try:
                access = _register_capture(body.get("org_id"), body.get("key"))
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            except PermissionError as exc:
                self.send_json(403, {"error": str(exc)})
                return
            except RuntimeError as exc:
                self.send_json(409, {"error": str(exc)})
                return
            except (OSError, HTTPError) as exc:
                self.send_json(503, {"error": f"Local capture registration failed: {exc}"})
                return
            CAPTURE_STOP_REQUEST.clear()
            _set_cached_capture_access(access)
            if access.get("allowed"):
                RUN_REQUESTS.set()
            self.send_json(200, {"ok": True, "access": access})
            return

        if path == "/api/capture/unlink":
            if not self._dns_test_request_is_local():
                self.send_json(403, {"error": "Capture unlinking is available only from the local demo website."})
                return
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            organization_id = body.get("org_id")
            if not _valid_workspace_id(organization_id):
                self.send_json(400, {"error": "Workspace identifier is invalid."})
                return
            binding = STORE.capture_binding()
            if binding.get("organization_id") != organization_id:
                self.send_json(409, {"error": "This workspace does not own the current local capture link."})
                return
            STORE.set_capture_binding({})
            STORE.record_customer_action("LOCAL_CAPTURE_UNLINKED", organization_id)
            CAPTURE_STOP_REQUEST.set()
            access = {
                "linked": False,
                "allowed": False,
                "read_only": True,
                "organization_id": None,
                "status": "unlinked",
                "message": "The local capture was unlinked. Existing detection results remain on this computer.",
            }
            _set_cached_capture_access(access)
            self.send_json(200, {"ok": True, "access": access})
            return

        suspension_match = re.fullmatch(
            r"/api/customer-workspaces/([^/]+)/suspension", path
        )
        if suspension_match:
            if not self._is_local_admin_request():
                self.send_json(403, {"error": "Monitoring controls are restricted to the local admin dashboard."})
                return
            organization_id = suspension_match.group(1)
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            suspended = body.get("suspended")
            if not isinstance(suspended, bool):
                self.send_json(400, {"error": "suspended must be true or false."})
                return
            try:
                organization = _firestore_get_document("organizations", organization_id)
                if not organization:
                    self.send_json(404, {"error": "Customer workspace not found."})
                    return
                _firestore_patch_document(
                    "organizations",
                    organization_id,
                    {
                        "monitoringSuspended": {"booleanValue": suspended},
                        "monitoringUpdatedAt": {"timestampValue": _iso_now()},
                        "monitoringUpdatedBy": {"stringValue": "local-admin"},
                    },
                )
                STORE.record_customer_action(
                    "CUSTOMER_MONITORING_SUSPENDED" if suspended else "CUSTOMER_MONITORING_RESUMED",
                    organization_id,
                )
                binding = STORE.capture_binding()
                if binding.get("organization_id") == organization_id:
                    if suspended:
                        CAPTURE_STOP_REQUEST.set()
                    else:
                        CAPTURE_STOP_REQUEST.clear()
                    access = _capture_access_state(organization_id)
                    _set_cached_capture_access(access)
                    if not suspended and access.get("allowed"):
                        RUN_REQUESTS.set()
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Unable to update monitoring status: {exc}"})
                return
            self.send_json(200, {
                "ok": True,
                "organization_id": organization_id,
                "suspended": suspended,
                "message": (
                    "Ingestion is suspended; an in-progress pipeline step may finish. Existing results remain read-only."
                    if suspended
                    else "Monitoring resumed. New log changes can be processed."
                ),
            })
            return

        if path == "/api/mode":
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            try:
                changed = switch_mode(body.get("mode"))
            except ModeSwitchError as exc:
                self.send_json(exc.status_code, {"error": str(exc)})
                return
            self.send_json(200, {"ok": True, "mode": body["mode"], "changed": changed})
            return

        if path == "/api/run":
            with STATE.lock:
                mode = STATE.mode
            if mode == "live":
                try:
                    access = _capture_access_state()
                except (OSError, RuntimeError, ValueError) as exc:
                    self.send_json(503, {"error": f"Unable to verify capture access: {exc}"})
                    return
                _set_cached_capture_access(access)
                if not access.get("allowed"):
                    self.send_json(403, {"error": access.get("message"), "access": access})
                    return
            self._run_request()
            return

        m = ALERT_FP_RE.match(path)
        if m:
            fp, action_path = m.group(1), m.group(2)
            if not action_path:
                self.send_405("POST")
                return
            action = action_path.lstrip("/")
            self._alert_action(fp, action)
            return

        if path == "/api/alerts/bulk":
            self._alerts_bulk()
            return

        if path == "/api/usecases/preferences":
            self._usecase_pref()
            return

        if path.startswith("/api/triage/"):
            self._triage_post(path)
            return

        if path == "/api/incidents":
            self._create_incident()
            return

        if path == "/api/suppressions":
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            actor = _actor(body)
            code, resp = STORE.add_suppression(body.get("field"), body.get("value"), body.get("until"),
                                               body.get("reason"), actor,
                                               check=lambda: authorize(actor, "suppress"))
            self.send_json(code, resp)
            return

        m = SUPPRESSION_RE.match(path)
        if m:
            ok, body = _json_body(self)
            if not ok:
                self.send_json(400, body)
                return
            actor = _actor(body)
            denied = authorize(actor, "suppress")
            code, resp = denied if denied else STORE.remove_suppression(m.group(1), actor)
            self.send_json(code, resp)
            return

        m = INCIDENT_RE.match(path)
        if m and m.group(2) == "/action":
            self._incident_action(m.group(1))
            return

        self.send(404, b"not found", "text/plain")

    # ── Tier 1 triage ──────────────────────────────────────────
    def _triage_get(self, path, query):
        qs = lambda k, d=None: (query.get(k) or [d])[0]
        actor = qs("actor")
        if actor and not any(a.get("id") == actor for a in STORE.analysts()):
            actor = "unknown-analyst"
        try:
            offset = max(0, int(qs("offset", "0")))
            limit = max(1, min(500, int(qs("limit", "100"))))
        except ValueError:
            offset, limit = 0, 100
        if path == "/api/triage/queue":
            group = qs("group") or triage_config()["default_group"]
            if group not in ("source", "entity"):
                self.send_json(400, {"error": "group must be source or entity"})
                return
            etag = (f'"t{STATE.version}-{int(time.time() // 30)}-{group}-{actor}-{qs("mine")}-{qs("status")}-'
                    f'{qs("severity")}-{hashlib.sha1(str(qs("q")).encode()).hexdigest()[:6]}-{offset}-{limit}"')
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self._security_headers()
                self.end_headers()
                return
            body = triage_queue(group, actor=actor, mine=qs("mine") in ("1", "true"), status=qs("status"),
                                severity=qs("severity"), q=qs("q"), offset=offset, limit=limit)
            self.send(200, json.dumps(_finite(body), default=str, allow_nan=False),
                      "application/json; charset=utf-8", extra_headers=(("ETag", etag),))
            return
        m = TRIAGE_CASE_RE.match(path)
        if m and not m.group(2):
            view = triage_case_view(m.group(1), actor=actor, offset=offset, limit=min(limit, 200))
            if view is None:
                self.send_json(404, {"error": "case not found (alerts may have aged out)"})
            else:
                self.send_json(200, view)
            return
        if path == "/api/triage/requests":
            self.send_json(200, {"records": triage_requests(qs("status", "pending") or None)})
            return
        if path == "/api/triage/me":
            if not actor:
                self.send_json(400, {"error": "actor query parameter required"})
                return
            self.send_json(200, triage_me(actor, _qfloat(query, "hours", 8.0, 0.25, 24 * 7.0)))
            return
        if path == "/api/triage/handover":
            self.send_json(200, triage_handover(_qfloat(query, "hours", 8.0, 0.25, 24 * 14.0)))
            return
        m = ENRICH_RE.match(path)
        if m:
            res = enrich(m.group(1), m.group(2))
            if res is None:
                self.send_json(400, {"error": "invalid IP address"})
            else:
                self.send_json(200, res)
            return
        self.send(404, b"not found", "text/plain")

    def _triage_post(self, path):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        m = TRIAGE_CASE_RE.match(path)
        if m and m.group(2):
            code, resp = triage_action(m.group(1), m.group(2).lstrip("/"), body)
        elif TRIAGE_REQ_RE.match(path):
            m = TRIAGE_REQ_RE.match(path)
            code, resp = triage_decide(m.group(1), m.group(2), body)
        elif path == "/api/triage/handover/ack":
            code, resp = triage_handover_ack(body)
        else:
            code, resp = 404, {"error": "not found"}
        self.send_json(code, resp)

    # ── per-endpoint helpers ───────────────────────────────────
    def _run_request(self):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        actor = _actor(body)
        denied = authorize(actor, "run")
        if denied:
            self.send_json(*denied)
            return
        allowed, wait = run_gate_allows()
        if not allowed:
            self.send(429, json.dumps({"error": "a run was requested recently",
                                       "retry_after_seconds": round(wait, 1)}),
                      "application/json; charset=utf-8",
                      extra_headers=(("Retry-After", str(max(1, int(wait + 0.999)))),))
            return
        with STORE.lock:
            STORE._append_audit(action="PIPELINE_RUN_REQUESTED", actor=actor,
                                new={"mode": STATE.mode})
        RUN_REQUESTS.set()
        self.send_json(200, {"ok": True})

    def _list_alerts(self, query, t_from=None, t_to=None):
        # Page the complete alert set. /api/state remains a bounded overview.
        with STATE.lock:
            data = scope_data(STATE.alerts_data or {})
            mode = STATE.mode
            alerts = list(data.get("alerts", []))
        mgmt_all = (DEMO_STORE if mode == "demo" else STORE).all_alert_mgmt()
        active_sup = STORE.suppressions(active_only=True)
        alerts = [a for a in alerts if in_time_range(a, t_from, t_to)]
        if query.get("severity"):
            allowed = set(query["severity"])
            alerts = [a for a in alerts if a.get("severity") in allowed]
        who = (query.get("assigned_to") or [None])[0]
        if who:
            alerts = [a for a in alerts if
                      (mgmt_all.get(fp_hex(a)) or {}).get("assigned_to") == who]
        if (query.get("include_suppressed") or ["1"])[0] in ("0", "false", "no"):
            alerts = [a for a in alerts if not suppression_for(a, active_sup)]
        sort = (query.get("sort") or [None])[0]
        if sort == "severity":
            rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
            alerts.sort(key=lambda a: (rank.get(a.get("severity"), 4),
                                       -(_parse_ts(a.get("timestamp")) or 0)))
        elif sort == "age":
            alerts.sort(key=lambda a: _parse_ts(a.get("timestamp")) or 0)
        else:
            alerts.sort(key=lambda a: (a.get("_first_seen", 0), a.get("timestamp", "")), reverse=True)
        try:
            offset = max(0, int((query.get("offset") or ["0"])[0]))
            limit = max(1, min(500, int((query.get("limit") or [str(FEED_LIMIT)])[0])))
        except (TypeError, ValueError):
            offset, limit = 0, FEED_LIMIT
        now = time.time()
        page = alerts[offset:offset + limit]
        return {"records": [_alert_feed_record(a, now, mgmt_all, active_sup) for a in page],
                "total": len(alerts), "offset": offset, "limit": limit,
                "feed_limit": FEED_LIMIT, "generated": data.get("generated"), "mode": mode}

    def _one_alert(self, fp):
        a = _find_alert_by_fp(fp)
        store = current_store()
        mgmt = store.get_alert_mgmt(fp)
        audit = store.audit(alert_fp=fp, limit=200)
        if a is None and mgmt is None:
            return {"error": "alert not found", "fp": fp}
        return {
            "fp": fp,
            "alert": (None if a is None else {
                "id": a.get("alert_id"), "time": a.get("timestamp"),
                "rule": a.get("rule_name"), "source": a.get("rule_source"),
                "severity": a.get("severity"), "client": a.get("client_ip"),
                "domain": a.get("domain"), "description": a.get("description"),
                "tactics": a.get("mitre_tactics", []), "techniques": a.get("mitre_techniques", []),
                "details": a.get("details") or {},
                "query_time": a.get("query_time"),
                "investigation_priority": a.get("investigation_priority"),
            }),
            "management": mgmt,
            "audit": audit,
            "note": "alert may be absent if it has aged out of the feed; management record persists.",
        }

    def _list_events(self, query, t_from=None, t_to=None):
        # events are the same alerts but exposed with full details and filters
        with STATE.lock:
            alerts = list(scope_data(STATE.alerts_data or {}).get("alerts", []))
        filtered = [a for a in alerts if in_time_range(a, t_from, t_to) and _match_event(a, query)]
        filtered.sort(key=lambda a: event_epoch(a) or 0, reverse=True)   # newest activity first
        try:
            limit = max(1, min(500, int((query.get("limit") or ["100"])[0])))
            offset = max(0, int((query.get("offset") or ["0"])[0]))
        except ValueError:
            limit, offset = 100, 0
        slice_ = filtered[offset:offset + limit]
        records = []
        for a in slice_:
            # Older Z-score alerts kept their evidence at the top level with an
            # empty `details`; fall back to those keys so the columns aren't N/A.
            d = dict(a.get("details") or {})
            for k in ("zscore", "query_type", "feature", "value", "baseline_mean", "baseline_std", "query_time"):
                if d.get(k) is None and a.get(k) is not None:
                    d[k] = a[k]
            records.append({
                "fp": fp_hex(a),
                "alert_id": a.get("alert_id"),
                "timestamp": a.get("timestamp"),
                "event_time": event_time_iso(a),
                "client_ip": a.get("client_ip"),
                "domain": a.get("domain"),
                "query_type": d.get("query_type"),
                "rule": a.get("rule_name"),
                "source": a.get("rule_source"),
                "severity": a.get("severity"),
                "tactics": a.get("mitre_tactics", []),
                "techniques": a.get("mitre_techniques", []),
                "anomaly_score": d.get("zscore"),
                "ml_combined_score": d.get("ml_combined_score"),
                "ml_threat_score": d.get("ml_threat_score"),
                "ml_score_A": d.get("ml_score_A"),
                "ml_score_B": d.get("ml_score_B"),
                "reason": (d.get("reasons") or [None])[0] or a.get("description"),
                "source_file": d.get("source_file"),
                "details": d,
            })
        return {"records": records, "total": len(filtered), "offset": offset, "limit": limit}

    def _one_event(self, fp):
        a = _find_alert_by_fp(fp)
        if a is None:
            return {"error": "event not found", "fp": fp}
        store = current_store()
        return {
            "fp": fp,
            "event": a,
            "management": store.get_alert_mgmt(fp),
            "audit": store.audit(alert_fp=fp, limit=50),
        }

    def _alert_action(self, fp, action):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        actor = _actor(body)
        if action not in ("acknowledge", "assign", "status", "escalate", "notes", "verdict", "clearverdict"):
            self.send_json(404, {"error": "unknown action"})
            return
        alert_hint = _find_alert_by_fp(fp) or {}
        store = current_store()
        if not alert_hint and store.get_alert_mgmt(fp) is None:
            self.send_json(404, {"error": "unknown alert"})   # audit fix F1
            return
        action_internal = {"notes": "note", "clearverdict": "verdict_clear"}.get(action, action)
        denied = authorize(actor, action_internal)
        if denied:
            self.send_json(*denied)
            return
        code, resp = store.apply_alert_action(fp, action_internal, body, actor,
                                              alert_hint=alert_hint or None)
        if code == 200:
            EXPORTS.trigger()   # status / verdict changes update the exported documents
        self.send_json(code, resp)

    def _alerts_bulk(self):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        fps = body.get("fps")
        action = body.get("action")
        payload = body.get("payload") or {}
        actor = _actor(body)
        if not isinstance(fps, list) or not fps:
            self.send_json(400, {"error": "fps list required"})
            return
        if action not in VALID_BULK_ACTIONS:
            self.send_json(400, {"error": f"action must be one of {VALID_BULK_ACTIONS}"})
            return
        action_map = {"acknowledge": "acknowledge", "assign": "assign",
                      "status": "status", "escalate": "escalate", "close": "status",
                      "verdict": "verdict", "clearverdict": "verdict_clear"}
        internal = action_map[action]
        denied = authorize(actor, "bulk") or authorize(actor, internal)
        if denied:
            self.send_json(*denied)
            return
        p = {k: v for k, v in (payload if isinstance(payload, dict) else {}).items() if not str(k).startswith("_")}
        if action == "close":
            p["status"] = "Closed"
        store = current_store()
        requested = [f for f in fps[:200] if isinstance(f, str)]
        live = {fp_hex(a): a for a in _live_alerts()}
        unknown = [f for f in requested
                   if not alert_known(f, live) and store.get_alert_mgmt(f) is None]  # audit fix F1
        fps = [f for f in requested if f not in unknown]
        if fps:
            res = store.apply_case_action(fps, [(internal, p)], actor, None,
                                          hints={fp: live.get(fp) for fp in fps},
                                          audit_note=p.get("reason"), audit_action="BULK_" + action.upper(),
                                          atomic=True)
        else:
            res = {"ok": 0, "failed": []}
        errors = {f["fp"]: f for f in res["failed"]}
        if res.get("aborted"):
            errors.update({fp: {"code": 409, "error": "bulk action aborted"}
                           for fp in fps if fp not in errors})
        errors.update({f: {"fp": f, "code": 404, "error": "unknown alert"} for f in unknown})
        fps = requested
        results = [{"fp": fp, "code": errors[fp]["code"] if fp in errors else 200, "ok": fp not in errors,
                    "error": errors[fp]["error"] if fp in errors else None} for fp in fps]
        EXPORTS.trigger()
        self.send_json(200, {
            "total": len(results),
            "succeeded": sum(1 for r in results if r["ok"]),
            "failed": sum(1 for r in results if not r["ok"]),
            "results": results,
        })

    def _usecase_pref(self):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        actor = _actor(body)
        denied = authorize(actor, "usecase_pref")
        if denied:
            self.send_json(*denied)
            return
        code, resp = current_store().set_usecase_pref(
            rule_name=body.get("rule_name"),
            visibility=body.get("visibility"),
            excluded=body.get("excluded"),
            note=body.get("note"),
            actor=actor,
        )
        self.send_json(code, resp)

    def _create_incident(self):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        actor = _actor(body)
        denied = authorize(actor, "incident_create")
        if denied:
            self.send_json(*denied)
            return
        code, resp = current_store().create_incident(
            alert_fps=body.get("alert_fps") or [],
            title=body.get("title") or "",
            severity=body.get("severity") or "Medium",
            actor=actor,
            reason=body.get("reason"),
        )
        self.send_json(code, resp)

    def _incident_action(self, incident_id):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        actor = _actor(body)
        denied = authorize(actor, "incident_action")
        if denied:
            self.send_json(*denied)
            return
        code, resp = current_store().record_incident_action(
            incident_id=incident_id,
            action=body.get("action"),
            payload=body.get("payload") or {},
            actor=actor,
        )
        self.send_json(code, resp)


RUN_REQUESTS = threading.Event()
CAPTURE_STOP_REQUEST = threading.Event()


def start_training_api():
    """Run the training API privately; the dashboard proxies it on its own port."""
    try:
        import uvicorn

        sys.path.insert(0, str(TRAINING_GUI))
        try:
            from api.main import app as training_app
        finally:
            sys.path.remove(str(TRAINING_GUI))
    except ImportError as exc:
        raise RuntimeError(
            "Training console dependencies are missing. Install requirements.txt from the project root."
        ) from exc

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("127.0.0.1", 0))
    server_socket.listen(128)
    server_socket.setblocking(False)
    port = server_socket.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        training_app, host="127.0.0.1", port=port, log_level="error", access_log=False
    ))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [server_socket]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2)
        server_socket.close()
        raise RuntimeError("Training API failed to start; check its dependencies and configuration.")
    return server, thread, server_socket, port


def manual_run_loop(args):
    """The 'Run now' button."""
    while True:
        RUN_REQUESTS.wait()
        RUN_REQUESTS.clear()
        if STATE.mode == "live" and STATE.status != "running":
            run_pipeline(args.zscore, args.pipeline_cmd)


def main():
    global TRAINING_API_PORT

    p = argparse.ArgumentParser(description="Live DNS detection dashboard")
    p.add_argument("--watch", default=str(RAW), help="folder with Technitium *.log files (default: data/raw)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--interval", type=float, default=3.0, help="seconds between checks for new log lines")
    p.add_argument("--debounce", type=float, default=5.0, help="wait this long after the last change before running")
    p.add_argument("--zscore", type=float, default=2.0)
    p.add_argument("--no-initial-run", action="store_true", help="show existing results first; run only on change")
    p.add_argument("--pipeline-cmd", default=None, help="replace the built-in pipeline with this shell command (testing)")
    p.add_argument("--demo", action="store_true", help="invented alerts, no models or logs needed")
    p.add_argument("--allow-host", action="append", default=[],
                   help="extra Host header name to accept (repeatable); needed when --host is not loopback")
    p.add_argument("--csp-report-only", action="store_true",
                   help="send CSP as Report-Only (debugging); default enforces it")
    p.add_argument("--zone-sync", type=float,
                   default=float(os.environ.get("SOC_DNS_ZONE_SYNC_SECONDS") or 30),
                   help="seconds between DNS zone syncs to Technitium (0 turns it off)")
    p.add_argument("--require-verdict", action="store_true",
                   help="refuse Resolved/Closed until the analyst records a TP/FP verdict")
    args = p.parse_args()

    WORKFLOW["require_verdict"] = args.require_verdict
    SECURITY["csp_report_only"] = args.csp_report_only
    SECURITY["allowed_hosts"].update(h.strip().lower() for h in args.allow_host if h.strip())
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        if args.host not in ("0.0.0.0", "::"):
            SECURITY["allowed_hosts"].add(args.host.lower())
        sys.stderr.write(
            "WARNING: binding to a non-loopback address. This dashboard has no login; anyone who can "
            "reach this port can change alert state. Use --allow-host for each name clients will use.\n")

    STATE.watch_dir = str(Path(args.watch).resolve())
    STATE.poll_interval = args.interval
    if args.host not in ("127.0.0.1", "localhost", "::1") and os.getenv("ADMIN_TOKEN", "admin") in ("", "admin", "change-me"):
        sys.exit("Set a non-default ADMIN_TOKEN before exposing the dashboard beyond localhost.")
    if args.demo:
        STATE.mode = "demo"
        # Audit fix F8: the training console must not touch <repo>/models in demo mode. Its settings
        # read TRAINGUI_MODE at import time, so this has to happen before start_training_api().
        os.environ["TRAINGUI_MODE"] = "demo"
    else:
        if not Path(STATE.watch_dir).is_dir():
            sys.exit(f"Watch folder not found: {STATE.watch_dir}")
        load_alerts(force=True)          # show the last results straight away
        auto_triage_pass()
        if STATE.alerts_data:
            with STATE.lock:
                record_history()

    try:
        training_server, training_thread, training_socket, TRAINING_API_PORT = start_training_api()
    except RuntimeError as exc:
        sys.exit(str(exc))

    threading.Thread(target=demo_loop, args=(args,), daemon=True).start()
    threading.Thread(target=watch_loop, args=(args,), daemon=True).start()
    threading.Thread(target=manual_run_loop, args=(args,), daemon=True).start()
    if not args.demo and args.zone_sync > 0:
        threading.Thread(target=dns_zone_sync_loop, args=(args.zone_sync,), daemon=True).start()
    EXPORTS.start()
    ENRICHER.start()

    try:
        srv = ThreadingHTTPServer((args.host, args.port), Handler)
        print(f"Dashboard: http://{args.host}:{args.port}   ({'starting in demo mode' if args.demo else 'watching ' + STATE.watch_dir})")
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if "srv" in locals():
            srv.server_close()
        training_server.should_exit = True
        training_thread.join(timeout=5)
        training_socket.close()


if __name__ == "__main__":
    main()
