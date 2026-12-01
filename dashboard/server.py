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
import hashlib
import http.client
import ipaddress
import json
import mimetypes
import os
import random
import re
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
DATA = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
MODELS = ROOT / "models"
TRAINING_GUI = HERE / "training-gui"
TRAINING_API_PORT = None

WEEK3 = DATA / "week3_features_all.json"
WEEK3_ML = DATA / "week3_features_with_ml.json"
ALERTS = DATA / "week4_unified_alerts.json"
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
            "message": "Register an active demo key to link the local capture.",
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
STORE_DIR = HERE / "data"
STORE_FILES = {
    "alerts":   STORE_DIR / "alert_management.json",
    "usecases": STORE_DIR / "usecase_preferences.json",
    "incidents": STORE_DIR / "incident_records.json",
    "audit":    STORE_DIR / "audit_log.json",
    "analysts": STORE_DIR / "analysts.json",
    "config":   STORE_DIR / "response_integrations.json",
    "dns_test_events": STORE_DIR / "dns_test_events.json",
    "capture_binding": STORE_DIR / "capture_binding.json",
}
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
VALID_BULK_ACTIONS = ("acknowledge", "assign", "status", "escalate", "close")
VALID_RESPONSE_ACTIONS = (
    "watchlist_ip", "mark_domain", "create_investigation_report",
    "export_evidence", "firewall_block_request", "endpoint_isolation_request",
)
NOTE_MAX_BYTES = 4096

DEFAULT_ANALYSTS = [
    {"id": "analyst-1", "name": "SOC Analyst 1", "role": "Tier 1"},
    {"id": "analyst-2", "name": "SOC Analyst 2", "role": "Tier 1"},
    {"id": "senior-1",  "name": "Senior SOC Analyst", "role": "Tier 2"},
    {"id": "ir-lead",   "name": "Incident Response Lead", "role": "Tier 3"},
]


def _iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


DNS_TEST_RECORD_TYPES = {
    "A": socket.AF_INET,
    "AAAA": socket.AF_INET6,
}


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
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if len(labels) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid fully qualified domain name.")
    return ascii_domain


def perform_dns_test_lookup(domain, record_type, resolver=None):
    family = DNS_TEST_RECORD_TYPES.get(record_type)
    if family is None:
        raise ValueError("Record type must be A or AAAA.")
    if resolver is None:
        resolver = socket.getaddrinfo
    started = time.perf_counter()
    try:
        answers = resolver(domain, None, family, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        status = "not_found" if exc.errno == socket.EAI_NONAME else "resolver_error"
        message = (
            f"No {record_type} record was returned by the configured resolver."
            if status == "not_found"
            else f"The configured system DNS resolver failed: {exc}"
        )
        records = []
    else:
        records = list(dict.fromkeys(answer[4][0] for answer in answers))
        status = "resolved" if records else "no_records"
        message = None if records else f"No {record_type} record was returned."
    return {
        "domain": domain,
        "record_type": record_type,
        "status": status,
        "records": records,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        "message": message,
    }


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
            self._cache[key] = self._load(path, default_records=self._default_records(key))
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
            }}
            self._atomic_write(self.files["config"], self._cache["config"])

    @staticmethod
    def _default_records(key):
        if key in ("audit", "dns_test_events"):
            return []
        if key == "capture_binding":
            return {}
        return {}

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
            "notes": [],
            "updated_at": now,
            "created_at": now,
            "last_seen_alert_id": (seed_from_alert or {}).get("alert_id"),
            "rule_name": (seed_from_alert or {}).get("rule_name"),
            "severity": (seed_from_alert or {}).get("severity"),
        }
        self._cache["alerts"]["records"][fp] = rec
        return rec

    def apply_alert_action(self, fp, action, payload, actor, alert_hint=None):
        """Apply a validated management action. Returns (http_status, body_dict).

        action ∈ {status, assign, acknowledge, escalate, note}."""
        with self.lock:
            rec = self.ensure_alert_record(fp, seed_from_alert=alert_hint)
            now = _iso_now()
            old_status = rec["status"]
            audit_entries = []

            if action == "acknowledge":
                if rec["status"] not in ALLOWED_TRANSITIONS and rec["status"] != "Open":
                    return 409, {"error": f"cannot acknowledge from {rec['status']}"}
                if rec["status"] == "Open":
                    rec["status"] = "Acknowledged"
                rec["acknowledged_at"] = rec["acknowledged_at"] or now
                audit_entries.append(("ACKNOWLEDGED", old_status, rec["status"]))

            elif action == "assign":
                new_analyst = payload.get("analyst_id")
                if new_analyst is not None:
                    if not any(a["id"] == new_analyst for a in self._cache["analysts"]["records"]):
                        return 400, {"error": f"unknown analyst {new_analyst}"}
                old_assignee = rec["assigned_to"]
                rec["assigned_to"] = new_analyst
                rec["assigned_at"] = now if new_analyst else None
                audit_entries.append(("ASSIGNED", old_assignee, new_analyst))

            elif action == "status":
                new_status = payload.get("status")
                if new_status not in VALID_STATUSES:
                    return 400, {"error": f"status must be one of {VALID_STATUSES}"}
                if new_status not in ALLOWED_TRANSITIONS.get(old_status, set()) and new_status != old_status:
                    return 409, {
                        "error": f"invalid transition {old_status} → {new_status}",
                        "allowed": sorted(ALLOWED_TRANSITIONS.get(old_status, set())),
                    }
                rec["status"] = new_status
                if new_status == "Resolved":
                    rec["resolved_at"] = now
                elif new_status == "Closed":
                    rec["closed_at"] = now
                elif new_status == "Open" and old_status in ("Resolved", "Closed"):
                    # reopen: clear resolved/closed stamps, keep history in audit
                    rec["resolved_at"] = None
                    rec["closed_at"] = None
                audit_entries.append(("STATUS_CHANGED", old_status, new_status))

            elif action == "escalate":
                if rec["status"] == "Closed":
                    return 409, {"error": "cannot escalate a Closed alert"}
                rec["escalated"] = True
                if rec["status"] != "Escalated":
                    rec["status"] = "Escalated"
                audit_entries.append(("ESCALATED", old_status, rec["status"]))

            elif action == "note":
                text = (payload.get("text") or "").strip()
                if not text:
                    return 400, {"error": "note text required"}
                if len(text.encode("utf-8")) > NOTE_MAX_BYTES:
                    return 400, {"error": f"note exceeds {NOTE_MAX_BYTES} bytes"}
                note = {
                    "id": str(uuid.uuid4()),
                    "text": text,
                    "author": actor,
                    "ts": now,
                }
                rec["notes"].append(note)
                audit_entries.append(("NOTE_ADDED", None, note["id"]))

            else:
                return 400, {"error": f"unknown action {action}"}

            rec["updated_at"] = now
            if alert_hint:
                rec["last_seen_alert_id"] = alert_hint.get("alert_id") or rec.get("last_seen_alert_id")
            self._put_alert_mgmt(fp, rec)
            for act, old, new in audit_entries:
                self._append_audit(alert_fp=fp, action=act, old=old, new=new, actor=actor,
                                   note=payload.get("reason") if action != "note" else payload.get("text"))

            STATE.bump()  # tell pollers something changed
            return 200, {"ok": True, "record": rec}

    # ── analysts ────────────────────────────────────────────────
    def analysts(self):
        with self.lock:
            return list(self._cache["analysts"]["records"])

    # ── audit ───────────────────────────────────────────────────
    def _append_audit(self, action, actor, alert_fp=None, incident_id=None, old=None, new=None, note=None):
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

    def create_incident(self, alert_fps, title, severity, actor):
        if not isinstance(alert_fps, list) or not alert_fps:
            return 400, {"error": "alert_fps required"}
        if not title or not isinstance(title, str):
            return 400, {"error": "title required"}
        severity = severity if severity in ("Low", "Medium", "High", "Critical") else "Medium"
        incident_id = "inc-" + uuid.uuid4().hex[:10]
        now = _iso_now()
        rec = {
            "id": incident_id,
            "title": title[:240],
            "severity": severity,
            "status": "Open",
            "alert_fps": list(alert_fps)[:200],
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


def record_history():
    d = STATE.alerts_data or {}
    sev = d.get("alerts_by_severity", {})
    STATE.history.append({
        "t": time.time(),
        "total": d.get("total_alerts", 0),
        "high": sev.get("High", 0),
        "medium": sev.get("Medium", 0),
        "queries": d.get("total_queries_analyzed", 0),
    })
    del STATE.history[:-HISTORY_LIMIT]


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
        with STATE.lock:
            STATE.status, STATE.step = "idle", ""
            STATE.last_run_at, STATE.last_duration = time.time(), time.time() - t0
            STATE.runs += 1
            record_history()
            STATE.bump()
        return True
    except Exception as e:  # keep the watcher alive, show the reason on the page
        with STATE.lock:
            STATE.status, STATE.step, STATE.error = "error", "", str(e)[-1500:]
            STATE.last_run_at, STATE.last_duration = time.time(), time.time() - t0
            STATE.bump()
        return True


def _stop_pipeline_without_entitlement():
    if CAPTURE_STOP_REQUEST.is_set():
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
    ("Z-score Statistical Detection - query_length", "NetSleuthXplorer + Microsoft Sentinel", ["Discovery", "CommandAndControl"], ["T1046", "T1568"]),
]
DEMO_CLIENTS = ["192.168.197.135", "192.168.223.132", "10.0.0.14", "172.18.0.2"]
DEMO_DOMAINS = ["x7k2.dns2tcp-key.com", "aGVsbG8gd29ybGQ.daumel.xyz", "apa-www.lab.local",
                "q9z1v8.exfil.example", "a.b.c.d.e.f.lab.local", "mail-ng.lab.local"]


def demo_loop(args):
    rng = random.Random(7)
    alerts = []
    queries = 0

    def make():
        name, src, tac, tech = rng.choice(DEMO_RULES)
        sev = rng.choices(["High", "Medium"], [0.45, 0.55])[0]
        dom = rng.choice(DEMO_DOMAINS)
        return {
            "alert_id": str(uuid.uuid4()), "timestamp": datetime.now().isoformat(),
            "rule_name": name, "rule_source": src, "severity": sev,
            "client_ip": rng.choice(DEMO_CLIENTS), "domain": dom,
            "details": {}, "description": f"Demo alert for {dom} ({rng.randint(1, 999)})",
            "mitre_tactics": tac, "mitre_techniques": tech,
            "investigation_priority": "High" if sev == "High" else "Normal",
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
            alerts = [make() for _ in range(14)]
            queries = 3200
            first = True
            active_generation = generation
        if not first:
            queries += rng.randint(40, 160)
            for _ in range(rng.choice([0, 1, 1, 2, 3])):
                alerts.append(make())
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


def build_state():
    with STATE.lock:
        mode = STATE.mode
        store = DEMO_STORE if mode == "demo" else STORE
        mgmt_all = store.all_alert_mgmt()
        d = STATE.alerts_data or {}
        alerts = list(d.get("alerts", []))
        now = time.time()
        alerts.sort(key=lambda a: (a.get("_first_seen", 0), a.get("timestamp", "")), reverse=True)
        feed = []
        for a in alerts[:FEED_LIMIT]:
            fs = a.get("_first_seen", 0)
            fp = fp_hex(a)
            mgmt = mgmt_all.get(fp)
            feed.append({
                "id": a.get("alert_id"), "fp": fp, "time": a.get("timestamp"), "rule": a.get("rule_name"),
                "source": a.get("rule_source"),
                "severity": a.get("severity"), "client": a.get("client_ip"), "domain": a.get("domain"),
                "description": a.get("description"), "tactics": a.get("mitre_tactics", []),
                "techniques": a.get("mitre_techniques", []),
                "details": a.get("details") or {},
                "query_time": a.get("query_time"),
                "investigation_priority": a.get("investigation_priority"),
                "is_new": bool(fs) and now - fs < 45,
                "management": mgmt,  # None when no record yet
            })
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
                "by_severity": d.get("alerts_by_severity", {}),
                "by_rule": d.get("alerts_by_rule", {}),
                "ml_active": d.get("ml_rules_active"),
                "generated": d.get("generated"),
                "new_alerts": sum(1 for f in feed if f["is_new"]),
            },
            "top_clients": ips.most_common(6),
            "top_domains": doms.most_common(6),
            "top_techniques": techs.most_common(6),
            "feed": feed,
            "history": STATE.history[-HISTORY_LIMIT:],
            "monitoring": monitoring,
            "models": {k: meta.get(k) for k in ("last_trained", "total_samples", "attack_samples", "benign_samples")},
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
    "/": "admin.html", "/admin": "admin.html",
    "/customer": "customer.html", "/customer.html": "customer.html",
    "/classic": "index.html", "/index.html": "index.html",
    "/soc": "soc.html", "/soc.html": "soc.html",
    "/usecases": "usecases.html", "/usecases.html": "usecases.html",
    "/alerts": "alerts.html", "/alerts.html": "alerts.html",
    "/events": "events.html", "/events.html": "events.html",
    "/devices": "devices.html", "/devices.html": "devices.html",
    "/health": "health.html", "/health.html": "health.html",
    "/incidents": "incidents.html", "/incidents.html": "incidents.html",
}

ALERT_FP_RE = re.compile(r"^/api/alerts/([0-9a-f]{8,32})(/[a-z]+)?$")
EVENT_FP_RE = re.compile(r"^/api/events/([0-9a-f]{8,32})$")
INCIDENT_RE = re.compile(r"^/api/incidents/(inc-[0-9a-f]{6,12})(/action)?$")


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
    return True, value


def _actor(body, default="unknown-analyst"):
    actor = body.get("actor") if isinstance(body, dict) else None
    if not isinstance(actor, str) or not actor.strip():
        return default
    return actor.strip()[:80]


def _find_alert_by_fp(fp):
    """Locate a live alert dict by its fp_hex in the current alerts_data."""
    with STATE.lock:
        d = STATE.alerts_data or {}
        for a in d.get("alerts", []):
            if fp_hex(a) == fp:
                return a
    return None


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
    # Time filtering: from/to as ISO or epoch seconds
    for bound_key, cmp in (("from", lambda x, b: x >= b), ("to", lambda x, b: x <= b)):
        if q.get(bound_key):
            try:
                b = float(q[bound_key][0])
            except ValueError:
                try:
                    b = datetime.fromisoformat(q[bound_key][0].replace("Z", "+00:00")).timestamp()
                except Exception:
                    continue
            ts = a.get("timestamp") or ""
            try:
                x = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if not cmp(x, b):
                return False
    return True


def _derive_devices():
    """Honest client-IP + collection-source summary. NOT a device inventory."""
    with STATE.lock:
        alerts = list((STATE.alerts_data or {}).get("alerts", []))
    now = time.time()
    by_ip = {}
    for a in alerts:
        ip = a.get("client_ip")
        if not ip or ip in ("multiple", "unknown"):
            continue
        rec = by_ip.setdefault(ip, {
            "ip": ip, "event_count": 0, "domains": set(),
            "first_seen": None, "last_seen": None,
            "severity": {"High": 0, "Medium": 0, "Low": 0},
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
        f"{urllib.parse.quote(document_id, safe='')}"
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
        return True, "past_due_grace", "Subscription is in its seven-day demo grace period."
    if status == "Cancelled" and _firestore_value(fields, "cancelAtPeriodEnd") is True and expiry > now:
        return True, "cancelled_until_period_end", "Cancelled subscription remains active through its period end."
    if expiry <= now or status == "Past due":
        return False, "expired", "The subscription entitlement has expired."
    return False, "inactive", "The subscription is not active."


def _capture_access_state(organization_id=None):
    binding = STORE.capture_binding()
    bound_org = binding.get("organization_id")
    if not bound_org:
        return {
            "linked": False,
            "allowed": False,
            "read_only": True,
            "organization_id": None,
            "status": "unlinked",
            "message": "Register an active demo key to link the local capture.",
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
            "message": "The linked demo key is revoked or no longer matches this workspace.",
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
        "message": message if allowed else f"{message} Existing results are read-only.",
    }


def _register_capture(organization_id, activation_key):
    if not _valid_workspace_id(organization_id):
        raise ValueError("Workspace identifier is invalid.")
    if not isinstance(activation_key, str) or not re.fullmatch(
        r"DEMO-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}", activation_key
    ):
        raise ValueError("Enter an active DEMO key from this workspace.")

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
        raise PermissionError("That demo key is invalid, revoked, or belongs to another workspace.")

    organization = _firestore_get_document("organizations", organization_id)
    if not organization:
        raise PermissionError("The workspace is unavailable in the local emulator.")
    organization_fields = organization.get("fields", {})
    if _firestore_value(organization_fields, "monitoringSuspended", False) is True:
        raise PermissionError("Monitoring is suspended by the local administrator.")
    if not _firestore_value(organization_fields, "domain"):
        raise PermissionError("Add a customer domain before linking the local capture.")
    if _firestore_value(organization_fields, "domainStatus") != "verified_demo":
        raise PermissionError("Complete the simulated domain verification before linking the local capture.")

    subscription = _firestore_get_document("subscriptions", subscription_id)
    subscription_fields = (subscription or {}).get("fields", {})
    if not subscription or _firestore_value(subscription_fields, "orgId") != organization_id:
        raise PermissionError("The demo key does not have a matching workspace subscription.")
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
    with STATE.lock:
        STATE.capture_access = dict(access)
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

    def send(self, code, body, ctype, extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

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
        self.end_headers()

    def do_OPTIONS(self):
        path = urlparse(self.path).path
        cors_post_paths = {
            "/api/dns-test/run",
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
            or not requested_headers.issubset({"content-type"})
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
                ("Access-Control-Allow-Headers", "Content-Type"),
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

        connection = http.client.HTTPConnection("127.0.0.1", TRAINING_API_PORT, timeout=300)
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
                chunk = self.rfile.read(min(64 * 1024, remaining))
                if not chunk:
                    raise ConnectionError("Request body ended before Content-Length bytes were read")
                connection.send(chunk)
                remaining -= len(chunk)

            response = connection.getresponse()
            body = response.read()
            self.send(response.status, body, response.getheader("Content-Type", "application/json"))
        except (OSError, http.client.HTTPException, ConnectionError) as exc:
            self.send_json(502, {"detail": f"Training API request failed: {exc}"})
        finally:
            connection.close()

    # ── GET ────────────────────────────────────────────────────
    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        query = parse_qs(url.query) if url.query else {}

        if path in ("/training", "/training/"):
            try:
                page = (TRAINING_GUI / "api" / "static" / "index.html").read_bytes()
            except OSError:
                self.send(500, b"Training console page not found", "text/plain")
                return
            self.send(200, page, "text/html; charset=utf-8")
            return

        if path == "/training/api" or path.startswith("/training/api/"):
            self.proxy_training_api()
            return

        # HTML pages
        if path in PAGE_ROUTES:
            page = PAGE_ROUTES[path]
            try:
                self.send(200, (HERE / page).read_bytes(), "text/html; charset=utf-8")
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
            self.send_json(200, build_state())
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
            self.send_json(200, {"records": current_store().analysts(), "authenticated": False})
            return

        if path == "/api/alerts":
            self.send_json(200, self._list_alerts(query))
            return

        m = ALERT_FP_RE.match(path)
        if m:
            fp = m.group(1)
            self.send_json(200, self._one_alert(fp))
            return

        if path == "/api/events":
            self.send_json(200, self._list_events(query))
            return

        m = EVENT_FP_RE.match(path)
        if m:
            fp = m.group(1)
            self.send_json(200, self._one_event(fp))
            return

        if path == "/api/devices":
            with STATE.lock:
                mode = STATE.mode
                alerts = list((STATE.alerts_data or {}).get("alerts", []))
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
            self.send_json(200, {"records": store.incidents(),
                                 "integrations": store.integrations()})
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
    def do_POST(self):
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
                if not isinstance(record_type, str):
                    raise ValueError("Record type must be A or AAAA.")
                record_type = record_type.upper()
                if record_type not in DNS_TEST_RECORD_TYPES:
                    raise ValueError("Record type must be A or AAAA.")
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return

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
                "label": "SYNTHETIC TEST — NOT SCORED BY ML",
            }
            try:
                current_store().add_dns_test_event(event)
            except (OSError, ValueError) as exc:
                self.send_json(500, {"error": f"DNS lookup completed, but its test event could not be saved: {exc}"})
                return
            self.send_json(200, {
                "lookup": lookup,
                "event": event,
                "disclaimer": "The event is synthetic dashboard test data, separate from real DNS detections.",
            })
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
                if STATE.mode != "live":
                    self.send_json(409, {"error": "Run now is unavailable in demo mode."})
                    return
            try:
                access = _capture_access_state()
            except (OSError, RuntimeError, ValueError) as exc:
                self.send_json(503, {"error": f"Unable to verify capture access: {exc}"})
                return
            _set_cached_capture_access(access)
            if not access.get("allowed"):
                self.send_json(403, {"error": access.get("message"), "access": access})
                return
            RUN_REQUESTS.set()
            self.send_json(200, {"ok": True})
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

        if path == "/api/incidents":
            self._create_incident()
            return

        m = INCIDENT_RE.match(path)
        if m and m.group(2) == "/action":
            self._incident_action(m.group(1))
            return

        self.send(404, b"not found", "text/plain")

    # ── per-endpoint helpers ───────────────────────────────────
    def _list_alerts(self, query):
        s = build_state()
        feed = s["feed"]
        return {"records": feed, "total": len(feed), "feed_limit": FEED_LIMIT,
                "generated": s["totals"].get("generated"), "mode": s["mode"]}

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

    def _list_events(self, query):
        # events are the same alerts but exposed with full details and filters
        with STATE.lock:
            alerts = list((STATE.alerts_data or {}).get("alerts", []))
        filtered = [a for a in alerts if _match_event(a, query)]
        try:
            limit = max(1, min(500, int((query.get("limit") or ["100"])[0])))
            offset = max(0, int((query.get("offset") or ["0"])[0]))
        except ValueError:
            limit, offset = 100, 0
        slice_ = filtered[offset:offset + limit]
        records = []
        for a in slice_:
            d = a.get("details") or {}
            records.append({
                "fp": fp_hex(a),
                "alert_id": a.get("alert_id"),
                "timestamp": a.get("timestamp"),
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
        alert_hint = _find_alert_by_fp(fp) or {}
        if action not in ("acknowledge", "assign", "status", "escalate", "notes"):
            self.send_json(404, {"error": "unknown action"})
            return
        action_internal = "note" if action == "notes" else action
        code, resp = current_store().apply_alert_action(fp, action_internal, body, actor,
                                                        alert_hint=alert_hint or None)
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
        results = []
        action_map = {"acknowledge": "acknowledge", "assign": "assign",
                      "status": "status", "escalate": "escalate", "close": "status"}
        p = dict(payload)
        if action == "close":
            p["status"] = "Closed"
        internal = action_map[action]
        store = current_store()
        for fp in fps[:200]:
            alert_hint = _find_alert_by_fp(fp) or {}
            code, resp = store.apply_alert_action(fp, internal, p, actor,
                                                  alert_hint=alert_hint or None)
            results.append({"fp": fp, "code": code, "ok": code == 200,
                            "error": resp.get("error") if code != 200 else None})
        store._append_audit(action="BULK_" + action.upper(), actor=actor,
                            new={"count": len(fps), "action": action, "payload": payload})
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
        code, resp = current_store().create_incident(
            alert_fps=body.get("alert_fps") or [],
            title=body.get("title") or "",
            severity=body.get("severity") or "Medium",
            actor=_actor(body),
        )
        self.send_json(code, resp)

    def _incident_action(self, incident_id):
        ok, body = _json_body(self)
        if not ok:
            self.send_json(400, body)
            return
        code, resp = current_store().record_incident_action(
            incident_id=incident_id,
            action=body.get("action"),
            payload=body.get("payload") or {},
            actor=_actor(body),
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
    p.add_argument("--demo", action="store_true", help="start in demo mode; switch modes from the dashboard")
    args = p.parse_args()

    STATE.watch_dir = str(Path(args.watch).resolve())
    STATE.poll_interval = args.interval
    if args.host not in ("127.0.0.1", "localhost", "::1") and os.getenv("ADMIN_TOKEN", "admin") in ("", "admin", "change-me"):
        sys.exit("Set a non-default ADMIN_TOKEN before exposing the dashboard beyond localhost.")
    if args.demo:
        STATE.mode = "demo"
    else:
        if not Path(STATE.watch_dir).is_dir():
            sys.exit(f"Watch folder not found: {STATE.watch_dir}")
        load_alerts(force=True)          # show the last results straight away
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
