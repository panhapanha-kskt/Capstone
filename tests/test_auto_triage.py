"""Rule-based auto-triage: what it may close on its own, what it only recommends, and that an automatic
close is reversible and never turns into a training label."""

import http.client
import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("SOC_DASHBOARD_DATA_DIR", tempfile.mkdtemp(prefix="soc_dash_test_"))
sys.path.insert(0, str(ROOT / "dashboard"))
sys.path.insert(0, str(ROOT / "src"))

import autotriage  # noqa: E402
import evidence  # noqa: E402
import server  # noqa: E402
from dns_detect.soc.triggers import settled_verdicts  # noqa: E402

H = {"Content-Type": "application/json", "X-SOC-Request": "1"}
LONG = "b" * 52
BASE_TIME = datetime.now() - timedelta(minutes=1)


def _alert(ip, domain, sev="Low", score=0.1, **details):
    t = BASE_TIME
    d = {"ml_score_A": score, "ml_combined_score": score, "ml_combined_label": int(score >= 0.5), "query_type": "A"}
    d.update(details)
    return {"alert_id": f"auto|{ip}|{domain}", "timestamp": t.isoformat(),
            "query_time": (t - timedelta(seconds=3)).isoformat(),
            "rule_name": "Z-score Statistical Detection - query_length", "rule_source": "test", "severity": sev,
            "client_ip": ip, "domain": domain, "description": f"auto-triage test for {domain}",
            "mitre_tactics": ["CommandAndControl"], "mitre_techniques": ["T1071.004"], "details": d}


NOISE = _alert("10.9.9.21", "windowsupdate.lab.local")                    # every condition holds
HIGH = _alert("10.9.9.22", "cdn.lab.local", sev="High")                   # priority too high
KEYWORD = _alert("10.9.9.23", "cdn.keyword-only-example.com")             # benign keyword, untrusted domain
ML_HIGH = _alert("10.9.9.24", "update.lab.local", score=0.8)              # ML score above the cap
TOUCHED = _alert("10.9.9.25", "ocsp.lab.local")                           # an analyst left a note first
TUNNEL = _alert("10.9.9.26", f"{LONG}.t.route-me-example.com", sev="High", score=0.95,
                ml_score_B=1.4, ml_combined_label=1, query_type="TXT")    # several tunnel indicators
ALERTS = [NOISE, HIGH, KEYWORD, ML_HIGH, TOUCHED, TUNNEL]


def req(port, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    c.request(method, path, body=None if body is None else json.dumps(body), headers=H)
    r = c.getresponse()
    raw = r.read()
    c.close()
    return r.status, (json.loads(raw.decode()) if raw else None)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    feat = tmp_path_factory.mktemp("auto_feat") / "week3_features_with_ml.json"
    feat.write_text("[]", encoding="utf-8")          # no per-query rows: evidence comes from the alert fields
    old_features, old_mode, old_data = server.FEATURES, server.STATE.mode, server.STATE.alerts_data
    server.FEATURES = evidence.FeatureIndex(feat)
    with server.STATE.lock:
        server.STATE.mode = "live"
        server.STATE.status = "idle"
        server.STATE.alerts_data = {"alerts": [dict(a) for a in ALERTS], "total_alerts": len(ALERTS)}
        server.STATE.bump()
    code, _ = server.STORE.apply_alert_action(server.fp_hex(TOUCHED), "note", {"text": "looking at this"},
                                              "analyst-1", alert_hint=TOUCHED)
    assert code == 200
    server._AUTO_SEEN.clear()
    result = server.auto_triage_pass()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"port": srv.server_address[1], "result": result}
    srv.shutdown()
    server.FEATURES = old_features
    with server.STATE.lock:
        server.STATE.mode = old_mode
        server.STATE.alerts_data = old_data
        server.STATE.bump()


def case_for(env, alert, group="entity"):
    _, q = req(env["port"], "GET", f"/api/triage/queue?group={group}&actor=analyst-1&status=&limit=500")
    return next(c for c in q["cases"] if c["client"] == alert["client_ip"])


def mgmt(alert):
    return server.STORE.get_alert_mgmt(server.fp_hex(alert)) or {}


# ── the decision function ──────────────────────────────────────
FACTS = {"client": "10.0.0.9", "label": "update.lab.local", "members": 2, "priority": "Low",
         "evidence_source": "test", "total_queries": 2, "untouched": True, "touch_detail": "none",
         "trusted": True, "trust_detail": "update.lab.local: internal zone"}
CHECKS = {"src_shared": {"result": False, "detail": "single host"},
          "benign_like": {"result": True, "detail": "update"}}
LOW_ML = {"combined": {"max": 0.1, "mean": 0.1, "n": 2}}
CLOSE = {"action": "close", "tunnel_indicators": [], "benign_indicators": ["benign_like"]}


def test_decide_closes_only_when_every_condition_holds():
    d = autotriage.decide(FACTS, CHECKS, LOW_ML, CLOSE)
    assert d["action"] == "auto_close" and d["blockers"] == []
    assert d["steps"][-1]["step"] == "Decide" and [s["n"] for s in d["steps"]] == list(range(1, len(d["steps"]) + 1))


@pytest.mark.parametrize("change, expected", [
    ({"facts": {"priority": "High"}}, "priority is High"),
    ({"facts": {"priority": "Critical"}}, "priority is Critical"),
    ({"facts": {"trusted": False}}, "neither in the Tranco list nor an internal zone"),
    ({"facts": {"untouched": False}}, "an analyst already worked on this case"),
    ({"ml": {"combined": {"max": 0.5}}}, "is not below 0.5"),
    ({"ml": {"combined": None}}, "no ML score"),
    ({"checks": {"src_shared": {"result": True, "detail": "gateway"}}}, "source is a shared IP"),
    ({"suggestion": {"action": "review", "tunnel_indicators": ["encoding"], "benign_indicators": ["benign_like"]}},
     "tunnel indicator"),
    ({"suggestion": {"action": "review", "tunnel_indicators": [], "benign_indicators": []}}, "no benign indicator"),
])
def test_decide_leaves_the_case_for_an_analyst(change, expected):
    d = autotriage.decide({**FACTS, **change.get("facts", {})}, {**CHECKS, **change.get("checks", {})},
                          change.get("ml", LOW_ML), change.get("suggestion", CLOSE))
    assert d["action"] == "review"
    assert any(expected in b for b in d["blockers"]), d["blockers"]


def test_decide_recommends_escalation_and_prepares_a_draft():
    sug = {"action": "escalate", "tunnel_indicators": ["long_labels", "encoding", "ml_agree"], "benign_indicators": []}
    d = autotriage.decide(FACTS, CHECKS, {"combined": {"max": 0.97}}, sug)
    assert d["action"] == "route"
    assert set(d["draft"]) == set(server.ESCALATION_FIELDS) and all(d["draft"].values())


def test_policy_cap_is_respected():
    assert autotriage.decide(FACTS, CHECKS, LOW_ML, CLOSE, {"max_ml": 0.05})["action"] == "review"


# ── end to end through the server ──────────────────────────────
def test_pass_closes_the_noise_and_recommends_the_tunnel(env):
    assert env["result"]["closed"] == 1 and env["result"]["routed"] == 1, env["result"]
    noise = case_for(env, NOISE)
    assert noise["status"] == "Closed" and noise["auto_closed"] is True and noise["auto"]["action"] == "auto_close"
    tunnel = case_for(env, TUNNEL)
    assert tunnel["status"] == "Open" and tunnel["auto"]["action"] == "route"
    assert "Auto-triage" in tunnel["next_step"]


@pytest.mark.parametrize("alert", [HIGH, KEYWORD, ML_HIGH, TOUCHED], ids=["high", "keyword", "ml", "touched"])
def test_pass_leaves_everything_else_open(env, alert):
    c = case_for(env, alert)
    assert c["status"] != "Closed" and not c["auto_closed"] and c["auto"] is None
    assert mgmt(alert).get("status", "Open") == "Open"


def test_auto_close_records_no_verdict_and_never_becomes_a_label(env):
    rec = mgmt(NOISE)
    assert rec["status"] == "Closed" and rec["closed_by"] == autotriage.AUTO_ACTOR
    assert rec["verdict"] is None and rec["verdict_by"] is None and rec["verdict_at"] is None
    fp = server.fp_hex(NOISE)
    assert fp not in {r["fp"] for r in server.feedback_rows()}
    assert fp not in {f for f, _ in settled_verdicts(server.STORE.all_alert_mgmt(), None, 0, time.time() + 60)}


def test_case_view_shows_the_investigation_trail_and_the_audit_row(env):
    key = case_for(env, NOISE)["key"]
    _, view = req(env["port"], "GET", f"/api/triage/case/{key}?actor=analyst-1")
    at = view["auto_triage"]
    assert at["action"] == "auto_close" and len(at["steps"]) >= 5
    assert any(s["step"] == "Check domain trust" and "internal zone" in s["result"] for s in at["steps"])
    assert "reopen" in view["allowed_actions"]
    assert any(h["action"] == "AUTO_TRIAGE_CLOSE" and h["actor"] == autotriage.AUTO_ACTOR for h in view["history"])


def test_other_grouping_shows_the_same_auto_close(env):
    c = case_for(env, NOISE, group="source")
    assert c["auto_closed"] is True
    _, view = req(env["port"], "GET", f"/api/triage/case/{c['key']}?actor=analyst-1")
    assert view["auto_triage"]["action"] == "auto_close"


def test_metrics_report_the_funnel(env):
    _, m = req(env["port"], "GET", "/api/metrics?hours=24")
    at = m["auto_triage"]
    assert at["funnel"]["auto_closed_cases"] == 1 and at["funnel"]["routed_cases"] == 1
    assert at["funnel"]["cases"] == len(ALERTS) and at["funnel"]["needs_review_cases"] == len(ALERTS) - 2
    assert at["analyst_hours_saved"] == round(at["minutes_saved_per_case"] / 60, 2)
    assert "alert_to_incident_ratio" in at


def test_a_client_cannot_act_as_auto_triage(env):
    assert server._actor({"actor": autotriage.AUTO_ACTOR}) != autotriage.AUTO_ACTOR
    assert server.actor_tier(autotriage.AUTO_ACTOR) == 0


def test_filters_list_auto_closed_and_recommended_cases(env):
    _, q = req(env["port"], "GET", "/api/triage/queue?group=entity&actor=analyst-1&status=auto_closed")
    assert [c["client"] for c in q["cases"]] == [NOISE["client_ip"]]
    _, q = req(env["port"], "GET", "/api/triage/queue?group=entity&actor=analyst-1&status=routed")
    assert [c["client"] for c in q["cases"]] == [TUNNEL["client_ip"]]
    assert q["counts"]["auto_closed"] == 1 and q["counts"]["routed"] == 1


def test_tier1_reopens_and_auto_triage_does_not_close_it_again(env):
    key = case_for(env, NOISE)["key"]
    code, body = req(env["port"], "POST", f"/api/triage/case/{key}/reopen", {"actor": "analyst-1"})
    assert code == 200 and body["reopened"] is True, body
    rec = mgmt(NOISE)
    assert rec["status"] == "Open" and rec["closed_by"] is None and "auto_closed" not in rec
    assert rec["auto_overridden"]["by"] == "analyst-1"
    server._AUTO_SEEN.clear()
    again = server.auto_triage_pass()
    assert again["closed"] == 0
    c = case_for(env, NOISE)
    assert c["status"] == "Open" and c["auto"]["overridden_by"] == "analyst-1"
    code, body = req(env["port"], "POST", f"/api/triage/case/{key}/reopen", {"actor": "analyst-1"})
    assert code == 409
