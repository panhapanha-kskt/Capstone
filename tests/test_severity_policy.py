"""Operational severity is based on evidence and final alert counts."""

from collections import Counter
from datetime import datetime
import json

import pandas as pd

from dns_detect.detection.engine import RuleBasedDNSDetector, ZScoreDetector
from dns_detect.detection.severity import classify_alert, overflow_severity


def test_four_levels_and_required_corrobation():
    assert classify_alert("deep_subdomain") == "Low"
    assert classify_alert("zscore", {"zscore": 2.5}) == "Low"
    assert classify_alert("nxdomain", {"nxdomain_count": 250,
                                          "unique_domains": 250}) == "Medium"
    assert classify_alert("nxdomain", {"nxdomain_count": 500,
                                          "unique_domains": 1}) == "Medium"
    assert classify_alert("nxdomain", {"nxdomain_count": 500,
                                          "unique_domains": 250}) == "High"
    assert classify_alert("tunneling", {"campaign_unique_names": 20}) == "High"
    assert classify_alert("ml_label", {"ml_confidence": "HIGH",
                                        "ml_combined_score": 0.999}) == "Medium"
    assert classify_alert("ml_score", {"ml_threat_score": 0.999}) == "Medium"
    assert classify_alert("ml_label", {"verified_impact": {
        "source": "analyst", "status": "confirmed", "kind": "exfiltration",
        "evidence": "Case IR-42 confirms data left the network"}}) == "Critical"
    assert classify_alert("ml_label", {"verified_impact": {
        "source": "analyst", "status": "suspected", "kind": "exfiltration",
        "evidence": "Unverified"}}) == "Medium"


def test_overflow_inherits_member_severity(monkeypatch):
    from dns_detect.detection import engine
    monkeypatch.setitem(engine.ALERT_CAPS, "rule5", 1)
    det = RuleBasedDNSDetector()
    det.has_ml_scores = True
    df = pd.DataFrame([
        {"timestamp": "2026-12-01T00:00:00", "client_ip": "10.0.0.1",
         "domain": "a.example", "ml_combined_label": 1,
         "ml_combined_score": 0.9, "ml_confidence": "HIGH"},
        {"timestamp": "2026-12-01T00:00:01", "client_ip": "10.0.0.1",
         "domain": "b.example", "ml_combined_label": 1,
         "ml_combined_score": 0.8, "ml_confidence": "HIGH"},
    ])
    alerts = det.rule5_ml_attack_detection(df)
    assert len(alerts) == 2
    summary = next(a for a in alerts if a["details"].get("overflow"))
    assert summary["severity"] == "Medium"
    assert summary["details"]["member_severities"] == {"Medium": 1}
    assert overflow_severity(["Low", "High", "Medium"]) == "High"


class _MaliciousIntel:
    client_id = "test"
    client_secret = "test"
    tenant_id = "test"

    def enrich_ip_data(self, ips):
        return {}, {ip: "Malicious (test)" for ip in ips}


def test_export_counts_include_zscore_and_post_enrichment(tmp_path):
    z = ZScoreDetector()
    z.baseline_stats = {"10.0.0.1": {"query_length": {"mean": 10, "std": 1}}}
    det = RuleBasedDNSDetector(mdt_integration=_MaliciousIntel(), zscore_detector=z)
    det.has_ml_scores = True
    df = pd.DataFrame([{
        "timestamp": pd.Timestamp(datetime(2026, 12, 1)),
        "client_ip": "10.0.0.1", "domain": "a.example", "response_code": "NoError",
        "query_length": 30, "entropy": 2.0, "subdomain_depth": 1,
        "ml_score_A": 0.95, "ml_score_B": 0.1,
        "ml_combined_score": 0.9, "ml_combined_label": 1,
        "ml_threat_score": 0.9, "ml_confidence": "HIGH",
        "attack_count": 0,
    }])
    alerts = det.run_detection(df)
    output = tmp_path / "alerts.json"
    det.export_alerts(str(output))
    exported = json.loads(output.read_text())
    assert any(a["rule_name"].startswith("Z-score") for a in alerts)
    assert exported["alerts_by_severity"] == dict(Counter(a["severity"] for a in alerts))
    assert exported["alerts_by_rule"] == dict(Counter(a["rule_name"] for a in alerts))
    assert exported["total_alerts"] == sum(exported["alerts_by_severity"].values())
    assert set(exported["alerts_by_severity"]) == {"High"}
    alerts[0]["severity"] = "Critical"
    det.export_alerts(str(output))
    updated = json.loads(output.read_text())
    assert updated["alerts_by_severity"] == dict(Counter(a["severity"] for a in alerts))


def test_confirmed_impact_rows_survive_the_alert_cap(tmp_path, monkeypatch):
    """A confirmed incident keeps its own alerts even when a louder burst fills the cap."""
    from dns_detect.detection import engine, severity
    store = tmp_path / "confirmed_impacts.json"
    store.write_text(json.dumps({"records": [
        {"domain": "exfil.example.kh", "source": "analyst", "status": "confirmed",
         "kind": "exfiltration", "evidence": "test"},
        {"domain": "unconfirmed.example.kh", "source": "analyst", "status": "suspected",
         "kind": "exfiltration", "evidence": "test"},
    ]}))
    assert severity.confirmed_domains(store) == ("exfil.example.kh",)
    assert severity.under_confirmed("Beacon.C2.exfil.example.kh.", ("exfil.example.kh",))
    assert not severity.under_confirmed("notexfil.example.kh", ("exfil.example.kh",))

    monkeypatch.setattr(engine, "confirmed_domains", lambda: ("exfil.example.kh",))
    df = pd.DataFrame({"domain": [f"n{i}.example.kh" for i in range(5)] + ["b.exfil.example.kh"],
                       "score": [9, 8, 7, 6, 5, 0.1]})
    kept, dropped = engine._prioritise(df, ["score"], 2)
    assert list(kept["domain"]) == ["b.exfil.example.kh", "n0.example.kh"]
    assert "_confirmed" not in kept.columns and len(dropped) == 4
