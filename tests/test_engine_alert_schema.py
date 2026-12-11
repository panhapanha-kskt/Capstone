"""Guards the alert shape the dashboard Event explorer depends on.

The explorer reads Query Type, Anomaly and ML Combined from
alert["details"]["query_type" | "zscore" | "ml_combined_score"]. Z-score
alerts once left `details` empty, so 94% of the feed showed N/A in those
columns. These tests fail if any per-query rule stops carrying them again.
"""
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dns_detect.detection import engine  # noqa: E402


def _frame(n_normal=200, n_tunnel=30):
    rows = []
    for i in range(n_normal):
        rows.append({"timestamp": f"2026-12-06 07:{i % 60:02d}:00", "client_ip": "10.0.0.5",
                     "domain": f"www{i % 5}.example.com", "query_type": "A",
                     "query_length": 15 + i % 3, "entropy": 3.0 + (i % 3) * 0.05,
                     "subdomain_depth": 2, "response_code": "NoError",
                     "ml_score_A": 0.0, "ml_score_B": 0.1, "ml_combined_score": 0.01,
                     "ml_combined_label": 0, "ml_threat_score": 0.05, "ml_confidence": "LOW",
                     "row_id": i})
    for j in range(n_tunnel):
        rows.append({"timestamp": f"2026-12-06 08:{j % 60:02d}:00", "client_ip": "10.0.0.5",
                     "domain": f"q{j}x9z7k2m4p8r1t6v3w5y0a.cadt.edu.kh", "query_type": "TXT",
                     "query_length": 45, "entropy": 4.6, "subdomain_depth": 3,
                     "response_code": "NxDomain",
                     "ml_score_A": 1.0, "ml_score_B": 0.99, "ml_combined_score": 0.999,
                     "ml_combined_label": 1, "ml_threat_score": 0.95, "ml_confidence": "HIGH",
                     "row_id": n_normal + j})
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def _run(df):
    z = engine.ZScoreDetector(zscore_threshold=2.0)
    z.build_baseline(df, ["entropy", "query_length", "subdomain_depth"])
    det = engine.RuleBasedDNSDetector(zscore_detector=z)
    det.has_ml_scores = True
    return det.run_detection(df)


def _per_query(alerts, prefix):
    return [a for a in alerts if a["rule_name"].startswith(prefix)
            and not (a.get("details") or {}).get("overflow")]


def test_zscore_alerts_carry_explorer_fields_in_details():
    zs = _per_query(_run(_frame()), "Z-score")
    assert zs, "fixture should trigger Z-score alerts"
    for a in zs:
        d = a["details"]
        assert d["query_type"] == "TXT"
        assert isinstance(d["zscore"], float)
        assert d["ml_combined_score"] == 0.999
        assert d["reasons"] and d["query_time"]
        assert a["mitre_techniques"] == ["T1071.004", "T1568"]


def test_ml_alerts_carry_query_type():
    ml = _per_query(_run(_frame()), "ML Model Attack Detection")
    assert ml and all(a["details"]["query_type"] == "TXT" for a in ml)


def test_zscore_cap_keeps_strongest_and_summarises_rest(monkeypatch):
    monkeypatch.setitem(engine.ALERT_CAPS, "zscore", 5)
    alerts = _run(_frame())
    zs = [a for a in alerts if a["rule_name"].startswith("Z-score")]
    overflow = [a for a in zs if (a.get("details") or {}).get("overflow")]
    assert len(zs) == 6 and len(overflow) == 1
    assert overflow[0]["details"]["suppressed"] > 0


def test_missing_ml_columns_give_none_not_zero():
    ctx = engine._row_context({"query_type": float("nan"), "ml_combined_score": float("nan")})
    assert ctx["query_type"] is None and ctx["ml_combined_score"] is None


def test_deep_subdomain_alerts_carry_query_type_ml_and_real_ip():
    # Queries deep enough to trip rule 4 (depth > 5), from a single client, with query type + ML.
    rows = [{"timestamp": "2026-12-06 08:00:00", "client_ip": "172.18.0.1",
             "domain": f"a.b.c.d.e.f{i}.mptc.gov.kh", "query_type": "TXT",
             "query_length": 40, "entropy": 4.2, "subdomain_depth": 7, "response_code": "NxDomain",
             "ml_score_A": 0.9, "ml_score_B": 0.8, "ml_combined_score": 0.6 + i * 0.01,
             "ml_combined_label": 1, "ml_threat_score": 0.5 + i * 0.01, "ml_confidence": "HIGH",
             "row_id": i} for i in range(6)]
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    det = engine.RuleBasedDNSDetector()
    det.has_ml_scores = True
    deep = _per_query(det.rule4_deep_subdomain_detection(df), "Deep Subdomain")
    assert deep, "rule 4 produced no alert"
    for a in deep:
        d = a["details"]
        assert d.get("query_type") == "TXT"
        assert d.get("ml_combined_score") is not None and d.get("ml_threat_score") is not None
        assert a["client_ip"] == "172.18.0.1"  # single client → its real IP, not "multiple"


def test_deep_subdomain_marks_multiple_clients():
    rows = [{"timestamp": "2026-12-06 08:00:00", "client_ip": f"10.0.0.{i}",
             "domain": "a.b.c.d.e.f.shared.mptc.gov.kh", "query_type": "A",
             "query_length": 30, "entropy": 3.5, "subdomain_depth": 7, "response_code": "NoError",
             "row_id": i} for i in range(3)]
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    det = engine.RuleBasedDNSDetector()
    deep = _per_query(det.rule4_deep_subdomain_detection(df), "Deep Subdomain")
    assert deep and deep[0]["client_ip"] == "multiple"


def test_deep_subdomain_and_nxdomain_carry_an_anomaly_zscore():
    # Deep names + NXDOMAIN responses from one client, with a z-score baseline built first.
    rows = [{"timestamp": f"2026-12-06 08:{i%15:02d}:{i%60:02d}", "client_ip": "172.18.0.1",
             "domain": f"a.b.c.d.e.f{i}.mptc.gov.kh", "query_type": "A",
             "query_length": 40 + i, "entropy": 4.2, "subdomain_depth": 7,
             "response_code": "NxDomain", "row_id": i} for i in range(300)]
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    z = engine.ZScoreDetector(zscore_threshold=2.0)
    z.build_baseline(df, ["entropy", "query_length", "subdomain_depth"])
    det = engine.RuleBasedDNSDetector(zscore_detector=z)
    alerts = det.run_detection(df)

    deep = _per_query(alerts, "Deep Subdomain")
    assert deep and all((a.get("details") or {}).get("zscore") is not None for a in deep)
    nx = [a for a in alerts if a["rule_name"].startswith("Excessive NXDOMAIN")
          and not (a.get("details") or {}).get("overflow")]
    assert nx and all((a.get("details") or {}).get("zscore") is not None for a in nx)
