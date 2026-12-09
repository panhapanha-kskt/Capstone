"""The dashboard can browse past the overview cap and reports actual counts."""

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dashboard"))
import server  # noqa: E402


def test_alert_pages_and_severity_counts_include_records_after_feed_cap(monkeypatch):
    monkeypatch.setattr(server.STORE, "all_alert_mgmt", lambda: {})
    monkeypatch.setattr(server.STORE, "suppressions", lambda **kwargs: [])
    start = datetime(2026, 12, 1)
    alerts = [{
        "alert_id": f"a-{i}", "timestamp": (start + timedelta(seconds=i)).isoformat(),
        "rule_name": "test", "rule_source": "test",
        "severity": "High" if i < 5 else "Critical" if i == 5 else "Low" if i == 6 else "Medium",
        "client_ip": "10.0.0.1", "domain": f"n{i}.example",
        "details": {}, "_first_seen": 0,
    } for i in range(205)]
    state = server.STATE
    with state.lock:
        old_data, old_mode = state.alerts_data, state.mode
        state.alerts_data = {
            "alerts": alerts, "total_alerts": len(alerts),
            "alerts_by_severity": {"High": 5}, "generated": "test-run",
        }
        state.mode = "live"
    try:
        overview = server.build_state()
        assert len(overview["feed"]) == server.FEED_LIMIT
        assert overview["totals"]["by_severity"] == dict(Counter(a["severity"] for a in alerts))
        first = server.Handler._list_alerts(None, {"offset": ["0"], "limit": ["150"]})
        second = server.Handler._list_alerts(None, {"offset": ["150"], "limit": ["150"]})
        assert first["total"] == second["total"] == 205
        assert len(first["records"]) == 150 and len(second["records"]) == 55
        assert {r["id"] for r in first["records"]}.isdisjoint(
            {r["id"] for r in second["records"]})
        assert any(r["severity"] == "High" for r in second["records"])
        high = server.Handler._list_alerts(None, {"severity": ["High"]})
        assert high["total"] == 5 and len(high["records"]) == 5
        critical = server.Handler._list_alerts(None, {"severity": ["Critical"]})
        assert critical["total"] == 1 and critical["records"][0]["severity"] == "Critical"
    finally:
        with state.lock:
            state.alerts_data, state.mode = old_data, old_mode
