"""Critical only comes from a trusted impact confirmation overlaid on matching alerts."""
import json
import sys
from pathlib import Path

import pytest

from dashboard import server

CONFIRMED = {"source": "analyst", "status": "confirmed", "kind": "exfiltration",
             "evidence": "IR-42 confirms 2 MB left via TXT tunnel", "at": "2026-12-11T05:00:00Z",
             "domain": "mptc.gov.kh"}


def _alerts():
    return [
        {"domain": "q.mptc.gov.kh", "severity": "High", "rule_name": "DNS Tunneling Detection"},
        {"domain": "deep.sub.mptc.gov.kh", "severity": "Low", "rule_name": "Deep Subdomain Detection"},
        {"domain": "x.cadt.edu.kh", "severity": "High", "rule_name": "DNS Tunneling Detection"},
        {"domain": "multiple", "severity": "Medium", "rule_name": "ML Model Attack Detection",
         "details": {"query": "c2.mptc.gov.kh"}},
    ]


def _write(monkeypatch, tmp_path, records):
    path = tmp_path / "confirmed_impacts.json"
    path.write_text(json.dumps({"records": records}))
    monkeypatch.setattr(server, "CONFIRMED_IMPACTS", path)


def test_confirmation_raises_only_matching_domains_to_critical(monkeypatch, tmp_path):
    _write(monkeypatch, tmp_path, [CONFIRMED])
    alerts = _alerts()
    raised = server.apply_confirmed_impacts(alerts)
    assert raised == 3  # the two mptc.gov.kh domains + the ML alert whose query is under it
    assert [a["severity"] for a in alerts] == ["Critical", "Critical", "High", "Critical"]
    assert alerts[0]["details"]["verified_impact"]["evidence"].startswith("IR-42")
    assert alerts[2]["severity"] == "High"  # cadt.edu.kh untouched


def test_unconfirmed_or_malformed_records_do_nothing(monkeypatch, tmp_path):
    for bad in ([], [{"domain": "mptc.gov.kh", "status": "suspected", "kind": "exfiltration",
                      "evidence": "unverified", "source": "analyst"}],
                [{"domain": "mptc.gov.kh", "status": "confirmed", "kind": "exfiltration",
                  "evidence": "", "source": "analyst"}]):
        _write(monkeypatch, tmp_path, bad)
        alerts = _alerts()
        assert server.apply_confirmed_impacts(alerts) == 0
        assert all(a["severity"] != "Critical" for a in alerts)


def test_missing_store_is_a_no_op(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "CONFIRMED_IMPACTS", tmp_path / "nope.json")
    assert server.apply_confirmed_impacts(_alerts()) == 0
