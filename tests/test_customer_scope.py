"""Each DNSGuard website customer sees only their own domain in the SOC console."""
import json
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from dashboard import server

ALERTS = [
    {"alert_id": "a1", "domain": "x1.cadt.edu.kh", "severity": "High", "rule_name": "tunnel",
     "client_ip": "10.0.0.1", "timestamp": "2026-12-11T04:00:00"},
    {"alert_id": "a2", "domain": "abc.mptc.gov.kh", "severity": "Medium", "rule_name": "flood",
     "client_ip": "10.0.0.2", "timestamp": "2026-12-11T04:01:00"},
    {"alert_id": "a3", "domain": "multiple", "severity": "Low", "rule_name": "nx",
     "client_ip": "10.0.0.3", "timestamp": "2026-12-11T04:02:00", "details": {"query": "q.mptc.gov.kh"}},
    {"alert_id": "a4", "domain": "evilmptc.gov.kh", "severity": "Low", "rule_name": "nx",
     "client_ip": "10.0.0.4", "timestamp": "2026-12-11T04:03:00"},
]


def test_alert_in_scope_matches_the_domain_and_its_subdomains_only():
    domains = ("mptc.gov.kh",)
    assert [a["alert_id"] for a in ALERTS if server.alert_in_scope(a, domains)] == ["a2", "a3"]


def test_scope_data_filters_alerts_and_counts_only_their_queries(monkeypatch, tmp_path):
    (tmp_path / "2026-12-11.log").write_text(
        "[t] [ip] [UDP] QNAME: www.mptc.gov.kh; QTYPE: A\n"
        "[t] [ip] [UDP] QNAME: x.cadt.edu.kh; QTYPE: A\n"
        "[t] [ip] [UDP] QNAME: mptc.gov.kh; QTYPE: MX\n")
    monkeypatch.setattr(server, "RAW", tmp_path)
    data = {"alerts": ALERTS, "total_alerts": 4, "total_queries_analyzed": 999}

    assert server.scope_data(data) is data  # analysts: everything
    token = server.REQUEST_SCOPE.set(("mptc.gov.kh",))
    try:
        view = server.scope_data(data)
    finally:
        server.REQUEST_SCOPE.reset(token)
    assert [a["alert_id"] for a in view["alerts"]] == ["a2", "a3"]
    assert view["total_alerts"] == 2 and view["total_queries_analyzed"] == 2


@pytest.fixture
def soc(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_INTERNAL_TOKEN", "internal-test-token")
    store = server.Store(tmp_path)
    monkeypatch.setattr(server, "current_store", lambda: store)
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(server, "customer_scope_domains",
                        lambda org: {"org-mptc": ("mptc.gov.kh",), "org-none": ()}[org])
    monkeypatch.setattr(server.STATE, "alerts_data", {"alerts": [dict(a) for a in ALERTS], "total_alerts": 4})
    monkeypatch.setattr(server, "scoped_query_count", lambda domains: 7)
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def get(path, org=None, internal=True):
        headers = {"X-SOC-Internal-Token": "internal-test-token"} if internal else {}
        if org:
            headers["X-SOC-Customer-Org"] = org
        try:
            with urlopen(Request(base + path, headers=headers), timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, {}

    yield get
    httpd.shutdown()
    thread.join(timeout=3)
    httpd.server_close()


def test_console_routes_show_a_customer_only_their_domain(soc):
    _, analyst = soc("/api/state")
    assert len(analyst["feed"]) == 4 and analyst["scope"] is None

    _, customer = soc("/api/state", org="org-mptc")
    assert {f["domain"] for f in customer["feed"]} == {"abc.mptc.gov.kh", "multiple"}
    assert customer["totals"]["alerts"] == 2 and customer["totals"]["queries"] == 7
    assert customer["scope"] == {"domains": ["mptc.gov.kh"]} and customer["history"] == []

    _, events = soc("/api/events", org="org-mptc")
    assert sorted(r["alert_id"] for r in events["records"]) == ["a2", "a3"]
    _, alerts = soc("/api/alerts", org="org-mptc")
    assert len(alerts.get("records", alerts.get("alerts", []))) == 2
    _, analysts = soc("/api/analysts", org="org-mptc")
    assert analysts["scope"] == {"domains": ["mptc.gov.kh"]}

    _, nothing = soc("/api/state", org="org-none")  # a customer with no domain sees nothing
    assert nothing["feed"] == [] and nothing["totals"]["alerts"] == 0


def test_the_customer_header_counts_only_from_the_gateway(soc):
    status, _ = soc("/api/state", org="org-mptc", internal=False)
    assert status == 403  # without the gateway's internal token the request is refused


def test_scope_matches_aggregate_alerts_via_sample_domains():
    nx = {"alert_id": "nx", "domain": "N/A", "severity": "High", "rule_name": "Excessive NXDOMAIN",
          "client_ip": "172.18.0.1",
          "details": {"sample_domains": ["a.mptc.gov.kh", "b.mptc.gov.kh"]}}
    other = {"alert_id": "nx2", "domain": "N/A", "details": {"sample_domains": ["z.cadt.edu.kh"]}}
    assert server.alert_in_scope(nx, ("mptc.gov.kh",))
    assert not server.alert_in_scope(other, ("mptc.gov.kh",))
