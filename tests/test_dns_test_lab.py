import json
import socket
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from dashboard import server


@pytest.mark.parametrize(
    "value",
    ["", "https://example.com", "example.com/path", "127.0.0.1", "bad domain.example"],
)
def test_normalize_dns_test_domain_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        server.normalize_dns_test_domain(value)


def test_normalize_dns_test_domain_converts_idn_and_trailing_dot():
    assert server.normalize_dns_test_domain("Exämple.com.") == "xn--exmple-cua.com"


@pytest.mark.parametrize(
    ("record_type", "family", "answer"),
    [
        ("A", socket.AF_INET, ("203.0.113.8", 0)),
        ("AAAA", socket.AF_INET6, ("2001:db8::8", 0, 0, 0)),
    ],
)
def test_perform_dns_test_lookup_uses_selected_record_family(
    monkeypatch, record_type, family, answer
):
    def fake_getaddrinfo(domain, port, requested_family, socktype):
        assert domain == "example.com"
        assert port is None
        assert requested_family == family
        assert socktype == socket.SOCK_STREAM
        return [(family, socktype, 6, "", answer)]

    result = server.perform_dns_test_lookup("example.com", record_type, fake_getaddrinfo)

    assert result["status"] == "resolved"
    assert result["records"] == [answer[0]]
    assert result["message"] is None


def test_dns_test_event_store_persists_bounded_recent_records(tmp_path):
    store = server.Store(tmp_path)
    for index in range(105):
        store.add_dns_test_event({"id": str(index)})

    assert len(store.dns_test_events(200)) == 100
    assert store.dns_test_events(1) == [{"id": "104"}]
    restored = server.Store(tmp_path)
    assert restored.dns_test_events(1) == [{"id": "104"}]


def test_dns_test_http_flow_saves_and_lists_synthetic_event(monkeypatch, tmp_path):
    store = server.Store(tmp_path)
    monkeypatch.setattr(server, "current_store", lambda: store)
    monkeypatch.setattr(
        server,
        "_capture_access_state",
        lambda organization_id=None: {
            "linked": True,
            "allowed": True,
            "read_only": False,
            "organization_id": "org-a",
            "status": "active",
            "message": "Subscription is active.",
        },
    )
    monkeypatch.setattr(
        server,
        "perform_dns_test_lookup",
        lambda domain, record_type: {
            "domain": domain,
            "record_type": record_type,
            "status": "resolved",
            "records": ["203.0.113.8"],
            "latency_ms": 1.0,
            "message": None,
        },
    )
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    origin = "http://127.0.0.1:5188"
    try:
        preflight = Request(
            f"{base_url}/api/dns-test/run",
            method="OPTIONS",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type, x-soc-request",
            },
        )
        with urlopen(preflight, timeout=3) as response:
            assert response.status == 204
            assert response.headers["Access-Control-Allow-Origin"] == origin
            assert response.headers["Access-Control-Allow-Headers"] == "Content-Type, X-SOC-Request"

        request = Request(
            f"{base_url}/api/dns-test/run",
            data=json.dumps({
                "org_id": "org-a",
                "domain": "example.com",
                "record_type": "A",
            }).encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-SOC-Request": "1",
                "Origin": origin,
            },
        )
        with urlopen(request, timeout=3) as response:
            result = json.loads(response.read())

        assert result["lookup"]["records"] == ["203.0.113.8"]
        assert result["event"]["label"] == "SYNTHETIC TEST — NOT SCORED BY ML"
        assert result["event"]["source"] == "DNS Test Lab"

        list_request = Request(
            f"{base_url}/api/dns-test/events?org_id=org-a&limit=5",
            headers={"Origin": origin},
        )
        with urlopen(list_request, timeout=3) as response:
            listed = json.loads(response.read())

        assert listed["records"] == [result["event"]]
        assert result["event"]["organization_id"] == "org-a"
        assert listed["source"] == "synthetic-test-events"
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()


def test_dns_test_http_rejects_non_local_website_origin(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "current_store", lambda: server.Store(tmp_path))
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    request = Request(
        f"http://127.0.0.1:{httpd.server_address[1]}/api/dns-test/run",
        data=json.dumps({"domain": "example.com", "record_type": "A"}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Origin": "https://attacker.example"},
    )
    try:
        with pytest.raises(HTTPError) as response:
            urlopen(request, timeout=3)
        assert response.value.code == 403
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()


def test_dns_test_http_does_not_run_while_capture_is_suspended(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "current_store", lambda: server.Store(tmp_path))
    monkeypatch.setattr(
        server,
        "_capture_access_state",
        lambda organization_id=None: {
            "linked": True,
            "allowed": False,
            "read_only": True,
            "organization_id": "org-a",
            "status": "suspended",
            "message": "Monitoring is suspended.",
        },
    )
    lookup_calls = []
    monkeypatch.setattr(
        server,
        "perform_dns_test_lookup",
        lambda *args: lookup_calls.append(args),
    )
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    request = Request(
        f"http://127.0.0.1:{httpd.server_address[1]}/api/dns-test/run",
        data=json.dumps({
            "org_id": "org-a",
            "domain": "example.com",
            "record_type": "A",
        }).encode(),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-SOC-Request": "1",
            "Origin": "http://127.0.0.1:5188",
        },
    )
    try:
        with pytest.raises(HTTPError) as response:
            urlopen(request, timeout=3)
        assert response.value.code == 403
        assert lookup_calls == []
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()
