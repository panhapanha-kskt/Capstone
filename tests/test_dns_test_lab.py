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


def dns_reply(query, answers, rcode=0, truncated=False):
    """A DNS response to query. answers: [(type number, rdata bytes)], each named by a pointer to the question."""
    flags = bytes([0x81 | (0x02 if truncated else 0), 0x80 | rcode])
    body = b"".join(
        b"\xc0\x0c" + rtype.to_bytes(2, "big") + b"\x00\x01" + (300).to_bytes(4, "big")
        + len(rdata).to_bytes(2, "big") + rdata
        for rtype, rdata in answers
    )
    return query[:2] + flags + b"\x00\x01" + len(answers).to_bytes(2, "big") + b"\x00" * 4 + query[12:] + body


@pytest.mark.parametrize(
    ("record_type", "type_number", "rdata", "expected"),
    [
        ("A", 1, bytes([203, 0, 113, 8]), "203.0.113.8"),
        ("AAAA", 28, bytes.fromhex("20010db8000000000000000000000008"), "2001:db8::8"),
        ("CNAME", 5, b"\x03www\xc0\x0c", "www.example.com"),
        ("NS", 2, b"\x03ns1\xc0\x0c", "ns1.example.com"),
        ("MX", 15, b"\x00\x0a\x04mail\xc0\x0c", "10 mail.example.com"),
        ("TXT", 16, b"\x05v=spf\x05 -all", '"v=spf -all"'),
        ("SOA", 6, b"\x03ns1\xc0\x0c\x05admin\xc0\x0c" + b"".join(n.to_bytes(4, "big") for n in (7, 1, 2, 3, 4)),
         "ns1.example.com admin.example.com 7 1 2 3 4"),
        ("SRV", 33, b"\x00\x05\x00\x00\x03\xe1\x04imap\xc0\x0c", "5 0 993 imap.example.com"),
        ("CAA", 257, b"\x00\x05issuepki.goog", '0 issue "pki.goog"'),
    ],
)
def test_query_dns_server_asks_for_the_record_type_and_reads_the_answer(record_type, type_number, rdata, expected):
    sent = {}

    def exchange(query, address):
        sent["query"], sent["address"] = query, address
        return dns_reply(query, [(type_number, rdata)])

    rcode, records = server.query_dns_server("example.com", record_type, ("127.0.0.1", 5353), exchange)

    assert (rcode, records) == (0, [expected])
    assert sent["address"] == ("127.0.0.1", 5353)
    assert sent["query"][12:] == b"\x07example\x03com\x00" + type_number.to_bytes(2, "big") + b"\x00\x01"
    assert sent["query"][2] & 0x01                                  # recursion desired


def test_query_dns_server_labels_cname_chain_and_rejects_bad_replies():
    chain = lambda query, address: dns_reply(query, [(5, b"\x03cdn\xc0\x0c"), (1, bytes([198, 51, 100, 7]))])
    assert server.query_dns_server("example.com", "A", ("127.0.0.1", 5353), chain) == (
        0, ["CNAME cdn.example.com", "198.51.100.7"])
    for bad in (lambda q, a: b"\x00\x00" + dns_reply(q, [])[2:],      # someone else's reply id
                lambda q, a: dns_reply(q, [(1, b"\x01")])[:-3],        # cut short
                lambda q, a: b""):
        with pytest.raises(OSError):
            server.query_dns_server("example.com", "A", ("127.0.0.1", 5353), bad)


def test_perform_dns_test_lookup_reports_each_outcome(monkeypatch):
    monkeypatch.setenv("SOC_DNS_TEST_RESOLVER", "127.0.0.1:5353")
    lookup = lambda query: server.perform_dns_test_lookup("example.com", "MX", query)

    found = lookup(lambda domain, record_type, address: (0, ["10 mail.example.com"]))
    assert (found["status"], found["records"], found["message"]) == ("resolved", ["10 mail.example.com"], None)
    assert found["resolver"] == "Technitium DNS (127.0.0.1:5353)"
    assert lookup(lambda *args: (0, []))["status"] == "no_records"
    assert lookup(lambda *args: (3, []))["status"] == "not_found"
    refused = lookup(lambda *args: (5, []))
    assert refused["status"] == "resolver_error" and "Refused" in refused["message"]

    def down(*args):
        raise ConnectionRefusedError("refused")
    offline = lookup(down)
    assert offline["status"] == "resolver_error" and "Technitium" in offline["message"]
    with pytest.raises(ValueError):
        server.perform_dns_test_lookup("example.com", "ANY")


def test_dns_test_resolver_address_comes_from_the_environment(monkeypatch):
    monkeypatch.delenv("SOC_DNS_TEST_RESOLVER", raising=False)
    assert server.dns_test_resolver_address() == ("127.0.0.1", 5353)
    monkeypatch.setenv("SOC_DNS_TEST_RESOLVER", "10.0.0.5:53")
    assert server.dns_test_resolver_address() == ("10.0.0.5", 53)
    monkeypatch.setenv("SOC_DNS_TEST_RESOLVER", "technitium")
    with pytest.raises(ValueError):
        server.dns_test_resolver_address()


def test_normalize_dns_test_domain_accepts_service_labels():
    assert server.normalize_dns_test_domain("_dmarc.Example.com") == "_dmarc.example.com"
    assert server.normalize_dns_test_domain("_imaps._tcp.example.com") == "_imaps._tcp.example.com"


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
        assert result["event"]["label"] == "DNS TEST LAB — SENT THROUGH TECHNITIUM"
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
