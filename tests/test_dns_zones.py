"""DNS Test Lab → Technitium zone automation (dashboard/technitium_zones.py + /api/dns-zone*)."""
import json
import threading
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import Request, urlopen

import pytest

from dashboard import server
tz = server.technitium_zones  # the same module object the server uses

TOKEN = "test-token-123"



class FakeTechnitium:
    """An in-memory Technitium HTTP API (only the endpoints the SOC uses)."""

    def __init__(self):
        self.calls = []
        self.lock = threading.Lock()
        self.settings = dict(tz.LOGGING_SETTINGS, loggingType="File", logQueries=False, otherSetting=1)
        self.zones = {
            "cadt.edu.kh": [
                {"name": "cadt.edu.kh", "type": "SOA", "ttl": 900, "rData": {"primaryNameServer": "ns"}},
                {"name": "cadt.edu.kh", "type": "NS", "ttl": 3600, "rData": {"nameServer": "4feb86d05301"}},
                {"name": "cadt.edu.kh", "type": "A", "ttl": 3600, "rData": {"ipAddress": "10.10.0.5"}},
                {"name": "www.cadt.edu.kh", "type": "CNAME", "ttl": 3600, "rData": {"cname": "cadt.edu.kh"}},
                {"name": "cadt.edu.kh", "type": "MX", "ttl": 3600,
                 "rData": {"preference": 10, "exchange": "mail.cadt.edu.kh"}},
                {"name": "cadt.edu.kh", "type": "TXT", "ttl": 3600,
                 "rData": {"text": "v=spf1 include:cadt.edu.kh -all"}},
                {"name": "lms.cadt.edu.kh", "type": "A", "ttl": 300, "rData": {"ipAddress": "10.10.0.9"}},
                {"name": "old.cadt.edu.kh", "type": "A", "ttl": 300, "rData": {"ipAddress": "10.10.0.1"},
                 "disabled": True},
            ],
            "other.example": [],
        }

    def __call__(self, url, body):
        endpoint = url.split("/api/", 1)[1]
        params = {k: v[0] for k, v in parse_qs(body.decode(), keep_blank_values=True).items()}
        with self.lock:
            self.calls.append((endpoint, params))
        if params.pop("token", None) != TOKEN:
            return self._reply({"status": "invalid-token", "errorMessage": "Invalid token"})
        try:
            with self.lock:
                response = self._handle(endpoint, params)
        except KeyError as exc:
            return self._reply({"status": "error", "errorMessage": f"No such zone: {exc}"})
        except ValueError as exc:
            return self._reply({"status": "error", "errorMessage": str(exc)})
        return self._reply({"status": "ok", "response": response})

    @staticmethod
    def _reply(payload):
        return 200, json.dumps(payload).encode()

    def _handle(self, endpoint, p):
        if endpoint == "settings/get":
            return dict(self.settings)
        if endpoint == "settings/set":
            for key, value in p.items():
                self.settings[key] = {"true": True, "false": False}.get(value, value)
            return dict(self.settings)
        if endpoint == "zones/list":
            return {"zones": [{"name": name, "type": "Primary"} for name in self.zones]}
        if endpoint == "zones/create":
            if p["zone"] in self.zones:
                raise ValueError("Zone already exists")
            self.zones[p["zone"]] = [
                {"name": p["zone"], "type": "SOA", "ttl": 900, "rData": {"primaryNameServer": "ns"}},
                {"name": p["zone"], "type": "NS", "ttl": 3600, "rData": {"nameServer": "4feb86d05301"}},
            ]
            return {"domain": p["zone"]}
        if endpoint == "zones/delete":
            del self.zones[p["zone"]]
            return {}
        records = self.zones[p["zone"]]
        if endpoint == "zones/records/get":
            return {"records": records}
        spec = tz.RECORD_SPECS[p["type"]]
        params = {param: p[param] for param, _key, _label, _kind in spec}

        def same(record):
            return (record["name"] == p["domain"] and record["type"] == p["type"]
                    and tz.rdata_params(record["type"], record["rData"]) == params)

        if endpoint == "zones/records/add":
            if any(same(record) for record in records):
                raise ValueError("record already exists")
            rdata = {key: params[param] for param, key, _label, _kind in spec}
            if "svcParams" in rdata:  # Technitium returns these as an object
                items = rdata["svcParams"].split("|") if rdata["svcParams"] else []
                rdata["svcParams"] = dict(zip(items[::2], items[1::2]))
            records.append({"name": p["domain"], "type": p["type"], "ttl": int(p["ttl"]), "rData": rdata})
            return {}
        if endpoint == "zones/records/delete":
            before = len(records)
            records[:] = [r for r in records if not same(r)]
            if len(records) == before:
                raise ValueError("record not found")
            return {}
        raise AssertionError(endpoint)


@pytest.fixture
def fake(monkeypatch):
    technitium = FakeTechnitium()
    monkeypatch.setenv("TECHNITIUM_API_KEY", TOKEN)
    monkeypatch.delenv("SOC_DNS_TEMPLATE_ZONE", raising=False)
    monkeypatch.delenv("SOC_TECHNITIUM_API_URL", raising=False)
    monkeypatch.setattr(tz, "_transport", technitium)
    return technitium


def test_create_zone_copies_the_template_zone_with_the_domain_rewritten(fake):
    result = tz.create_zone("mycompany.com")

    assert result["template"] == "cadt.edu.kh"
    records = {(r["name"], r["type"], r["value"]) for r in tz.zone_records("mycompany.com")}
    assert ("mycompany.com", "A", "10.10.0.5") in records
    assert ("www.mycompany.com", "CNAME", "mycompany.com") in records
    assert ("mycompany.com", "MX", "10 mail.mycompany.com") in records
    assert ("mycompany.com", "TXT", '"v=spf1 include:mycompany.com -all"') in records
    assert ("lms.mycompany.com", "A", "10.10.0.9") in records
    assert not any(name.startswith("old.") for name, _, _ in records)  # disabled records are not copied
    assert sum(1 for r in tz.zone_records("mycompany.com") if r["type"] == "SOA") == 1
    assert result["skipped"] == 1  # the NS Technitium already created
    assert ("zones/create", {"zone": "mycompany.com", "type": "Primary"}) in fake.calls


def test_create_zone_uses_default_records_when_the_template_is_missing(fake, monkeypatch):
    monkeypatch.setenv("SOC_DNS_TEMPLATE_ZONE", "missing.example")
    result = tz.create_zone("shop.example.org")

    assert result["template"] is None
    records = {(r["name"], r["type"], r["value"]) for r in tz.zone_records("shop.example.org")}
    assert ("shop.example.org", "A", "192.0.2.10") in records
    assert ("www.shop.example.org", "CNAME", "shop.example.org") in records
    assert ("shop.example.org", "MX", "10 mail.shop.example.org") in records


def test_missing_or_rejected_token_and_unreachable_server_give_clear_errors(monkeypatch, tmp_path):
    monkeypatch.delenv("TECHNITIUM_API_KEY", raising=False)
    monkeypatch.setattr(tz, "ROOT", tmp_path)
    with pytest.raises(tz.TechnitiumError, match="TECHNITIUM_API_KEY") as error:
        tz.list_zone_names()
    assert error.value.status == 503

    (tmp_path / ".env").write_text("OTHER=1\nTECHNITIUM_API_KEY='wrong'\n")
    assert tz.api_token() == "wrong"
    monkeypatch.setattr(tz, "_transport", FakeTechnitium())
    with pytest.raises(tz.TechnitiumError, match="rejected"):
        tz.list_zone_names()

    def down(url, body):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(tz, "_transport", down)
    with pytest.raises(tz.TechnitiumError, match="could not be reached"):
        tz.list_zone_names()

    def http_error(url, body):
        return 500, b""

    monkeypatch.setattr(tz, "_transport", http_error)
    with pytest.raises(tz.TechnitiumError, match="HTTP 500"):
        tz.list_zone_names()


@pytest.mark.parametrize(("name", "expected"), [
    ("@", "mycompany.com"), ("", "mycompany.com"), ("www", "www.mycompany.com"),
    ("_dmarc", "_dmarc.mycompany.com"), ("*", "*.mycompany.com"), ("API.Mycompany.com.", "api.mycompany.com"),
    ("_sip._tcp", "_sip._tcp.mycompany.com"),
])
def test_record_name_accepts_relative_and_full_names(name, expected):
    assert tz.record_name(name, "mycompany.com") == expected


@pytest.mark.parametrize("name", ["bad name", "a..b", "-x", "www.*", "x" * 300, None])
def test_record_name_rejects_bad_names(name):
    with pytest.raises(ValueError):
        tz.record_name(name, "mycompany.com")


@pytest.mark.parametrize(("record_type", "fields", "expected"), [
    ("A", {"value": "203.0.113.7"}, {"ipAddress": "203.0.113.7"}),
    ("AAAA", {"value": "2001:db8::7"}, {"ipAddress": "2001:db8::7"}),
    ("CNAME", {"value": "www"}, {"cname": "www.z.com"}),
    ("CNAME", {"value": "cdn.example.net."}, {"cname": "cdn.example.net"}),
    ("NS", {"value": "ns1.z.com"}, {"nameServer": "ns1.z.com"}),
    ("MX", {"value": "mail", "priority": "5"}, {"preference": "5", "exchange": "mail.z.com"}),
    ("TXT", {"value": "v=DMARC1; p=none"}, {"text": "v=DMARC1; p=none"}),
    ("SRV", {"value": "sip", "priority": 1, "weight": 2, "port": 5060},
     {"priority": "1", "weight": "2", "port": "5060", "target": "sip.z.com"}),
    ("CAA", {"value": "letsencrypt.org"}, {"flags": "0", "tag": "issue", "value": "letsencrypt.org"}),
])
def test_record_params_build_technitium_parameters(record_type, fields, expected):
    assert tz.record_params(record_type, fields, "z.com") == expected


@pytest.mark.parametrize(("record_type", "fields"), [
    ("A", {"value": "2001:db8::1"}), ("AAAA", {"value": "1.2.3.4"}), ("A", {"value": "x"}),
    ("MX", {"value": "mail", "priority": "70000"}), ("SRV", {"value": "sip"}),
    ("TXT", {"value": ""}), ("TXT", {"value": "a\nb"}), ("CAA", {"value": "x", "tag": "bad"}),
    ("CNAME", {"value": "bad host!"}), ("PTR", {"value": "x"}), ("SOA", {"value": "x"}),
])
def test_record_params_reject_bad_input(record_type, fields):
    with pytest.raises(ValueError):
        tz.record_params(record_type, fields, "z.com")


# ── HTTP routes ─────────────────────────────────────────────────

ORIGIN = "http://127.0.0.1:5173"


@pytest.fixture
def soc(monkeypatch, tmp_path, fake):
    store = server.Store(tmp_path)
    domains = {"org-a": "mycompany.com", "org-b": "other.example"}
    allowed = {"org-a": True, "org-b": True}
    lookups = []
    monkeypatch.setattr(server, "current_store", lambda: store)
    monkeypatch.setattr(server, "_capture_access_state", lambda organization_id=None: {
        "allowed": allowed.get(organization_id, False), "linked": True,
        "message": "An active subscription is required.", "status": "active"})
    monkeypatch.setattr(server, "_workspace_domain", lambda organization_id: domains.get(organization_id, ""))

    def lookup(domain, record_type):
        lookups.append((domain, record_type))
        return {"domain": domain, "record_type": record_type, "status": "resolved",
                "records": ["203.0.113.7"], "latency_ms": 1.0, "message": None, "resolver": "Technitium DNS"}

    monkeypatch.setattr(server, "perform_dns_test_lookup", lookup)
    monkeypatch.setattr(server, "_wait_for_soc_receipt", lambda name: {"received": True, "ms": 1})
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(path, body=None, origin=ORIGIN):
        headers = {"Origin": origin} if origin else {}
        if body is not None:
            headers.update({"Content-Type": "application/json", "X-SOC-Request": "1"})
        request = Request(base + path, data=None if body is None else json.dumps(body).encode(),
                          method="GET" if body is None else "POST", headers=headers)
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    yield {"call": call, "store": store, "domains": domains, "allowed": allowed, "lookups": lookups,
           "fake": fake}
    httpd.shutdown()
    thread.join(timeout=3)
    httpd.server_close()


def test_zone_lifecycle_through_the_website_routes(soc):
    call = soc["call"]
    status, state = call("/api/dns-zone?org_id=org-a")
    assert status == 200 and state["zone"] is None and state["configured"] and state["domain"] == "mycompany.com"

    status, created = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "MyCompany.com."})
    assert status == 200, created
    assert created["zone"]["name"] == "mycompany.com" and created["zone"]["template"] == "cadt.edu.kh"
    assert any(r["name"] == "www.mycompany.com" for r in created["records"])
    assert soc["store"].dns_zones()["mycompany.com"]["organization_id"] == "org-a"

    status, added = call("/api/dns-zone/record", {"org_id": "org-a", "action": "add", "type": "A",
                                                  "name": "api", "value": "203.0.113.7", "ttl": 300})
    assert status == 200, added
    assert added["added"] == {"name": "api.mycompany.com", "type": "A"}
    assert added["lookup"]["status"] == "resolved"
    assert soc["lookups"] == [("api.mycompany.com", "A")]
    assert soc["store"].dns_test_events()[0]["domain"] == "api.mycompany.com"
    record = next(r for r in added["records"] if r["name"] == "api.mycompany.com")
    assert record["ttl"] == 300 and record["editable"]

    status, deleted = call("/api/dns-zone/record", {"org_id": "org-a", "action": "delete", "type": "A",
                                                    "name": record["name"], "rdata": record["rdata"]})
    assert status == 200, deleted
    assert not any(r["name"] == "api.mycompany.com" for r in deleted["records"])

    status, removed = call("/api/dns-zone/delete", {"org_id": "org-a"})
    assert status == 200 and removed["zone"] is None
    assert "mycompany.com" not in soc["fake"].zones and soc["store"].dns_zones() == {}


def test_zone_create_is_refused_for_other_domains_and_taken_zones(soc):
    call = soc["call"]
    status, body = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "google.com"})
    assert status == 409 and "workspace domain" in body["error"]

    soc["domains"]["org-a"] = "cadt.edu.kh"
    status, body = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "cadt.edu.kh"})
    assert status == 409 and "already in use" in body["error"]

    # A zone that already exists in Technitium but wasn't created by DNSGuard.
    status, body = call("/api/dns-zone/create", {"org_id": "org-b", "domain": "other.example"})
    assert status == 409 and "already in use" in body["error"]

    soc["domains"]["org-a"] = "mycompany.com"
    assert call("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})[0] == 200
    status, body = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})
    assert status == 409 and "already hosted" in body["error"]

    soc["domains"]["org-b"] = "mycompany.com"
    status, body = call("/api/dns-zone/create", {"org_id": "org-b", "domain": "mycompany.com"})
    assert status == 409 and "already in use" in body["error"]

    # org-b can't change or delete org-a's zone: it has no zone of its own.
    status, body = call("/api/dns-zone/delete", {"org_id": "org-b"})
    assert status == 404
    assert "mycompany.com" in soc["fake"].zones


def test_zone_routes_need_a_subscription_valid_input_and_the_local_website(soc):
    call = soc["call"]
    soc["allowed"]["org-a"] = False
    status, body = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})
    assert status == 403 and "subscription" in body["error"]
    soc["allowed"]["org-a"] = True

    assert call("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})[0] == 200
    for bad in (
        {"action": "add", "type": "A", "name": "x", "value": "not-an-ip"},
        {"action": "add", "type": "SOA", "name": "@", "value": "x"},
        {"action": "add", "type": "A", "name": "bad name", "value": "1.2.3.4"},
        {"action": "rename", "type": "A", "name": "x", "value": "1.2.3.4"},
        {"action": "delete", "type": "A", "name": "x", "rdata": {"other": "1"}},
    ):
        status, body = call("/api/dns-zone/record", {"org_id": "org-a", **bad})
        assert status == 400, (bad, body)

    status, _ = call("/api/dns-zone/create", {"org_id": "org-a", "domain": "x.com"}, origin="http://evil.test")
    assert status == 403
    assert call("/api/dns-zone/record", {"action": "add"})[0] == 400  # no org_id


def test_zone_routes_report_technitium_problems(soc, monkeypatch):
    monkeypatch.delenv("TECHNITIUM_API_KEY")
    monkeypatch.setattr(tz, "ROOT", server.Path("/nonexistent"))
    status, body = soc["call"]("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})
    assert status == 503 and "TECHNITIUM_API_KEY" in body["error"]
    status, state = soc["call"]("/api/dns-zone?org_id=org-a")
    assert status == 200 and state["configured"] is False


def test_transport_reuses_one_connection_and_reconnects_after_a_close(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    connections = []

    class Api(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            connections.append(self.client_address)

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"status": "ok", "response": {"zones": []}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            if self.path.endswith("close"):
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("TECHNITIUM_API_KEY", TOKEN)
    monkeypatch.setenv("SOC_TECHNITIUM_API_URL", f"http://127.0.0.1:{httpd.server_address[1]}")
    tz._local.connection = None
    try:
        for _ in range(5):
            assert tz.list_zone_names() == set()
        assert len(connections) == 1  # five API calls, one TCP connection
        tz.call("zones/close")        # the server closes this connection...
        assert tz.list_zone_names() == set()  # ...and the next call reconnects by itself
        assert len(connections) == 2
    finally:
        if tz._local.connection is not None:
            tz._local.connection.close()
        tz._local.connection = None
        httpd.shutdown()
        httpd.server_close()


def test_soa_is_shown_as_a_zone_file_line():
    rdata = {"primaryNameServer": "ns", "responsiblePerson": "hostadmin@z.com", "serial": 3, "refresh": 900,
             "retry": 300, "expire": 604800, "minimum": 900, "refreshString": "15m"}
    assert tz.display_value("SOA", rdata) == "ns hostadmin@z.com 3 900 300 604800 900"


# ── interval sync ───────────────────────────────────────────────

@pytest.fixture
def sync_env(monkeypatch, tmp_path, fake):
    store = server.Store(tmp_path)
    orgs = {"org-a": "mycompany.com", "org-b": "", "org-c": "shop.example", "org-d": "cadt.edu.kh"}
    allowed = {"org-a": True, "org-b": True, "org-c": False, "org-d": True}
    monkeypatch.setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:8080")
    monkeypatch.setattr(server, "current_store", lambda: store)
    monkeypatch.setattr(server, "_firestore_collection_documents", lambda collection: [
        {"name": f"projects/p/databases/(default)/documents/organizations/{org}"} for org in orgs])
    monkeypatch.setattr(server, "_workspace_domain", lambda org: orgs.get(org, ""))
    monkeypatch.setattr(server, "_capture_access_state",
                        lambda organization_id=None: {"allowed": allowed.get(organization_id, False)})
    return {"store": store, "orgs": orgs, "allowed": allowed, "fake": fake}


def test_sync_hosts_subscribed_workspace_domains_automatically(sync_env):
    created = server.dns_zone_sync_once()

    # org-a: subscribed with a domain → hosted. org-b: no domain. org-c: no subscription.
    # org-d: the template zone can't be taken.
    assert created == ["mycompany.com"]
    assert "mycompany.com" in sync_env["fake"].zones
    assert sync_env["store"].dns_zones()["mycompany.com"]["organization_id"] == "org-a"

    assert server.dns_zone_sync_once() == []  # nothing left to do

    sync_env["allowed"]["org-c"] = True  # org-c subscribes → hosted on the next run
    assert server.dns_zone_sync_once() == ["shop.example"]


def test_sync_recreates_a_zone_that_went_missing_from_technitium(sync_env):
    server.dns_zone_sync_once()
    del sync_env["fake"].zones["mycompany.com"]  # e.g. Technitium was reset

    assert server.dns_zone_sync_once() == ["mycompany.com"]
    assert "mycompany.com" in sync_env["fake"].zones
    assert list(sync_env["store"].dns_zones()) == ["mycompany.com"]


def test_sync_does_nothing_without_a_token(sync_env, monkeypatch):
    monkeypatch.delenv("TECHNITIUM_API_KEY")
    monkeypatch.setattr(tz, "ROOT", server.Path("/nonexistent"))
    assert server.dns_zone_sync_once() == []
    assert "mycompany.com" not in sync_env["fake"].zones


# ── one-step simulate (website "Input Domain" form) ─────────────

@pytest.mark.parametrize(("name", "zone"), [
    ("panha-company.com", "panha-company.com"), ("www.panha-company.com", "panha-company.com"),
    ("_dmarc.shop.com", "shop.com"), ("lms.cadt.edu.kh", "cadt.edu.kh"), ("a.b.example.co.uk", "example.co.uk"),
    ("api.dev.example.io", "example.io"),
])
def test_zone_for_finds_the_registrable_domain(name, zone):
    assert tz.zone_for(name) == zone


def test_simulate_hosts_the_domain_adds_the_record_and_tests_it(soc, monkeypatch):
    saved = {}

    def claim(org, domain):
        if not soc["domains"].get(org):
            soc["domains"][org] = domain
            saved[org] = domain
        return soc["domains"][org]

    monkeypatch.setattr(server, "_claim_workspace_domain", claim)
    soc["domains"]["org-a"] = ""  # a new workspace: no domain yet
    call = soc["call"]

    status, body = call("/api/dns-zone/simulate", {"org_id": "org-a", "domain": "www.panha-company.com",
                                                   "record_type": "A", "value": "203.0.113.10"})
    assert status == 200, body
    assert saved == {"org-a": "panha-company.com"}           # became the workspace domain
    assert body["hosted"]["template"] == "cadt.edu.kh"       # zone created from the template
    assert body["zone"]["name"] == "panha-company.com"
    assert any(r["name"] == "www.panha-company.com" and r["value"] == "203.0.113.10" for r in body["records"])
    assert body["lookup"]["status"] == "resolved"            # tested through Technitium at once
    assert soc["lookups"] == [("www.panha-company.com", "A")]

    # Next record goes into the same zone; the same record again is fine.
    status, body = call("/api/dns-zone/simulate", {"org_id": "org-a", "domain": "panha-company.com",
                                                   "record_type": "MX", "value": "mail", "priority": 10})
    assert status == 200 and body["hosted"] is None
    assert any(r["type"] == "MX" and r["value"] == "10 mail.panha-company.com" for r in body["records"])
    status, _ = call("/api/dns-zone/simulate", {"org_id": "org-a", "domain": "www.panha-company.com",
                                                "record_type": "A", "value": "203.0.113.10"})
    assert status == 200

    # Names outside the workspace's domain can't be simulated (only looked up).
    status, body = call("/api/dns-zone/simulate", {"org_id": "org-a", "domain": "google.com",
                                                   "record_type": "A", "value": "1.2.3.4"})
    assert status == 409 and "panha-company.com" in body["error"]
    assert "google.com" not in soc["fake"].zones


def test_simulate_rejects_bad_input_and_types_that_cant_be_simulated(soc):
    call = soc["call"]
    for bad in ({"domain": "www.mycompany.com", "record_type": "SOA", "value": "x"},
                {"domain": "www.mycompany.com", "record_type": "A", "value": "not-an-ip"},
                {"domain": "com", "record_type": "A", "value": "1.2.3.4"}):
        status, body = call("/api/dns-zone/simulate", {"org_id": "org-a", **bad})
        assert status == 400, (bad, body)



# ── every record type, logging settings, real-time receipt ──────

@pytest.mark.parametrize(("record_type", "fields", "shown"), [
    ("PTR", {"ptrName": "host"}, "host.z.com"),
    ("DNAME", {"dname": "other.example"}, "other.example"),
    ("ANAME", {"aname": "lb.example.net"}, "lb.example.net"),
    ("URI", {"uriPriority": 10, "uriWeight": 1, "uri": "https://z.com/"}, '10 1 https://z.com/'),
    ("SSHFP", {"sshfpAlgorithm": "ed25519", "sshfpFingerprintType": "SHA256", "sshfpFingerprint": "ab" * 32},
     "Ed25519 SHA256 " + "AB" * 32),
    ("TLSA", {"tlsaCertificateUsage": "DANE-EE", "tlsaSelector": "SPKI", "tlsaMatchingType": "SHA2-256",
              "tlsaCertificateAssociationData": "cd" * 32}, "DANE-EE SPKI SHA2-256 " + "CD" * 32),
    ("NAPTR", {"naptrOrder": 100, "naptrPreference": 10, "naptrFlags": "S", "naptrServices": "SIP+D2U",
               "naptrRegexp": "", "naptrReplacement": "_sip._udp"}, '100 10 S "SIP+D2U" "" _sip._udp.z.com'),
    ("SVCB", {"svcPriority": 1, "svcTargetName": "svc", "svcParams": "alpn=h2 port=443"},
     "1 svc.z.com alpn=h2 port=443"),
    ("HTTPS", {"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn=h2"}, "1 . alpn=h2"),
])
def test_every_record_type_can_be_added_shown_and_deleted(fake, record_type, fields, shown):
    tz.call("zones/create", {"zone": "z.com", "type": "Primary"})
    params = tz.record_params(record_type, {"fields": fields}, "z.com")
    tz.add_record("z.com", "x.z.com", record_type, "60", params)

    record = next(r for r in tz.zone_records("z.com") if r["type"] == record_type)
    assert record["editable"] and record["value"].replace('"', "") == shown.replace('"', "")
    tz.delete_record("z.com", "x.z.com", record_type, record["rdata"])  # rData maps back to API params
    assert not any(r["type"] == record_type for r in tz.zone_records("z.com"))


@pytest.mark.parametrize(("record_type", "fields"), [
    ("SSHFP", {"sshfpAlgorithm": "nope", "sshfpFingerprintType": "SHA256", "sshfpFingerprint": "ab"}),
    ("SSHFP", {"sshfpAlgorithm": "RSA", "sshfpFingerprintType": "SHA256", "sshfpFingerprint": "xyz"}),
    ("URI", {"uriPriority": 1, "uriWeight": 1, "uri": "not a uri"}),
    ("SVCB", {"svcPriority": 1, "svcTargetName": "svc", "svcParams": "alpn"}),
    ("NAPTR", {"naptrOrder": "x", "naptrPreference": 1, "naptrFlags": "S", "naptrServices": "s",
               "naptrReplacement": "r"}),
])
def test_new_record_types_reject_bad_fields(record_type, fields):
    with pytest.raises(ValueError):
        tz.record_params(record_type, {"fields": fields}, "z.com")


def test_record_types_describe_the_form_fields():
    types = tz.record_types()
    assert {"A", "MX", "SRV", "CAA", "PTR", "URI", "SSHFP", "TLSA", "NAPTR", "SVCB", "HTTPS"} <= set(types)
    assert types["MX"][0] == {"param": "preference", "label": "Priority", "kind": "int", "min": 0, "max": 65535}
    assert types["CAA"][1]["choices"] == ["issue", "issuewild", "iodef"]


def test_logging_settings_are_applied_once_and_left_alone_after(fake):
    assert tz.ensure_logging_settings() == ["logQueries", "loggingType"]
    assert fake.settings["loggingType"] == "FileAndConsole" and fake.settings["logQueries"] is True
    assert fake.settings["otherSetting"] == 1  # other settings untouched
    assert tz.ensure_logging_settings() == []
    assert sum(1 for call, _ in fake.calls if call == "settings/set") == 1


def test_creating_a_zone_also_applies_the_logging_settings(soc):
    status, _ = soc["call"]("/api/dns-zone/create", {"org_id": "org-a", "domain": "mycompany.com"})
    assert status == 200
    assert soc["fake"].settings["logQueries"] is True


def test_soc_receipt_finds_the_query_in_todays_log(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "RAW", tmp_path)
    log = tmp_path / f"{server.datetime.now().strftime('%Y-%m-%d')}.log"
    log.write_text("[2026-12-11 04:07:39 Local] [172.18.0.1:1] [UDP] QNAME: www.z.com; QTYPE: A; QCLASS: IN\n")
    assert server._wait_for_soc_receipt("WWW.z.com")["received"] is True
    assert server._wait_for_soc_receipt("other.z.com", timeout_s=0.05) == {"received": False, "ms": None}


def test_simulate_refuses_an_alias_that_points_to_itself(soc):
    status, body = soc["call"]("/api/dns-zone/simulate", {
        "org_id": "org-a", "domain": "www.mycompany.com", "record_type": "CNAME", "fields": {"cname": "www"}})
    assert status == 400 and "point to itself" in body["error"]
