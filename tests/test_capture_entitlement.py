import threading
import json
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

import pytest

from dashboard import server


def firestore_string(value):
    return {"stringValue": value}


def firestore_boolean(value):
    return {"booleanValue": value}


def firestore_timestamp(value):
    return {"timestampValue": value.isoformat().replace("+00:00", "Z")}


def make_documents(expires_at, suspended=False, key_status="active"):
    subscription_id = "sub-a"
    key_id = "key-a"
    return {
        "organizations": {
            "fields": {
                "domain": firestore_string("acme.example"),
                "domainStatus": firestore_string("verified_demo"),
                "monitoringSuspended": firestore_boolean(suspended),
            },
        },
        "activation_keys": {
            "name": f"projects/demo/databases/(default)/documents/activation_keys/{key_id}",
            "fields": {
                "orgId": firestore_string("org-a"),
                "subscriptionId": firestore_string(subscription_id),
                "key": firestore_string("DEMO-ABCD-EF12-3456"),
                "status": firestore_string(key_status),
            },
        },
        "subscriptions": {
            "fields": {
                "orgId": firestore_string("org-a"),
                "planName": firestore_string("Pro"),
                "status": firestore_string("Active"),
                "expiryDate": firestore_timestamp(expires_at),
            },
        },
    }


def test_register_capture_validates_entitlement_and_persists_no_raw_key(monkeypatch, tmp_path):
    documents = make_documents(datetime.now(timezone.utc) + timedelta(days=14))
    store = server.Store(tmp_path)
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(
        server,
        "_firestore_collection_documents",
        lambda collection: [documents["activation_keys"]],
    )
    monkeypatch.setattr(
        server,
        "_firestore_get_document",
        lambda collection, document_id: documents[collection],
    )

    access = server._register_capture("org-a", "DEMO-ABCD-EF12-3456")

    assert access["allowed"] is True
    binding = store.capture_binding()
    assert binding["organization_id"] == "org-a"
    assert binding["key_document_id"] == "key-a"
    assert "key" not in binding
    assert "DEMO-ABCD-EF12-3456" not in str(binding)
    assert store.audit(limit=1)[0]["action"] == "LOCAL_CAPTURE_LINKED"


def test_workspace_id_validation_accepts_seeded_and_bootstrapped_ids():
    assert server._valid_workspace_id("dnsguard-demo-organization")
    assert server._valid_workspace_id("org-H5dDBkWkL1oPQD7afUtUhhxyUNBt")
    assert not server._valid_workspace_id("../outside")


def test_register_capture_rejects_revoked_or_other_workspace_key(monkeypatch, tmp_path):
    documents = make_documents(datetime.now(timezone.utc) + timedelta(days=14), key_status="revoked")
    store = server.Store(tmp_path)
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(
        server,
        "_firestore_collection_documents",
        lambda collection: [documents["activation_keys"]],
    )

    with pytest.raises(PermissionError, match="invalid, revoked"):
        server._register_capture("org-a", "DEMO-ABCD-EF12-3456")
    assert store.capture_binding() == {}


@pytest.mark.parametrize(
    ("status", "cancel_at_period_end", "expiry_offset_days", "expected"),
    [
        ("Active", False, 4, True),
        ("Trialing", False, 14, True),
        ("Past due", False, 3, True),
        ("Cancelled", True, 4, True),
        ("Cancelled", False, 4, False),
        ("Active", False, -1, False),
        ("Past due", False, -8, False),
    ],
)
def test_subscription_entitlement_expiry_and_grace(
    status, cancel_at_period_end, expiry_offset_days, expected
):
    now = datetime.now(timezone.utc)
    fields = {
        "status": firestore_string(status),
        "cancelAtPeriodEnd": firestore_boolean(cancel_at_period_end),
        "expiryDate": firestore_timestamp(now + timedelta(days=expiry_offset_days)),
    }

    allowed, _, _ = server._subscription_access(fields, now)

    assert allowed is expected


def test_suspension_keeps_capture_link_read_only(monkeypatch, tmp_path):
    documents = make_documents(
        datetime.now(timezone.utc) + timedelta(days=14),
        suspended=True,
    )
    store = server.Store(tmp_path)
    store.set_capture_binding({
        "organization_id": "org-a",
        "key_document_id": "key-a",
        "subscription_id": "sub-a",
    })
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(
        server,
        "_firestore_get_document",
        lambda collection, document_id: documents[collection],
    )

    access = server._capture_access_state("org-a")

    assert access["linked"] is True
    assert access["allowed"] is False
    assert access["read_only"] is True
    assert access["status"] == "suspended"


def test_capture_binding_cannot_be_reassigned_without_unlink(monkeypatch, tmp_path):
    documents = make_documents(datetime.now(timezone.utc) + timedelta(days=14))
    store = server.Store(tmp_path)
    store.set_capture_binding({
        "organization_id": "org-other",
        "key_document_id": "old-key",
        "subscription_id": "old-sub",
    })
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(
        server,
        "_firestore_collection_documents",
        lambda collection: [documents["activation_keys"]],
    )

    with pytest.raises(RuntimeError, match="already linked"):
        server._register_capture("org-a", "DEMO-ABCD-EF12-3456")


def test_pipeline_does_not_read_logs_without_active_capture(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "CAPTURE_STOP_REQUEST", threading.Event())
    monkeypatch.setattr(server.STATE, "mode", "live")
    monkeypatch.setattr(server.STATE, "status", "idle")
    monkeypatch.setattr(server.STATE, "watch_dir", str(tmp_path))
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
    monkeypatch.setattr(
        server,
        "sync_logs",
        lambda _: pytest.fail("the pipeline must not copy logs when access is suspended"),
    )

    assert server.run_pipeline(2.0, None) is True
    assert server.STATE.status == "idle"
    assert server.STATE.capture_access["status"] == "suspended"


def test_admin_suspension_route_audits_and_resumes_capture(monkeypatch, tmp_path):
    store = server.Store(tmp_path)
    store.set_capture_binding({
        "organization_id": "org-a",
        "key_document_id": "key-a",
        "subscription_id": "sub-a",
    })
    stop_request = threading.Event()
    run_requests = threading.Event()
    suspended_state = {"value": False}
    monkeypatch.setattr(server, "STORE", store)
    monkeypatch.setattr(server, "CAPTURE_STOP_REQUEST", stop_request)
    monkeypatch.setattr(server, "RUN_REQUESTS", run_requests)
    monkeypatch.setattr(
        server,
        "_firestore_get_document",
        lambda collection, document_id: {"fields": {}} if collection == "organizations" else None,
    )
    monkeypatch.setattr(
        server,
        "_firestore_patch_document",
        lambda collection, document_id, fields: suspended_state.update(
            value=fields["monitoringSuspended"]["booleanValue"]
        ),
    )
    monkeypatch.setattr(
        server,
        "_capture_access_state",
        lambda organization_id=None: {
            "linked": True,
            "allowed": not suspended_state["value"],
            "read_only": suspended_state["value"],
            "organization_id": organization_id,
            "status": "suspended" if suspended_state["value"] else "active",
            "message": "Monitoring suspended." if suspended_state["value"] else "Subscription is active.",
        },
    )
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        for suspended in (True, False):
            request = Request(
                f"{base_url}/api/customer-workspaces/org-a/suspension",
                data=json.dumps({"suspended": suspended}).encode(),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-SOC-Request": "1",
                    "Origin": base_url,
                },
            )
            with urlopen(request, timeout=3) as response:
                result = json.loads(response.read())
            assert result["suspended"] is suspended
            assert stop_request.is_set() is suspended
            assert run_requests.is_set() is (not suspended)

        assert [row["action"] for row in store.audit(limit=2)] == [
            "CUSTOMER_MONITORING_RESUMED",
            "CUSTOMER_MONITORING_SUSPENDED",
        ]
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()


def test_customer_state_is_scoped_and_suspended_results_remain_read_only(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "STORE", server.Store(tmp_path))

    def access_for(organization_id=None):
        linked = organization_id == "org-a"
        return {
            "linked": linked,
            "allowed": False,
            "read_only": True,
            "organization_id": "org-a" if linked else None,
            "status": "suspended" if linked else "unlinked",
            "message": "Monitoring suspended." if linked else "Workspace is not linked.",
        }

    monkeypatch.setattr(server, "_capture_access_state", access_for)
    monkeypatch.setattr(
        server,
        "build_state",
        lambda: {"feed": [{"id": "retained-alert"}], "totals": {"queries": 8}},
    )
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    origin = "http://127.0.0.1:5188"
    try:
        linked_request = Request(
            f"{base_url}/api/customer-state?org_id=org-a",
            headers={"Origin": origin},
        )
        with urlopen(linked_request, timeout=3) as response:
            linked_result = json.loads(response.read())
        assert linked_result["read_only"] is True
        assert linked_result["state"]["feed"][0]["id"] == "retained-alert"

        unlinked_request = Request(
            f"{base_url}/api/customer-state?org_id=org-b",
            headers={"Origin": origin},
        )
        with urlopen(unlinked_request, timeout=3) as response:
            unlinked_result = json.loads(response.read())
        assert unlinked_result["state"] is None
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()


def test_capture_registration_route_starts_an_entitled_local_run(monkeypatch, tmp_path):
    stop_request = threading.Event()
    run_requests = threading.Event()
    monkeypatch.setattr(server, "STORE", server.Store(tmp_path))
    monkeypatch.setattr(server, "CAPTURE_STOP_REQUEST", stop_request)
    monkeypatch.setattr(server, "RUN_REQUESTS", run_requests)
    access = {
        "linked": True,
        "allowed": True,
        "read_only": False,
        "organization_id": "org-a",
        "status": "active",
        "message": "Subscription is active.",
    }
    monkeypatch.setattr(server, "_register_capture", lambda org_id, key: access)
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    request = Request(
        f"http://127.0.0.1:{httpd.server_address[1]}/api/capture/register",
        data=json.dumps({
            "org_id": "org-a",
            "key": "DEMO-ABCD-EF12-3456",
        }).encode(),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-SOC-Request": "1",
            "Origin": "http://127.0.0.1:5188",
        },
    )
    try:
        with urlopen(request, timeout=3) as response:
            result = json.loads(response.read())
        assert result["access"]["allowed"] is True
        assert stop_request.is_set() is False
        assert run_requests.is_set() is True
    finally:
        httpd.shutdown()
        thread.join(timeout=3)
        httpd.server_close()
