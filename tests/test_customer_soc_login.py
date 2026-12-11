"""Customer sign-in to the SOC: website username + password + access token (dashboard/server.py)."""
from datetime import datetime, timedelta, timezone

import pytest

from dashboard import server

TOKEN = "DNSG-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-0000-1111"
PASSWORD = "CustomerPass!123"


def s(value):
    return {"stringValue": value}


@pytest.fixture
def workspace(monkeypatch):
    """A registered, paying customer 'Ounnha' in org-a; tests break one thing at a time."""
    expiry = (datetime.now(timezone.utc) + timedelta(days=20)).isoformat().replace("+00:00", "Z")
    docs = {
        ("usernames", "ounnha"): {"uid": s("uid-1")},
        ("users", "uid-1"): {"email": s("ounnha@gmail.com"), "orgId": s("org-a"), "username": s("Ounnha")},
        ("organizations/org-a/members", "uid-1"): {"active": {"booleanValue": True}, "role": s("Owner")},
        ("organizations", "org-a"): {"name": s("CADT")},
        ("activation_keys", "key-1"): {"orgId": s("org-a"), "subscriptionId": s("sub-1"),
                                       "status": s("active"), "key": s(TOKEN)},
        ("subscriptions", "sub-1"): {"orgId": s("org-a"), "status": s("Active"),
                                     "expiryDate": {"timestampValue": expiry}},
    }
    saved = {"analysts": [], "audit": []}
    monkeypatch.setattr(server, "_firestore_get_document",
                        lambda collection, doc_id: ({"fields": docs[(collection, doc_id)]}
                                                    if (collection, doc_id) in docs else None))
    monkeypatch.setattr(server, "_firestore_collection_documents",
                        lambda collection: [{"name": f"x/{collection}/{doc_id}", "fields": fields}
                                            for (coll, doc_id), fields in docs.items() if coll == collection])
    monkeypatch.setattr(server, "_auth_emulator_password_matches",
                        lambda email, password, uid: (email, password, uid) == ("ounnha@gmail.com", PASSWORD, "uid-1"))
    monkeypatch.setattr(server.STORE, "upsert_customer_analyst", lambda *args: saved["analysts"].append(args))
    monkeypatch.setattr(server.STORE, "record_customer_action",
                        lambda action, org, actor="local-admin": saved["audit"].append((action, org, actor)))
    return docs, saved


def test_customer_signs_in_with_username_password_and_token(workspace):
    _, saved = workspace
    result = server._verify_customer_login(" Ounnha ", PASSWORD, TOKEN)
    assert result == {"ok": True, "actor": "customer-ounnha", "organization_id": "org-a",
                      "key_document_id": "key-1", "subscription_id": "sub-1"}
    assert saved["analysts"] == [("customer-ounnha", "Ounnha (customer)", "org-a")]
    assert saved["audit"] == [("CUSTOMER_SOC_SIGN_IN", "org-a", "customer-ounnha")]
    assert server.role_tier(server.CUSTOMER_SOC_ROLE) == 3
    assert server._workspace_entitlement("org-a", "key-1", "sub-1")[0] is True


@pytest.mark.parametrize("username, password, token", [
    ("Ounnha", "WrongPass!12345", TOKEN),                         # wrong password
    ("Nobody", PASSWORD, TOKEN),                                  # unknown username
    ("Ounnha", PASSWORD, "DEMO-INV-20261210-0184A4"),             # an invoice number, not a token
    ("Ounnha", PASSWORD, "not-a-token"),
    ("../users", PASSWORD, TOKEN),                                # not a username
    ("Ounnha", "", TOKEN),
    (None, PASSWORD, TOKEN),
])
def test_bad_credentials_get_the_generic_message(workspace, username, password, token):
    _, saved = workspace
    with pytest.raises(PermissionError) as refused:
        server._verify_customer_login(username, password, token)
    assert str(refused.value) == server.CUSTOMER_LOGIN_INVALID
    assert saved["analysts"] == []


def test_token_must_belong_to_the_customers_own_workspace(workspace):
    docs, _ = workspace
    docs[("activation_keys", "key-1")]["orgId"] = s("org-b")
    with pytest.raises(PermissionError, match="does not belong to your workspace"):
        server._verify_customer_login("Ounnha", PASSWORD, TOKEN)


@pytest.mark.parametrize("change, message", [
    (lambda d: d[("activation_keys", "key-1")].update(status=s("revoked")), "revoked or no longer active"),
    (lambda d: d[("subscriptions", "sub-1")].update(
        expiryDate={"timestampValue": "2020-01-01T00:00:00Z"}), "expired"),
    (lambda d: d[("subscriptions", "sub-1")].update(status=s("Cancelled")), "not active"),
    (lambda d: d[("organizations", "org-a")].update(monitoringSuspended={"booleanValue": True}), "suspended"),
    (lambda d: d[("organizations/org-a/members", "uid-1")].update(active={"booleanValue": False}),
     "no longer an active member"),
])
def test_revoked_expired_or_suspended_access_is_refused(workspace, change, message):
    docs, saved = workspace
    change(docs)
    with pytest.raises(PermissionError, match=message):
        server._verify_customer_login("Ounnha", PASSWORD, TOKEN)
    assert saved["analysts"] == []


def test_access_token_formats():
    assert server.CUSTOMER_TOKEN_RE.fullmatch(TOKEN)
    assert server.CUSTOMER_TOKEN_RE.fullmatch("DEMO-ABCD-EF12-3456")          # older format still accepted
    for bad in ("DNSG-AAAA-BBBB-CCCC", "dnsg-aaaa-bbbb-cccc-dddd-eeee-ffff-0000-1111", TOKEN + "-2222", ""):
        assert not server.CUSTOMER_TOKEN_RE.fullmatch(bad)
