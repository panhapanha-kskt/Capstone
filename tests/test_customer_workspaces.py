import json

import pytest

from dashboard import server


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def test_load_customer_workspaces_returns_only_summary_fields(monkeypatch):
    monkeypatch.setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:8080")
    monkeypatch.setenv("GCLOUD_PROJECT", "dnsguard-9e0e1")

    def fake_urlopen(request, timeout):
        assert request.full_url.startswith(
            "http://127.0.0.1:8080/v1/projects/dnsguard-9e0e1/"
        )
        assert request.get_header("Authorization") == "Bearer owner"
        return FakeResponse({
            "documents": [
                {
                    "name": "projects/dnsguard-9e0e1/databases/(default)/documents/organizations/org-a",
                    "fields": {
                        "name": {"stringValue": "Acme"},
                        "domain": {"stringValue": "acme.example"},
                        "ownerId": {"stringValue": "private-user-id"},
                    },
                },
                {
                    "name": "projects/dnsguard-9e0e1/databases/(default)/documents/organizations/org-b",
                    "fields": {"name": {"stringValue": "Beta"}},
                },
            ],
        })

    monkeypatch.setattr(
        server,
        "urlopen",
        fake_urlopen,
    )

    assert server.load_customer_workspaces() == [
        {
            "id": "org-a",
            "organization": "Acme",
            "domain": "acme.example",
            "status": "Pending verification",
            "plan": "No plan",
            "subscription": "Not active",
            "subscription_state": "inactive",
            "key_status": "No active key",
            "capture_linked": False,
            "monitoring": "Not linked",
            "suspended": False,
        },
        {
            "id": "org-b",
            "organization": "Beta",
            "domain": "",
            "status": "No domain added",
            "plan": "No plan",
            "subscription": "Not active",
            "subscription_state": "inactive",
            "key_status": "No active key",
            "capture_linked": False,
            "monitoring": "Not linked",
            "suspended": False,
        },
    ]


def test_load_customer_workspaces_requires_local_emulator(monkeypatch):
    monkeypatch.delenv("FIRESTORE_EMULATOR_HOST", raising=False)

    with pytest.raises(RuntimeError, match="local Firestore emulator"):
        server.load_customer_workspaces()


def test_load_customer_workspaces_rejects_non_local_firestore_host(monkeypatch):
    monkeypatch.setenv("FIRESTORE_EMULATOR_HOST", "https://firestore.example.com:8080")

    with pytest.raises(RuntimeError, match="localhost Firestore emulator"):
        server.load_customer_workspaces()
