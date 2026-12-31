"""Confirmed playbook changes reach the API's tenant history, through the real routes (#2705).

Two halves:

* the real playbooks router, with its real guard, records who changed what
  for both a console session and a service-token caller;
* the relay hands committed entries to the API in order, keeps them through an
  outage, and sends the same entry ID again when a response was lost, which
  the API's idempotency makes harmless.

The API side of the contract (one audit event per entry ID, service token
only) is held by ``services/api/tests/test_playbook_change_history_live.py``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

SECRET = "playbook-change-relay-secret-at-least-32-chars"
INBOUND_SERVICE_TOKEN = "playbook-change-relay-inbound-token"
OUTBOUND_SERVICE_TOKEN = "playbook-change-relay-outbound-token"
TENANT = uuid.UUID("cccccccc-0000-4000-8000-00000000000c")
OPERATOR = uuid.UUID("dddddddd-0000-4000-8000-00000000000d")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _console_token() -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    now = int(time.time())
    payload = _b64(
        json.dumps(
            {
                "sub": str(OPERATOR),
                "tenant_id": str(TENANT),
                "email": "author@example.com",
                "role": "tenant_admin",
                "type": "access",
                "iat": now,
                "exp": now + 3600,
            },
            separators=(",", ":"),
        ).encode()
    )
    sig = hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(sig)}"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SECRET_KEY", SECRET)
    monkeypatch.setenv("AISOC_SERVICE_TOKEN", INBOUND_SERVICE_TOKEN)
    monkeypatch.setenv("PLAYBOOK_STORE_DIR", str(tmp_path / "playbooks"))
    # Unset so the routes' background delivery never reaches for a network;
    # the relay tests below hand it a transport explicitly.
    monkeypatch.delenv("AISOC_AGENTS_SERVICE_TOKEN", raising=False)
    monkeypatch.delenv("AISOC_DEV_MODE", raising=False)
    monkeypatch.delenv("AISOC_DEV_AUTH_BYPASS", raising=False)
    yield


@pytest.fixture()
def client(_env: None) -> Iterator[TestClient]:
    from app.api import playbooks as playbooks_api
    from app.playbook.store import PlaybookStore

    PlaybookStore._instance = None
    app = FastAPI()
    app.include_router(playbooks_api.router)
    with TestClient(app) as test_client:
        yield test_client
    PlaybookStore._instance = None


def _store():
    from app.playbook.store import PlaybookStore

    return PlaybookStore.default()


def _body(name: str = "Contain phishing") -> dict:
    return {"name": name, "description": "Quarantine and reset.", "steps": []}


# ── the routes record each confirmed change ─────────────────────────────────


def test_a_console_author_is_recorded_with_the_request(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}", "X-Request-ID": "req-console-1"}
    created = client.post("/api/v1/playbooks", json=_body(), headers=headers)
    assert created.status_code == 201, created.text
    playbook_id = created.json()["id"]
    response = client.put(f"/api/v1/playbooks/{playbook_id}", json={"name": "v2"}, headers=headers)
    assert response.status_code == 200
    deleted = client.delete(f"/api/v1/playbooks/{playbook_id}", headers=headers)
    assert deleted.status_code == 204

    entries = _store().pending_changes()
    assert [(e["operation"], e["playbook_id"]) for e in entries] == [
        ("create", playbook_id),
        ("update", playbook_id),
        ("delete", playbook_id),
    ]
    assert {e["tenant_id"] for e in entries} == {str(TENANT)}
    assert {e["actor_id"] for e in entries} == {str(OPERATOR)}
    assert {e["request_id"] for e in entries} == {"req-console-1"}


def test_a_service_caller_is_recorded_without_a_user(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {INBOUND_SERVICE_TOKEN}", "X-AiSOC-Tenant-ID": str(TENANT)}
    response = client.post("/api/v1/playbooks", json=_body(), headers=headers)
    assert response.status_code == 201
    (entry,) = _store().pending_changes()
    assert entry["actor_id"] is None
    assert entry["tenant_id"] == str(TENANT)


def test_a_request_id_that_is_not_an_identifier_is_not_kept(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}", "X-Request-ID": "drop table; <script>"}
    response = client.post("/api/v1/playbooks", json=_body(), headers=headers)
    assert response.status_code == 201
    (entry,) = _store().pending_changes()
    assert entry["request_id"] is None


def test_a_refused_change_records_nothing(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}"}
    response = client.put("/api/v1/playbooks/no-such-playbook", json={"name": "x"}, headers=headers)
    assert response.status_code == 404
    missing = client.delete("/api/v1/playbooks/no-such-playbook", headers=headers)
    assert missing.status_code == 404
    assert _store().pending_changes() == []


# ── the relay delivers them ─────────────────────────────────────────────────


class _FakeApi:
    """Accepts entries the way the API route does: one record per entry ID."""

    def __init__(self) -> None:
        self.recorded: dict[str, dict] = {}
        self.posts: list[str] = []
        self.down = False
        self.lose_response_once = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("api unavailable", request=request)
        assert request.url.path == "/api/v1/playbook-steps/change-history"
        assert request.headers["X-AiSOC-Service-Token"] == OUTBOUND_SERVICE_TOKEN
        entry = json.loads(request.content)
        self.posts.append(entry["entry_id"])
        self.recorded.setdefault(entry["entry_id"], entry)
        if self.lose_response_once:
            self.lose_response_once = False
            raise httpx.ReadTimeout("response lost", request=request)
        return httpx.Response(200, json={"recorded": True})


def _deliver(api: _FakeApi) -> int:
    from app.playbook.change_relay import deliver_pending

    async def go() -> int:
        async with httpx.AsyncClient(transport=httpx.MockTransport(api.handler), base_url="http://api:8000") as http:
            return await deliver_pending(_store(), client=http)

    return asyncio.run(go())


def test_an_outage_keeps_entries_and_recovery_sends_each_once(client: TestClient, monkeypatch) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}"}
    playbook_id = client.post("/api/v1/playbooks", json=_body(), headers=headers).json()["id"]
    client.put(f"/api/v1/playbooks/{playbook_id}", json={"name": "v2"}, headers=headers)
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", OUTBOUND_SERVICE_TOKEN)

    api = _FakeApi()
    api.down = True
    assert _deliver(api) == 0
    assert len(_store().pending_changes()) == 2

    api.down = False
    assert _deliver(api) == 2
    assert _store().pending_changes() == []
    assert [e["operation"] for e in api.recorded.values()] == ["create", "update"]
    assert len(api.posts) == 2


def test_a_lost_response_resends_the_same_entry_and_history_records_it_once(client: TestClient, monkeypatch) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}"}
    client.post("/api/v1/playbooks", json=_body(), headers=headers)
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", OUTBOUND_SERVICE_TOKEN)

    api = _FakeApi()
    api.lose_response_once = True
    assert _deliver(api) == 0
    assert _deliver(api) == 1
    assert len(api.posts) == 2 and api.posts[0] == api.posts[1]
    assert len(api.recorded) == 1


def test_delivery_stops_at_the_first_refusal_to_keep_history_in_order(client: TestClient, monkeypatch) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}"}
    playbook_id = client.post("/api/v1/playbooks", json=_body(), headers=headers).json()["id"]
    client.put(f"/api/v1/playbooks/{playbook_id}", json={"name": "v2"}, headers=headers)
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", OUTBOUND_SERVICE_TOKEN)

    def refuse(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    api = _FakeApi()
    api.handler = refuse  # type: ignore[method-assign]
    assert _deliver(api) == 0
    assert [e["operation"] for e in _store().pending_changes()] == ["create", "update"]


def test_without_the_service_token_nothing_is_sent_and_nothing_is_lost(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {_console_token()}"}
    client.post("/api/v1/playbooks", json=_body(), headers=headers)
    api = _FakeApi()
    assert _deliver(api) == 0
    assert api.posts == []
    assert len(_store().pending_changes()) == 1
