"""Forensic collection on a case, through the shipped app and real PostgreSQL.

What runs as shipped: routing, permissions, the tenant-scoped session, the
case and approval rows, the connector lookup, the credential vault, the
approval decision and its separation of duties, and the HTTP client to the
actions service. What is scripted: the actions service's answers, by an
``httpx.MockTransport`` under the real client, so every request body the
API builds is the one that would be sent. The actions side of the same
contract (credentials on approve, the executor over Velociraptor's real gRPC
transport, the reconcile probe) is tested in
``services/actions/tests/test_velociraptor_collection.py``; the two services
cannot share an interpreter because both name their package ``app``.
"""

from __future__ import annotations

import json
import os
import uuid
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

# Not key material: the API never parses it, it only decrypts and forwards
# it, so a marker string shows where it went without putting a key in the tree.
PRIVATE_KEY = "velociraptor-client-private-key-for-this-test"
CONFIG = {
    "api_connection_string": "velociraptor.corp.example:8001",
    "ca_certificate": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
    "client_cert": "-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----\n",
    "client_private_key": PRIVATE_KEY,
}
ACTION_OUTPUT = {
    "executed": True,
    "vendor": "velociraptor",
    "hostname": "WS-4471",
    "velociraptor_client_id": "C.1a2b3c",
    "velociraptor_flow_id": "F.CT0ABC",
    "artifacts": ["Generic.Client.Info"],
}


class ActionsService:
    """The actions service's side of the HTTP contract, scripted."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        self.status = "running"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        path = request.url.path
        self.requests.append((request.method, path, body))
        if path.endswith("/live-actions/by-capability/capture_forensics"):
            return httpx.Response(200, json=["defender", "velociraptor"])
        if path.endswith("/live-actions/by-capability/get_forensic_collection"):
            return httpx.Response(200, json=["velociraptor"])
        if path == "/api/v1/actions" and request.method == "POST":
            return httpx.Response(200, json={"id": body.get("id"), "status": "awaiting_approval"})
        if path.endswith("/approve"):
            return httpx.Response(200, json={"status": "running", "blast_radius": "low", "output": ACTION_OUTPUT})
        if path.endswith("/reconcile"):
            self.status = "completed"
            return httpx.Response(200, json={"status": "completed", "output": ACTION_OUTPUT})
        if path.startswith("/api/v1/actions/") and request.method == "GET":
            return httpx.Response(200, json={"status": self.status, "output": ACTION_OUTPUT})
        if path.endswith("/live-actions/dispatch"):
            return httpx.Response(
                200,
                json={
                    "mode": "live",
                    "result": {
                        "status": "succeeded",
                        "summary": "FINISHED: 3 rows and 0 files across 1 artifacts",
                        "details": {
                            "state": "FINISHED",
                            "total_collected_rows": 3,
                            "artifacts": [{"artifact": "Generic.Client.Info", "rows": [{"Hostname": "WS-4471"}], "truncated": False}],
                        },
                    },
                },
            )
        return httpx.Response(404, json={"detail": f"unscripted {request.method} {path}"})

    def sent(self, suffix: str) -> list[dict[str, Any]]:
        return [b for _m, p, b in self.requests if p.endswith(suffix)]


@pytest_asyncio.fixture
async def api(monkeypatch: pytest.MonkeyPatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the forensic collection proof requires live PostgreSQL with the API migration chain")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app
    from app.security.credential_vault import get_vault
    from app.services import actions_client

    actions = ActionsService()
    real_client = httpx.AsyncClient

    def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(actions)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(actions_client.httpx, "AsyncClient", _client)

    tenant, case_id = uuid.uuid4(), uuid.uuid4()
    requester, approver = uuid.uuid4(), uuid.uuid4()
    perms = frozenset({"cases:read", "cases:write", "approvals:write", "actions:execute", "actions:execute:low"})
    users = {
        "requester": CurrentUser(
            user_id=requester, tenant_id=tenant, role="analyst", email=f"r-{tenant.hex}@example.test", resolved_permissions=perms
        ),
        "approver": CurrentUser(
            user_id=approver, tenant_id=tenant, role="soc_lead", email=f"a-{tenant.hex}@example.test", resolved_permissions=perms
        ),
    }
    current = {"who": "requester"}
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'forensics test', :slug)"), {"id": tenant, "slug": "fx-" + tenant.hex}
        )
        for who, uid in (("requester", requester), ("approver", approver)):
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                {"id": uid, "t": tenant, "e": users[who].email},
            )
        await conn.execute(
            text(
                "INSERT INTO aisoc_cases (id, tenant_id, case_number, title, mitre_tactics) "
                "VALUES (:id, :t, :n, 'Beacon from WS-4471', CAST(:tactics AS jsonb))"
            ),
            {"id": case_id, "t": tenant, "n": "FX-" + tenant.hex[:12], "tactics": json.dumps(["TA0003", "Command and Control"])},
        )
        await conn.execute(
            text(
                "INSERT INTO connectors (id, tenant_id, name, connector_type, category, is_enabled, auth_config, connector_config) "
                "VALUES (:id, :t, 'Velociraptor', 'velociraptor', 'edr', true, CAST(:auth AS jsonb), '{}'::jsonb)"
            ),
            {"id": uuid.uuid4(), "t": tenant, "auth": json.dumps(get_vault().encrypt_dict(CONFIG))},
        )

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: users[current["who"]]
    try:
        async with real_client(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, case_id, current, actions, seed
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            for table in ("agent_approvals", "connectors", "aisoc_cases"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id=:t"), {"t": tenant})  # noqa: S608 - fixed table names
        await seed.dispose()


async def test_the_case_plans_requests_approves_and_reads_back_a_collection(api) -> None:
    client, case_id, current, actions, seed = api

    resp = await client.get(f"/api/v1/cases/{case_id}/forensics/plan", params={"os": "windows"})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    planned = [p["artifact"] for p in plan["plan"]]
    assert "Windows.System.TaskScheduler" in planned, "TA0003 (persistence) plans scheduled tasks"
    assert "Windows.System.DNSCache" in planned, "command and control plans the DNS cache"

    refused = await client.post(
        f"/api/v1/cases/{case_id}/forensics/collections", json={"hostname": "WS-4471", "artifacts": ["Windows.Sysinternals.Autoruns"]}
    )
    assert refused.status_code == 422 and "Windows.Sysinternals.Autoruns" in refused.json()["detail"]

    created = await client.post(f"/api/v1/cases/{case_id}/forensics/collections", json={"hostname": "WS-4471", "os": "windows"})
    assert created.status_code == 201, created.text
    collection = created.json()
    assert collection["status"] == "pending"
    assert [p["artifact"] for p in collection["plan"]] == planned

    # The requester cannot approve their own collection.
    own = await client.post(f"/api/v1/approvals/{collection['id']}/decide", json={"decision": "approve"})
    assert own.status_code == 403, own.text

    current["who"] = "approver"
    decided = await client.post(f"/api/v1/approvals/{collection['id']}/decide", json={"decision": "approve"})
    assert decided.status_code == 200, decided.text

    approve_bodies = actions.sent("/approve")
    assert len(approve_bodies) == 1
    credentials = approve_bodies[0]["credentials"]
    assert credentials["vendor_id"] == "velociraptor"
    assert credentials["auth_config"]["client_private_key"] == PRIVATE_KEY, "decrypted from the vault at decision time"
    submitted = actions.sent("/api/v1/actions")[0]
    assert submitted["action_type"] == "capture_forensics"
    assert submitted["parameters"]["stages"] == ["TA0003", "Command and Control"]
    assert "credentials" not in submitted and PRIVATE_KEY not in json.dumps(submitted)

    async with seed.connect() as conn:
        stored = (
            await conn.execute(text("SELECT action::text FROM agent_approvals WHERE id = :id"), {"id": uuid.UUID(collection["id"])})
        ).scalar_one()
    assert PRIVATE_KEY not in stored, "the approval row never holds the secret"

    listed = (await client.get(f"/api/v1/cases/{case_id}/forensics/collections")).json()["collections"]
    assert [c["id"] for c in listed] == [collection["id"]]
    assert listed[0]["dispatch_state"] == "executed" and listed[0]["vendor_id"] == "velociraptor"

    read = await client.get(f"/api/v1/forensics/collections/{collection['id']}")
    assert read.status_code == 200, read.text
    view = read.json()
    assert view["action_status"] == "completed", "a running collection is reconciled before it is read"
    assert actions.sent("/reconcile")[0]["parameters"] == {"velociraptor_client_id": "C.1a2b3c", "velociraptor_flow_id": "F.CT0ABC"}
    assert view["results"]["collection"]["artifacts"][0]["rows"] == [{"Hostname": "WS-4471"}]
    dispatched = actions.sent("/live-actions/dispatch")[0]
    assert dispatched["capability"] == "get_forensic_collection" and dispatched["dry_run"] is False
