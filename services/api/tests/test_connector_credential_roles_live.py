"""A telemetry credential cannot initiate a response action (#2593).

What runs as shipped: the connector API through the app, the connector rows in
real PostgreSQL, the credential vault, connector selection, the playbook step
dispatcher, the approval credential resolver and the HTTP client to the
actions service. What is scripted: the actions service's answers, by an
``httpx.MockTransport`` under the real client, so the read-only classification
is the registry's own wire format and every dispatch body is the one that would
be sent. No vendor is contacted; the assertions are on what the API decides
and sends.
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
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

pytestmark = pytest.mark.asyncio

READ_CREDENTIAL = {"client_id": "telemetry-client", "client_secret": "read-only-secret-for-this-test"}
RESPONSE_CREDENTIAL = {"client_id": "response-client", "client_secret": "containment-secret-for-this-test"}


class ActionsService:
    """The actions service's registry and dispatch, scripted at the HTTP boundary."""

    def __init__(self) -> None:
        self.dispatched: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/live-actions/by-capability/isolate_host") or path.endswith("/live-actions/by-capability/get_host"):
            return httpx.Response(200, json=["crowdstrike"])
        if path == "/api/v1/live-actions" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "executors": [
                        {"vendor_id": "crowdstrike", "capability": "get_host", "impact": "read_only"},
                        {"vendor_id": "crowdstrike", "capability": "isolate_host", "impact": "high"},
                    ]
                },
            )
        if path.endswith("/live-actions/dispatch") or path.endswith("/live-actions/dry-run"):
            body = json.loads(request.content)
            self.dispatched.append(body)
            return httpx.Response(200, json={"mode": "dry_run", "result": {"status": "succeeded", "summary": "previewed"}})
        return httpx.Response(404, json={"detail": f"unscripted {request.method} {path}"})


@pytest_asyncio.fixture
async def world(monkeypatch: pytest.MonkeyPatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the credential role proof requires live PostgreSQL with the API migration chain")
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
    from app.services import actions_client

    actions = ActionsService()
    real_client = httpx.AsyncClient

    def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(actions)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(actions_client.httpx, "AsyncClient", _client)

    tenant = uuid.uuid4()
    admin = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="tenant_admin",
        email=f"admin-{tenant.hex}@example.test",
        resolved_permissions=frozenset({"connectors:read", "connectors:write"}),
    )
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'credential roles', :slug)"), {"id": tenant, "slug": "cr-" + tenant.hex}
        )
        # A real user row for the acting principal: connector changes are
        # audited against it (audit_log.actor_id references users), as they
        # are for any administrator in production.
        await conn.execute(
            text(
                "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
                "VALUES (:id, :tenant, :email, :username, :pw, 'tenant_admin', TRUE)"
            ),
            {"id": admin.user_id, "tenant": tenant, "email": admin.email, "username": "cr-" + tenant.hex[:12], "pw": "x" * 60},
        )

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: admin
    try:
        async with real_client(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, tenant, actions, seed
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            await conn.execute(text("DELETE FROM connectors WHERE tenant_id=:t"), {"t": tenant})
        await seed.dispose()


async def _connector(client: httpx.AsyncClient, name: str, credential: dict[str, str], role: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"name": name, "connector_type": "crowdstrike", "auth_config": credential}
    if role is not None:
        body["credential_role"] = role
    resp = await client.post("/api/v1/connectors", json=body)
    assert resp.status_code in (200, 201), resp.text
    return resp.json()


async def _dispatch(seed, tenant: uuid.UUID, capability: str):  # noqa: ANN001
    from app.services.playbook_step_dispatch import dispatch_step

    async with AsyncSession(seed) as db:
        return await dispatch_step(db, tenant_id=tenant, capability=capability, target="WS-4471", dry_run=True)


async def test_a_telemetry_credential_cannot_initiate_a_response_action(world) -> None:  # noqa: ANN001
    client, tenant, actions, seed = world
    created = await _connector(client, "Falcon (read)", READ_CREDENTIAL, "telemetry")
    assert created["credential_role"] == "telemetry"

    report = await _dispatch(seed, tenant, "isolate_host")

    assert report.status == "credential_refused", f"a telemetry credential reached a response verb: {report.status}"
    assert report.executed is False
    assert actions.dispatched == [], "the actions service was asked to isolate a host with a read-only credential"
    assert "Falcon (read)" in report.detail and "response" in report.detail
    assert "Host containment WRITE" in report.detail, "the diagnostic does not say which vendor permission is missing"


async def test_the_same_telemetry_credential_still_performs_reads(world) -> None:  # noqa: ANN001
    client, tenant, actions, seed = world
    await _connector(client, "Falcon (read)", READ_CREDENTIAL, "telemetry")

    report = await _dispatch(seed, tenant, "get_host")

    assert report.status != "credential_refused"
    assert [d["auth_config"]["client_id"] for d in actions.dispatched] == ["telemetry-client"]


async def test_separate_credentials_send_the_response_one_for_a_response_verb(world) -> None:  # noqa: ANN001
    client, tenant, actions, seed = world
    # Named so the telemetry row sorts first and would be chosen if roles were ignored.
    await _connector(client, "A Falcon (read)", READ_CREDENTIAL, "telemetry")
    await _connector(client, "B Falcon (contain)", RESPONSE_CREDENTIAL, "response")

    report = await _dispatch(seed, tenant, "isolate_host")

    assert report.status != "credential_refused"
    assert [d["auth_config"]["client_id"] for d in actions.dispatched] == ["response-client"], (
        "the containment was sent with the read-only credential"
    )


async def test_an_approved_action_fails_with_the_diagnostic_rather_than_simulating(world) -> None:  # noqa: ANN001
    from app.services.action_credentials import CredentialsUnavailable, resolve_action_credentials

    client, tenant, _actions, seed = world
    await _connector(client, "Falcon (read)", READ_CREDENTIAL, "telemetry")

    async with AsyncSession(seed) as db:
        with pytest.raises(CredentialsUnavailable, match="telemetry-only"):
            await resolve_action_credentials(db, tenant_id=tenant, capability="isolate_host")


async def test_existing_connectors_keep_their_behaviour_and_the_role_can_be_narrowed(world) -> None:  # noqa: ANN001
    client, tenant, actions, seed = world
    created = await _connector(client, "Falcon", RESPONSE_CREDENTIAL, None)
    assert created["credential_role"] == "response", "a connector created without a role changed behaviour"

    narrowed = await client.patch(f"/api/v1/connectors/{created['id']}", json={"credential_role": "telemetry"})
    assert narrowed.status_code == 200, narrowed.text
    assert narrowed.json()["credential_role"] == "telemetry"

    report = await _dispatch(seed, tenant, "isolate_host")
    assert report.status == "credential_refused"


async def test_an_unknown_role_is_refused_by_the_api_and_the_table(world) -> None:  # noqa: ANN001
    client, tenant, _actions, seed = world
    resp = await client.post(
        "/api/v1/connectors",
        json={"name": "x", "connector_type": "crowdstrike", "auth_config": READ_CREDENTIAL, "credential_role": "admin"},
    )
    assert resp.status_code == 422

    with pytest.raises(Exception, match="connectors_credential_role_known"):
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO connectors (id, tenant_id, name, connector_type, category, credential_role)"
                    " VALUES (:i, :t, 'x', 'crowdstrike', 'edr', 'admin')"
                ),
                {"i": uuid.uuid4(), "t": tenant},
            )
