"""Exercise policy writes and the audit middleware on a migrated test PostgreSQL."""

from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import autonomy_policy, phishing, retro_hunts
from app.db import database, rls
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

THRESHOLDS = {"auto": 0.85, "review": 0.6, "escalation": 0.2}


@pytest_asyncio.fixture
async def policy_api(monkeypatch):
    dsn = os.getenv("DATABASE_URL")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - any connect failure means no database here
        await engine.dispose()
        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered: {exc}")
        pytest.skip(f"no database answered at DATABASE_URL ({type(exc).__name__})")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=actor,
        tenant_id=tenant,
        role="admin",
        email=f"policy-{actor.hex}@example.test",
        resolved_permissions=frozenset({"settings:write"}),
        api_key_prefix="policy-test",
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, user)

    app = FastAPI()
    app.include_router(autonomy_policy.router, prefix="/api/v1")
    app.include_router(phishing.router, prefix="/api/v1")
    app.include_router(retro_hunts.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    try:
        async with engine.connect() as conn:
            # The handlers commit their own sessions. Keep those commits inside
            # savepoints so closing the connection rolls back the entire fixture.
            await conn.begin()
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Policy', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                {"u": actor, "t": tenant, "e": user.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            transport = ASGITransport(app=app, raise_app_exceptions=False)
            async with AsyncClient(transport=transport, base_url="http://testserver/api/v1/autonomy-policy/") as client, sessions() as db:
                yield client, db, user
    finally:
        await engine.dispose()


async def test_policy_writes_record_one_decision_per_request(policy_api) -> None:
    client, db, user = policy_api
    client.headers["X-Request-ID"] = "policy-update"
    saved = await client.put("close_alert", json={**THRESHOLDS, "reason": "Quarterly review"})
    assert saved.status_code == 200, saved.text
    result = await client.delete("close_alert")
    assert result.status_code == 204
    result = await client.delete("close_alert")
    assert result.status_code == 204
    for enabled in (True, False):
        response = await client.put("shadow-mode/Example", json={"enabled": enabled})
        assert response.status_code == 200, response.text

    rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == user.tenant_id).order_by(AuditLog.chain_index))).all()
    assert [(r.action, r.resource, r.resource_id, r.changes) for r in rows] == [
        ("autonomy:threshold_updated", "autonomy_threshold", "close_alert", THRESHOLDS),
        ("autonomy:threshold_reset", "autonomy_threshold", "close_alert", {"override_removed": True}),
        ("autonomy:threshold_reset", "autonomy_threshold", "close_alert", {"override_removed": False}),
        ("autonomy:shadow_mode_set", "shadow_mode", "example", {"enabled": True}),
        ("autonomy:shadow_mode_set", "shadow_mode", "example", {"enabled": False}),
    ]
    for row in rows:
        assert (row.actor_id, row.actor_email) == (user.user_id, user.email)
        assert row.metadata_["api_key_prefix"] == user.api_key_prefix
        assert row.metadata_["request_id"] == "policy-update"


async def test_legacy_threshold_records_only_the_persisted_tier(policy_api) -> None:
    client, db, user = policy_api
    # A connection-local copy of migration 020's shape exercises the actual SQL retry.
    await db.execute(
        text(
            "CREATE TEMP TABLE aisoc_autonomy_thresholds (tenant_id text, action_name text, min_confidence double precision, "
            "updated_by text, updated_at timestamptz, UNIQUE (tenant_id, action_name))"
        )
    )
    await db.commit()
    saved = await client.put("close_alert", json=THRESHOLDS)
    assert saved.status_code == 200, saved.text
    row = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == user.tenant_id))).one()
    assert row.action == "autonomy:threshold_updated"
    assert row.changes == {"auto": THRESHOLDS["auto"]}


async def test_audit_failure_does_not_retry_the_legacy_upsert(policy_api, monkeypatch) -> None:
    client, db, user = policy_api
    emit = AsyncMock(side_effect=RuntimeError("audit unavailable"))
    monkeypatch.setattr(autonomy_policy, "emit_audit", emit)
    response = await client.put("close_alert", json=THRESHOLDS)
    assert response.status_code == 500
    emit.assert_awaited_once()
    assert await db.scalar(text("SELECT count(*) FROM aisoc_autonomy_thresholds WHERE tenant_id = :t"), {"t": str(user.tenant_id)}) == 0


@pytest.mark.parametrize("service", [False, True])
async def test_opt_in_changes_record_only_the_saved_switches(policy_api, service) -> None:
    client, db, user = policy_api
    if service:
        # A scoped service key has no corresponding users row.
        user.role, user.user_id, user.scopes = "api_service", user.tenant_id, ["settings:write"]
    client.base_url = "http://testserver/api/v1/"
    client.headers["X-Request-ID"] = "policy-opt-ins"
    phishing_settings = {"reporter_feedback_enabled": True, "block_sender_org_enabled": False}
    retro_settings = {"enabled": True, "lookback_days": 7, "include_federated": False}
    response = await client.put("phishing/policy", json=phishing_settings)
    assert response.status_code == 200, response.text
    assert (await client.get("phishing/policy")).json() == phishing_settings
    response = await client.put("retro-hunts/settings", json=retro_settings)
    assert response.status_code == 200, response.text
    assert (await client.put("retro-hunts/settings", json={"enabled": False})).status_code == 200

    rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == user.tenant_id).order_by(AuditLog.chain_index))).all()
    assert [(r.action, r.changes) for r in rows] == [
        ("phishing:policy_updated", phishing_settings),
        ("retro_hunts:settings_updated", retro_settings),
        ("retro_hunts:settings_updated", {"enabled": False, "lookback_days": 30, "include_federated": True}),
    ]
    actor = None if service else user.user_id
    for row in rows:
        assert (row.actor_id, row.actor_email, row.resource_id) == (actor, user.email, str(user.tenant_id))
        assert row.metadata_["api_key_prefix"] == user.api_key_prefix
        assert row.metadata_["request_id"] == "policy-opt-ins"
    updated_by = await db.scalar(text("SELECT updated_by FROM phishing_policies WHERE tenant_id = :t"), {"t": user.tenant_id})
    assert updated_by == actor
    assert (await client.put("retro-hunts/settings", json={"enabled": True, "lookback_days": 0})).status_code == 422
    updates = select(AuditLog).where(AuditLog.tenant_id == user.tenant_id, AuditLog.action == "retro_hunts:settings_updated")
    assert len((await db.scalars(updates)).all()) == 2
