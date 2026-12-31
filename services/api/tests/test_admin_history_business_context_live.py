"""Exercise committed business-context saves and the audit trail on PostgreSQL."""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker, create_async_engine

RULE = "id: local-rule\nwhen: {field: hostname, op: eq, value: example}\nthen: {tag: internal}\n"


@pytest.fixture
async def store(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[AsyncConnection, uuid.UUID]]:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated PostgreSQL test database")
    tenant = uuid.uuid4()
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Rule test", slug=f"context-{tenant.hex}"))
            # Roll back the route's and middleware's commits on connection close.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            yield conn, tenant
    finally:
        await engine.dispose()


@pytest.mark.parametrize("service_key", [False, True])
async def test_rule_history_follows_saved_state(store: tuple[AsyncConnection, uuid.UUID], service_key: bool) -> None:
    conn, tenant = store
    actor = uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.com"
    if not service_key:
        async with database.AsyncSessionLocal.begin() as db:
            await set_rls_context(db, tenant)
            await db.execute(
                insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
            )

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(tenant, tenant, "api_service", email, scopes=["settings:write"], api_key_prefix="fixture")
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email, resolved_permissions=frozenset({"settings:write"}))
        return deps._record_authenticated_principal(request, user)

    app = create_application()
    app.dependency_overrides[deps.get_current_user] = operator
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        path = "/api/v1/business-context/rules"
        saved = await client.post(path, json={"yaml": RULE}, headers={"X-Request-ID": "replace"})
        assert saved.status_code == 200
        target = f"{path}/local-rule"
        edited = await client.put(target, json={"yaml": RULE + "enabled: false\n"}, headers={"X-Request-ID": "update"})
        assert edited.status_code == 200
        assert edited.json()["rules"][0]["enabled"] is False
        removed = await client.delete(target, headers={"X-Request-ID": "delete"})
        assert removed.status_code == 204

    query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
    rows = (await conn.execute(query)).mappings().all()
    expected = [("replace", 1, 1), ("update", 1, 0), ("delete", 0, 0)]
    assert len(rows) == len(expected)
    for row, (action, total, enabled) in zip(rows, expected, strict=True):
        assert row["action"] == f"business_context.rules.{action}"
        assert row["resource"] == "business_context_rule_set"
        assert row["resource_id"] == str(tenant)
        assert row["actor_id"] == (None if service_key else actor)
        assert row["actor_email"] == email
        assert row["metadata"]["request_id"] == action
        assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
        assert row["changes"] == {"rule_count": total, "enabled_rule_count": enabled}


async def test_failed_first_save_does_not_publish_rules_or_audit(
    store: tuple[AsyncConnection, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    conn, tenant = store

    async def operator(request: Request) -> deps.CurrentUser:
        user = deps.CurrentUser(
            tenant, tenant, "api_service", "api-key:fixture", scopes=["settings:write", "settings:read"], api_key_prefix="fixture"
        )
        return deps._record_authenticated_principal(request, user)

    async def fail_commit(db: AsyncSession) -> None:
        await db.flush()
        raise RuntimeError("simulated commit failure")

    app = create_application()
    app.dependency_overrides[deps.get_current_user] = operator
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        path = "/api/v1/business-context/rules"
        with monkeypatch.context() as patch:
            patch.setattr(AsyncSession, "commit", fail_commit)
            result = await client.post(path, json={"yaml": RULE})
        assert result.status_code == 503
        current = await client.get(path)
        assert current.status_code == 200
        assert current.json()["rules"] == []
    event = await conn.scalar(select(AuditLog.id).where(AuditLog.tenant_id == tenant))
    assert event is None
