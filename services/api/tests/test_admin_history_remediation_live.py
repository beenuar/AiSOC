"""Remediation policy changes through FastAPI and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid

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
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
async def test_policy_history_survives_edits_and_exception_removal(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        user = deps.CurrentUser(actor, tenant, "tenant_admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Policy test", slug=f"policy-{tenant.hex}"))
            # Keep both audit writers' commits inside the transaction rolled back on connection close.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                await db.execute(
                    insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                )
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/remediation"
                config = {"maturity_tier": 1, "action_overrides": {"internal_action": {"block": True}}}
                first = await client.put(f"{path}/config", json=config, headers={"X-Request-ID": "first"})
                assert first.status_code == 200
                config_id = first.json()["id"]
                second = await client.put(f"{path}/config", json={"maturity_tier": 0}, headers={"X-Request-ID": "second"})
                assert second.status_code == 200 and second.json()["id"] == config_id
                data = {"action_type": "internal_action", "blast_radius": "low", "constraints": {"scope": "private fixture"}}
                added = await client.post(f"{path}/whitelist", json=data, headers={"X-Request-ID": "add"})
                assert added.status_code == 201
                entry_id = added.json()["id"]
                removed = await client.delete(f"{path}/whitelist/{entry_id}", headers={"X-Request-ID": "remove"})
                assert removed.status_code == 204
                assert (await client.get(f"{path}/whitelist")).json() == []

                query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
                rows = (await conn.execute(query)).mappings().all()
                assert [row["action"] for row in rows] == [
                    "remediation.config.update",
                    "remediation.config.update",
                    "remediation.whitelist.add",
                    "remediation.whitelist.remove",
                ]
                assert [row["resource_id"] for row in rows] == [config_id, config_id, entry_id, entry_id]
                assert rows[0]["changes"] == {"previous_tier": None, "maturity_tier": 1, "override_count": 1}
                assert rows[1]["changes"] == {"previous_tier": 1, "maturity_tier": 0, "override_count": 0}
                assert rows[2]["changes"] == rows[3]["changes"] == {"has_constraints": True, "expires_at": None}
                for row, request_id in zip(rows, ("first", "second", "add", "remove"), strict=True):
                    assert row["actor_id"] == actor and row["actor_email"] == email
                    assert row["metadata"]["request_id"] == request_id
                    assert row["metadata"]["auth_method"] == "session"
                deleted = await client.delete(f"{path}/whitelist/{entry_id}")
                assert deleted.status_code == 404
                removals = await conn.execute(query.where(AuditLog.action == "remediation.whitelist.remove"))
                assert removals.mappings().one() == rows[-1]
    finally:
        await engine.dispose()
