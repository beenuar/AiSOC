"""Replace a responsibility matrix through the API against a migrated PostgreSQL database."""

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
@pytest.mark.parametrize("service_key", [False, True])
async def test_replace_matrix_can_reassign_an_existing_rule(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(tenant, tenant, "api_service", email, scopes=["settings:write"], api_key_prefix="fixture")
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Matrix test", slug=f"matrix-{tenant.hex}"))
            # Keep the API's commits inside a transaction rolled back when this connection closes.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            if not service_key:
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
                path = "/api/v1/operating-model/responsibility"
                original = [
                    {"activity": "triage", "owner": "provider"},
                    {"activity": "approval", "owner": "shared", "alert_class": "Private class", "verb": "Private verb"},
                ]
                initial = await client.put(path, json=original, headers={"X-Request-ID": "initial"})
                assert initial.status_code == 200

                # Reuse the triage rule's key, change its owner, and remove the approval rule.
                replacement = [{"activity": "triage", "owner": "customer"}]
                updated = await client.put(path, json=replacement, headers={"X-Request-ID": "reassign"})
                assert updated.status_code == 200
                saved = await client.get(path)
                assert saved.status_code == 200
                assert [(row["activity"], row["owner"]) for row in saved.json()] == [("triage", "customer")]

                cleared = await client.put(path, json=[], headers={"X-Request-ID": "clear"})
                assert cleared.status_code == 200 and cleared.json() == []

            first = {"triage": {"provider": [initial.json()[0]["id"]]}, "approval": {"shared": [initial.json()[1]["id"]]}}
            second = {"triage": {"customer": [saved.json()[0]["id"]]}}
            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            rows = (await conn.execute(query)).mappings().all()
            expected = [("initial", {}, first), ("reassign", first, second), ("clear", second, {})]
            for row, (request_id, before, after) in zip(rows, expected, strict=True):
                assert row["action"] == "responsibility_matrix.replace"
                assert row["resource"] == "responsibility_matrix"
                assert row["resource_id"] == str(tenant)
                assert row["actor_id"] == (None if service_key else actor)
                assert row["actor_email"] == email
                assert row["metadata"]["request_id"] == request_id
                assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
                assert row["changes"] == {"before": before, "after": after}
    finally:
        await engine.dispose()
