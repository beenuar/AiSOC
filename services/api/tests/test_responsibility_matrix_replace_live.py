"""Replace a responsibility matrix through the API against a migrated PostgreSQL database."""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.main import create_application
from app.middleware import audit_middleware
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
async def test_replace_matrix_can_reassign_an_existing_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        return deps._record_authenticated_principal(request, deps.CurrentUser(actor, tenant, "admin", email))

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Matrix test", slug=f"matrix-{tenant.hex}"))
            await conn.execute(
                insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
            )
            # Keep the API's commits inside a transaction rolled back when this connection closes.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/operating-model/responsibility"
                original = [{"activity": "triage", "owner": "provider"}, {"activity": "approval", "owner": "shared"}]
                initial = await client.put(path, json=original)
                assert initial.status_code == 200

                # Reuse the triage rule's key, change its owner, and remove the approval rule.
                replacement = [{"activity": "triage", "owner": "customer"}]
                updated = await client.put(path, json=replacement)
                assert updated.status_code == 200
                saved = await client.get(path)
                assert saved.status_code == 200
                assert [(row["activity"], row["owner"]) for row in saved.json()] == [("triage", "customer")]
    finally:
        await engine.dispose()
