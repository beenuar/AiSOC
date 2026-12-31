"""Retiring, retrying and deleting a skill through FastAPI and PostgreSQL."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from app.api.v1 import deps
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from app.models.tenant_skill import TenantSkill, TenantSkillVersion
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("service_key", [False, True])
async def test_retirement_retry_and_deletion_history(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor, skill = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(
                tenant, tenant, "api_service", email, scopes=["settings:read", "settings:write"], api_key_prefix="fixture"
            )
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Skill test", slug=f"skill-{tenant.hex}"))
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await rls.set_rls_context(db, tenant)
                if not service_key:
                    await db.execute(
                        insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                    )
                fields = {
                    "tenant_id": tenant,
                    "skill_id": "fixture-skill",
                    "version": 2,
                    "name": "Example skill",
                    "owner": "Fixture owner",
                    "expires_at": datetime.now(UTC) + timedelta(days=1),
                    "body": {"guidance": "Fixture content"},
                    "source_yaml": "name: Example skill",
                }
                await db.execute(insert(TenantSkill).values(id=skill, **fields))
                await db.execute(insert(TenantSkillVersion).values(skill_row_id=skill, **fields))
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/tenant-skills/fixture-skill"
                retired = await client.post(f"{path}/retire", headers={"X-Request-ID": "first"})
                assert retired.status_code == 200
                assert retired.json()["status"] == "retired"
                first = await client.get(f"{path}/versions")
                assert first.json()[0]["retired_at"] is not None
                retry = await client.post(f"{path}/retire", headers={"X-Request-ID": "retry"})
                assert retry.status_code == 200
                second = await client.get(f"{path}/versions")
                assert second.json()[0]["retired_at"] == first.json()[0]["retired_at"]
                assert retry.json()["updated_at"] == retired.json()["updated_at"]

                removed = await client.delete(path, headers={"X-Request-ID": "delete"})
                assert removed.status_code == 204
                missing = await client.get(f"{path}/versions")
                assert missing.status_code == 404

            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            rows = (await conn.execute(query)).mappings().all()
            expected = [("first", "retire", "draft"), ("retry", "retire", "retired"), ("delete", "delete", "retired")]
            for row, (request_id, action, previous) in zip(rows, expected, strict=True):
                assert row["action"] == f"tenant_skill.{action}"
                assert row["resource"] == "tenant_skill"
                assert row["resource_id"] == str(skill)
                assert row["actor_id"] == (None if service_key else actor)
                assert row["actor_email"] == email
                assert row["metadata"]["request_id"] == request_id
                assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
                assert row["changes"] == {"version": 2, "previous_status": previous}
    finally:
        await engine.dispose()
