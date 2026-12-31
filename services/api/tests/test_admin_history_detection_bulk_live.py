"""Bulk rule history reflects the rows saved by the console request."""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.detection_rule import DetectionRule
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import Connection, Update, delete, event, insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize(("service_key", "removed", "count"), [(False, False, 101), (False, True, 2), (True, True, 2)])
async def test_bulk_toggle_reports_only_saved_rules(monkeypatch: pytest.MonkeyPatch, service_key: bool, removed: bool, count: int) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    builtins = [uuid.uuid4() for _ in range(count)]
    custom = uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.test"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(tenant, tenant, "api_service", email, scopes=["rules:write"], api_key_prefix="fixture")
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Rule test", slug=f"rules-{tenant.hex}"))
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                if not service_key:
                    await db.execute(
                        insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                    )
                for rid in [*builtins, custom]:
                    db.add(
                        DetectionRule(
                            id=rid,
                            tenant_id=tenant,
                            is_builtin=rid != custom,
                            status="inactive",
                            name=rid.hex,
                            rule_body="Private body",
                            rule_language="sigma",
                            category="fixture",
                        )
                    )

            if removed:
                # Reproduce a removal after selection without depending on scheduler timing.
                @event.listens_for(conn.sync_connection, "before_execute")
                def remove_before_update(connection: Connection, statement: Any, *_: Any) -> None:
                    if isinstance(statement, Update) and getattr(statement.table, "name", None) == DetectionRule.__tablename__:
                        connection.execute(delete(DetectionRule).where(DetectionRule.id == builtins[-1], DetectionRule.tenant_id == tenant))

            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            path = "/api/v1/detection/rules/bulk-toggle"
            ids = [str(rid) for rid in builtins]
            requested = [*ids, ids[0], str(custom), "not-a-rule"]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                response = await client.post(path, json={"ruleIds": requested, "enabled": True}, headers={"X-Request-ID": "bulk"})
            assert response.status_code == 200
            body = response.json()
            saved = ids[:-1] if removed else ids
            assert body["updated"] == len(saved)
            assert body["skipped"] == (["not-a-rule", ids[-1]] if removed else ["not-a-rule"])
            assert [r["id"] for r in body["refused"]] == [str(custom)]
            active = select(DetectionRule.id).where(DetectionRule.tenant_id == tenant, DetectionRule.status == "active")
            active_ids = (await conn.execute(active)).scalars()
            assert {str(rid) for rid in active_ids} == set(saved)

            query = select(AuditLog).where(AuditLog.tenant_id == tenant)
            row = (await conn.execute(query)).mappings().one()
            assert row["action"] == "detection.rule.bulk_toggle"
            assert row["resource"] == "detection_rule"
            assert row["actor_id"] == (None if service_key else actor)
            assert row["actor_email"] == email
            assert row["metadata"]["request_id"] == "bulk"
            assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
            assert row["changes"] == {
                "enabled": True,
                "updated": len(saved),
                "skipped": len(body["skipped"]),
                "refused": 1,
                "rule_ids": saved[:100],
                "omitted_ids": max(0, len(saved) - 100),
            }
    finally:
        await engine.dispose()
