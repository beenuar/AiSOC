"""Posture responses must describe the decision that PostgreSQL committed."""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from datetime import datetime

import httpx
import pytest
import pytest_asyncio
from app.api.v1 import deps
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.posture import PostureFinding, PostureScanRun
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncConnection, async_sessionmaker, create_async_engine

FINDING = {
    "cloud_provider": "aws",
    "resource_type": "bucket",
    "resource_id": "fixture-bucket",
    "rule_id": "fixture-rule",
    "rule_title": "Review bucket settings",
}
PostureClient = tuple[httpx.AsyncClient, AsyncConnection, uuid.UUID]


@pytest_asyncio.fixture
async def posture(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[PostureClient]:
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
            await conn.execute(insert(Tenant).values(id=tenant, name="Posture test", slug=f"posture-{tenant.hex}"))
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
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver/api/v1/posture/") as client:
                yield client, conn, tenant
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "expected"), [("ingest", "open"), ("suppress", "suppressed"), ("resolve", "resolved")])
async def test_finding_response_matches_saved_status(posture: PostureClient, action: str, expected: str) -> None:
    client, conn, tenant = posture
    if action == "ingest":
        response = await client.post("findings", json=FINDING)
    else:
        finding = uuid.uuid4()
        await conn.execute(insert(PostureFinding).values(id=finding, tenant_id=tenant, **FINDING))
        response = await client.post(f"findings/{finding}/{action}", json={"reason": "Fixture review"} if action == "suppress" else None)

    # Check persistence first. A response validation error can happen after commit.
    saved = (await conn.execute(select(PostureFinding).where(PostureFinding.tenant_id == tenant))).mappings().one()
    assert saved["status"] == expected
    assert response.status_code == (201 if action == "ingest" else 200)
    body = response.json()
    assert body["id"] == str(saved["id"])
    assert body["status"] == expected
    for field in ("first_detected_at", "last_evaluated_at"):
        assert datetime.fromisoformat(body[field]) == saved[field]
    if action == "resolve":
        assert datetime.fromisoformat(body["resolved_at"]) == saved["resolved_at"]
    else:
        assert body["resolved_at"] is None

    detail = await client.get(f"findings/{saved['id']}")
    listed = await client.get("findings")
    assert detail.json() == body
    assert listed.json() == [body]


@pytest.mark.asyncio
async def test_scan_run_timestamps(posture: PostureClient) -> None:
    client, conn, tenant = posture
    started = datetime.fromisoformat("2026-01-02T01:02:03.456789+00:00")
    completed = datetime.fromisoformat("2026-01-02T02:02:03+00:00")
    await conn.execute(
        insert(PostureScanRun).values(
            tenant_id=tenant, cloud_provider="aws", status="completed", started_at=started, completed_at=completed
        )
    )
    response = await client.get("scans")
    assert response.status_code == 200
    (run,) = response.json()
    assert datetime.fromisoformat(run["started_at"]) == started
    assert datetime.fromisoformat(run["completed_at"]) == completed
