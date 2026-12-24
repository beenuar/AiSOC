"""Exercise replay publication through the API and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from app.core.security import create_access_token
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.investigation import InvestigationRun
from app.models.published_replay import PublishedReplay
from app.models.tenant import Tenant, User
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
async def test_publication_and_removal_share_a_stable_audit_id(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - any connect failure means no database here
        await engine.dispose()
        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered: {exc}")
        pytest.skip(f"no database answered at DATABASE_URL ({type(exc).__name__})")
    tenant, actor, run = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.com"
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Replay test", slug=f"replay-{tenant.hex}"))
            await conn.execute(
                insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
            )
            await conn.execute(
                insert(InvestigationRun).values(id=run, tenant_id=tenant, case_id="CASE-replay", alert_summary="Review", status="completed")
            )

            # Keep the route and middleware commits inside a transaction rolled back on connection close.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            token = create_access_token({"sub": str(actor), "type": "access"})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=create_application()),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                path = f"/api/v1/ledger/{run}/publish"
                preview = await client.post(f"{path}/preview")
                assert preview.status_code == 200
                declined = await client.post(path, json={"confirm": False})
                assert declined.status_code == 400
                created = await client.post(path, json={"confirm": True}, headers={"X-Request-ID": "publish"})
                assert created.status_code == 201
                slug = created.json()["slug"]
                snapshot = select(PublishedReplay.id).where(PublishedReplay.slug == slug)
                replay_id = await conn.scalar(snapshot)
                assert replay_id is not None
                removed = await client.delete(f"/api/v1/ledger/publish/{slug}", headers={"X-Request-ID": "unpublish"})
                assert removed.status_code == 204
                assert await conn.scalar(snapshot) is None

            # Count every writer for each successful request, including a possible middleware duplicate.
            rows = (await conn.execute(select(AuditLog).where(AuditLog.tenant_id == tenant))).mappings().all()
            actions = {"publish": True, "unpublish": False}
            for operation, published in actions.items():
                events = [row for row in rows if row["metadata"].get("request_id") == operation]
                assert len(events) == 1
                event = events[0]
                assert event["action"] == f"replay.{operation}"
                assert event["actor_id"] == actor
                assert event["actor_email"] == email
                assert event["metadata"]["auth_method"] == "session"
                assert event["resource"] == "published_replay"
                assert event["resource_id"] == str(replay_id)
                assert event["changes"] == {"run_id": str(run), "published": published}
            assert sum(row["action"] in {"replay.publish", "replay.unpublish"} for row in rows) == 2
    finally:
        await engine.dispose()
