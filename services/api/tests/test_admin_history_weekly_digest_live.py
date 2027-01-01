"""Check weekly digest totals across reporting boundaries on migrated PostgreSQL."""

from __future__ import annotations

import os
import re
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.models.alert import Alert
from app.models.case import Case
from app.models.tenant import Tenant
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


async def test_weekly_digest_includes_old_closures_but_not_unrelated_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")
    start = datetime(2026, 1, 5, tzinfo=UTC)
    end = start + timedelta(days=7)
    old = start - timedelta(days=90)
    tenant = uuid.uuid4()
    user = deps.CurrentUser(uuid.uuid4(), tenant, "admin", "reader@example.test")
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Digest", slug=f"digest-{tenant.hex}"))
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                # One old case closed at the lower bound and one opened and closed in the week.
                # The other breached cases belong entirely to different reporting periods.
                for created, closed in (
                    (old, start),
                    (start, start + timedelta(days=1)),
                    (start - timedelta(days=4), start - timedelta(days=1)),
                    (end, end + timedelta(days=1)),
                    (end + timedelta(days=3), end + timedelta(days=4)),
                ):
                    await db.execute(
                        insert(Case).values(
                            tenant_id=tenant,
                            case_number=uuid.uuid4().hex[:20],
                            title="Fixture case",
                            status="closed",
                            created_at=created,
                            closed_at=closed,
                            sla_breached=True,
                        )
                    )
                for created, resolved in ((old, start), (start, start + timedelta(days=1)), (old, end)):
                    await db.execute(
                        insert(Alert).values(
                            tenant_id=tenant,
                            title="Fixture alert",
                            severity="medium",
                            status="resolved",
                            created_at=created,
                            resolved_at=resolved,
                        )
                    )
            monkeypatch.setattr(database, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = lambda: user
            path = "/api/v1/reports/digest/weekly"
            window = {"period_start": start.isoformat(), "period_end": end.isoformat()}
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                data = await client.get(path, params=window)
                printable = await client.get(path, params={**window, "format": "html"})

            assert data.status_code == printable.status_code == 200
            cases = data.json()["cases"]
            alerts = data.json()["alerts"]
            assert (cases["opened"], cases["closed"], cases["sla_breached"]) == (1, 2, 2)
            assert (alerts["new"], alerts["total"], alerts["resolved"]) == (1, 1, 2)
            text = " ".join(re.sub(r"<[^>]+>", " ", printable.text).split())
            for label in ("Cases opened 1", "Cases closed 2", "SLA breaches 2", "Resolved 2"):
                assert label in text
    finally:
        await engine.dispose()
