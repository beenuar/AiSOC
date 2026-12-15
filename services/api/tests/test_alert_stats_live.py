"""/alerts/stats against a real Postgres: one scan, the same figures.

Set ``AISOC_TEST_POSTGRES_DSN`` (``postgresql://...``) to a migrated test
database. Rows are written and read in one transaction that is rolled back.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from app.api.v1.endpoints.alerts import get_alert_stats
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

pytestmark = pytest.mark.asyncio


async def test_stats_match_the_rows_in_one_statement() -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN") or ""
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    statements: list[str] = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _count(conn, cursor, statement, params, context, executemany):  # noqa: ANN001, ANN202
        if "FROM alerts" in statement:
            statements.append(statement)

    tenant, other = uuid.uuid4(), uuid.uuid4()
    old = datetime.now(UTC) - timedelta(days=3)
    async with engine.connect() as conn:
        tx = await conn.begin()
        try:
            for t in (tenant, other):
                await conn.execute(text("INSERT INTO tenants(id,name,slug) VALUES(:i,'stats fixture',:s)"), {"i": t, "s": "stats-" + t.hex})
            rows = [
                (tenant, "critical", "new", None),
                (tenant, "critical", "resolved", None),
                (tenant, "high", "new", old),
                (tenant, "low", "triaged", None),
                (other, "critical", "new", None),
            ]
            for t, sev, st, created in rows:
                await conn.execute(
                    text(
                        "INSERT INTO alerts(id,tenant_id,title,severity,status,is_synthetic,raw_event,created_at) "
                        "VALUES(:i,:t,'x',:sev,:st,true,'{}',COALESCE(:c, now()))"
                    ),
                    {"i": uuid.uuid4(), "t": t, "sev": sev, "st": st, "c": created},
                )
            session = AsyncSession(bind=conn)
            statements.clear()
            resp = await get_alert_stats(current_user=SimpleNamespace(tenant_id=tenant), db=session)
            assert resp.total == 4
            assert resp.by_severity == {"critical": 2, "high": 1, "low": 1}
            assert resp.by_status == {"new": 2, "resolved": 1, "triaged": 1}
            assert resp.new_last_24h == 3
            assert resp.critical_open == 1
            assert len(statements) == 1
        finally:
            await tx.rollback()
    await engine.dispose()
