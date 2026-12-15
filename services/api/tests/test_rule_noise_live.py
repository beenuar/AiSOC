"""Rule noise against a real Postgres: measured per tenant, and seen by the workbench.

The tuning workbench classified rules on ``detection_rules.fp_rate`` and
``total_hits``, which nothing ever wrote, so a rule closed as a false positive
fifty times still read as clean. Set ``AISOC_TEST_POSTGRES_DSN``
(``postgresql://...``) to a migrated database; everything is written and read
in one transaction that is rolled back.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from app.api.v1.endpoints.rule_tuning import get_rule_noise
from app.services.rule_tuning import build_tuning
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

pytestmark = pytest.mark.asyncio


async def _alert(conn, tenant: uuid.UUID, rule_id: str, disposition: str | None, *, days_ago: float = 0) -> None:  # noqa: ANN001
    await conn.execute(
        text(
            "INSERT INTO alerts(id,tenant_id,title,severity,status,is_synthetic,raw_event,rule_id,rule_name,disposition,created_at) "
            "VALUES(:i,:t,'x','medium','new',true,'{}',:r,'noisy rule',:d,:c)"
        ),
        {"i": uuid.uuid4(), "t": tenant, "r": rule_id, "d": disposition, "c": datetime.now(UTC) - timedelta(days=days_ago)},
    )


async def test_noise_is_measured_per_tenant_and_drives_the_workbench() -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN") or ""
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, other = uuid.uuid4(), uuid.uuid4()
    rule = uuid.uuid4()
    async with engine.connect() as conn:
        tx = await conn.begin()
        try:
            for t in (tenant, other):
                await conn.execute(text("INSERT INTO tenants(id,name,slug) VALUES(:i,'noise fixture',:s)"), {"i": t, "s": "noise-" + t.hex})
            await conn.execute(
                text(
                    "INSERT INTO detection_rules(id,tenant_id,name,rule_type,rule_language,rule_body,category,status,"
                    "confidence,fp_rate,total_hits,created_at,updated_at) "
                    "VALUES(:i,:t,'noisy rule','sigma','sigma','title: x','identity','active',80,0,0,now(),now())"
                ),
                {"i": rule, "t": tenant},
            )
            # 12 decided false positives, 3 undecided, 1 benign, and one alert
            # outside the window that must not count.
            for _ in range(12):
                await _alert(conn, tenant, str(rule), "false_positive")
            for _ in range(3):
                await _alert(conn, tenant, str(rule), None)
            await _alert(conn, tenant, str(rule), "benign")
            await _alert(conn, tenant, str(rule), "false_positive", days_ago=45)
            # A fusion rule that caught one real intrusion among its noise.
            for _ in range(11):
                await _alert(conn, tenant, "wd-bruteforce-auth", "false_positive")
            await _alert(conn, tenant, "wd-bruteforce-auth", "true_positive")
            # Another tenant's verdicts on the same rule id.
            for _ in range(20):
                await _alert(conn, other, str(rule), "true_positive")

            session = AsyncSession(bind=conn, join_transaction_mode="create_savepoint")
            noise = await get_rule_noise(current_user=SimpleNamespace(tenant_id=tenant), db=session, window_days=30, limit=500)
            by_id = {r.rule_id: r for r in noise.rules}
            mine = by_id[str(rule)]
            assert (mine.fires, mine.decided, mine.false_positives, mine.valid_detections) == (16, 13, 12, 0)
            assert mine.fp_rate == round(12 / 13, 4)
            assert mine.suppression_candidate is True
            fusion = by_id["wd-bruteforce-auth"]
            assert fusion.fp_rate == round(11 / 12, 4)
            assert fusion.suppression_candidate is False, "a rule that caught a real intrusion is not noise"
            assert noise.suppression_candidates == 1

            workbench = await build_tuning(session, tenant_id=tenant)
            entry = next(e for e in workbench.entries if e.rule_id == str(rule))
            assert entry.measured is True
            assert entry.total_hits == 16
            assert entry.fp_decided == 13
            assert entry.fp_rate == pytest.approx(12 / 13, abs=1e-4)
            assert entry.suggestion in {"add_suppression", "disable"}, entry.suggestion
            await session.close()
        finally:
            await tx.rollback()
    await engine.dispose()
