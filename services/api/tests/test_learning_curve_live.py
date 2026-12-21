"""The learning curve counts what analysts actually changed, month by month.

Drives `GET /api/v1/feedback/learning-curve` through the shipped app as the
runtime role. Two months ago the agent triaged 30 alerts and analysts
replaced 12; last month it triaged 25 and analysts replaced 3. This month it
triaged 4, too few for a share. Alerts the agent never triaged, and another
tenant's alerts, must not count.
"""

from __future__ import annotations

import json
import os
import uuid

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")

# (months ago, triaged by the agent, of which an analyst replaced)
PLAN = ((2, 30, 12), (1, 25, 3), (0, 4, 1))


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL with the API migration chain")
        pytest.skip("needs live PostgreSQL with the API migration chain (integration.yml)")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await owner.dispose()
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other = uuid.uuid4(), uuid.uuid4()
    # Mid-month timestamps so a run on the 1st or the 31st lands in the
    # intended calendar month.
    at = "date_trunc('month', now()) - make_interval(months => :ago) + interval '14 days'"
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'learning', :slug)"), {"id": t, "slug": f"lc-{t.hex}"}
            )
        for ago, triaged, replaced in PLAN:
            for i in range(triaged):
                source = "analyst" if i < replaced else "ai"
                await conn.execute(
                    text(
                        "INSERT INTO alerts (tenant_id, title, ai_summary, disposition, disposition_source, created_at) "
                        f"VALUES (:t, 'triaged', 'agent verdict', 'benign', :src, {at})"
                    ),
                    {"t": tenant, "src": source, "ago": ago},
                )
        # Never triaged by the agent: an analyst-only verdict is not a correction.
        for _ in range(10):
            await conn.execute(
                text(
                    "INSERT INTO alerts (tenant_id, title, disposition, disposition_source, created_at) "
                    f"VALUES (:t, 'manual', 'false_positive', 'analyst', {at})"
                ),
                {"t": tenant, "ago": 1},
            )
        # Another tenant, all replaced.
        for _ in range(30):
            await conn.execute(
                text(
                    "INSERT INTO alerts (tenant_id, title, ai_summary, disposition_source, created_at) "
                    f"VALUES (:t, 'other', 'agent verdict', 'analyst', {at})"
                ),
                {"t": other, "ago": 1},
            )
        await conn.execute(
            text(
                "INSERT INTO aisoc_context_statements (tenant_id, statement, reason_code, scope, created_at) "
                f"VALUES (:t, 'backup host runs nightly scans', 'known_scanner', 'host', {at})"
            ),
            {"t": tenant, "ago": 1},
        )
        await conn.execute(
            text(
                "INSERT INTO aisoc_institutional_memory (tenant_id, key, value, tags, analyst_override, created_at) "
                f"VALUES (:t, :k, CAST(:v AS jsonb), ARRAY['x'], true, {at})"
            ),
            {"t": str(tenant), "k": f"override:{uuid.uuid4().hex}", "v": json.dumps({"corrected_verdict": "benign"}), "ago": 2},
        )

    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="analyst",
        email="learning@example.test",
        resolved_permissions=frozenset({"alerts:read"}),
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for t in (tenant, other):
                await conn.execute(text("DELETE FROM alerts WHERE tenant_id = :t"), {"t": t})
                await conn.execute(text("DELETE FROM aisoc_context_statements WHERE tenant_id = :t"), {"t": t})
                await conn.execute(text("DELETE FROM aisoc_institutional_memory WHERE tenant_id = :t"), {"t": str(t)})
        await owner.dispose()


async def _months(client) -> list[dict]:
    response = await client.get("/api/v1/feedback/learning-curve", params={"months": 3})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["min_triaged_for_share"] == 20
    return body["months"]


async def test_the_replaced_share_falls_as_the_tenant_teaches_the_agent(api) -> None:
    two_ago, last, this = await _months(api)
    assert (two_ago["ai_triaged"], two_ago["analyst_replaced"]) == (30, 12)
    assert two_ago["replaced_share"] == pytest.approx(0.4)
    assert (last["ai_triaged"], last["analyst_replaced"]) == (25, 3), "manual verdicts or another tenant's alerts were counted"
    assert last["replaced_share"] == pytest.approx(0.12)


async def test_a_month_with_too_few_triaged_alerts_has_no_share(api) -> None:
    *_, this = await _months(api)
    assert this["ai_triaged"] == 4
    assert this["replaced_share"] is None


async def test_memory_written_from_feedback_is_counted_in_its_month(api) -> None:
    two_ago, last, _ = await _months(api)
    assert two_ago["overrides_remembered"] == 1
    assert last["context_statements_written"] == 1
