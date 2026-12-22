"""Drill targets ranked from a tenant's own evidence, on real PostgreSQL.

Seeds cases, alerts and external assets for one tenant (and an alert for
another, which must not count), then reads the ranking through the shipped
app.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the drill target proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    now = datetime.now(UTC)
    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'drill', :s)"), {"id": t, "s": "dr-" + t.hex})

        async def case(sev: str, techniques: list[str], age: int) -> None:
            await conn.execute(
                text(
                    "INSERT INTO aisoc_cases (id, tenant_id, case_number, title, severity, mitre_techniques, created_at) "
                    "VALUES (:id, :t, :n, 'c', :s, CAST(:m AS jsonb), :c)"
                ),
                {
                    "id": uuid.uuid4(),
                    "t": tenant,
                    "n": "DR-" + uuid.uuid4().hex[:10],
                    "s": sev,
                    "m": json.dumps(techniques),
                    "c": now - timedelta(days=age),
                },
            )

        async def alert(t: uuid.UUID, sev: str, techniques: list[str], age: int) -> None:
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, mitre_techniques, created_at) "
                    "VALUES (:id, :t, 'a', :s, CAST(:m AS jsonb), :c)"
                ),
                {"id": uuid.uuid4(), "t": t, "s": sev, "m": json.dumps(techniques), "c": now - timedelta(days=age)},
            )

        await case("critical", ["T1486", "T1059.001"], 10)  # 4 each
        await case("high", ["T1486"], 200)  # outside 90 days: ignored
        await alert(tenant, "high", ["T1059.001", "T1059.001"], 2)  # 3, once per alert
        await alert(tenant, "low", ["T1071.001"], 40)  # outside 30 days
        await alert(other, "critical", ["T1486"], 1)  # another tenant
        for kind, value, meta in (
            ("web_service", "https://shop.example.com", {}),
            ("ip", "198.51.100.7", {"ports": [22, 443]}),
            ("ip", "198.51.100.8", {"ports": [3389]}),
            ("domain", "example.com", {}),
        ):
            await conn.execute(
                text(
                    "INSERT INTO external_assets (id, tenant_id, asset_type, value, metadata_json) "
                    "VALUES (:id, :t, :k, :v, CAST(:m AS jsonb))"
                ),
                {"id": uuid.uuid4(), "t": tenant, "k": kind, "v": value, "m": json.dumps(meta)},
            )

    user = CurrentUser(
        user_id=uid, tenant_id=tenant, role="analyst", email="d@example.test", resolved_permissions=frozenset({"cases:read"})
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            for table in ("alerts", "aisoc_cases", "external_assets"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await seed.dispose()


async def test_techniques_are_ranked_from_this_tenants_evidence_only(api) -> None:
    body = (await api.get("/api/v1/exposure/drill-targets")).json()
    scores = {t["technique_id"]: t["score"] for t in body["techniques"]}
    assert scores == {"T1059.001": 7, "T1486": 4, "T1190": 2, "T1133": 2}
    assert [t["technique_id"] for t in body["techniques"]][:2] == ["T1059.001", "T1486"]
    reasons = {t["technique_id"]: {r["source"]: r["count"] for r in t["reasons"]} for t in body["techniques"]}
    assert reasons["T1059.001"] == {"alerts": 1, "incidents": 1}
    assert reasons["T1133"] == {"hosts with remote access ports open": 2}
    assert body["evidence"] == {
        "cases_last_90_days": 1,
        "alerts_with_techniques_last_30_days": 1,
        "internet_facing_web_assets": 2,
        "hosts_with_remote_access_ports": 2,
    }
