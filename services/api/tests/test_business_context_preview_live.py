"""Business-context rule preview against the tenant's real alerts.

``POST /api/v1/business-context/rules/preview`` with no ``alerts`` in the body
is meant to dry-run the candidate rules against the tenant's last 50 alerts.
Its query selected ``risk_score``, a column ``alerts`` does not have. The
``except`` around it logged the error and returned an empty sample, so on
every deployment the preview reported ``sample_size: 0`` and the console said
"No alerts available for the dry-run preview yet" to tenants with alerts.

These run the real router against the migrated schema as the runtime role.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass

import httpx
import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints.business_context import router
from app.db.database import get_db
from fastapi import FastAPI
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

CROWN_JEWEL_RULE = """
rules:
  - id: crown-jewel
    when:
      field: hostname
      op: eq
      value: WS-042
    then:
      set_severity: critical
"""


@dataclass
class PreviewAPI:
    client: httpx.AsyncClient
    db: AsyncSession
    tenant: uuid.UUID
    other_tenant: uuid.UUID

    async def alert(self, host: str, *, tenant: uuid.UUID | None = None) -> str:
        alert_id = uuid.uuid4()
        tenant = tenant or self.tenant
        await bind_tenant(self.db, tenant)
        await self.db.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, connector_type, affected_hosts) "
                "VALUES (:id, :t, :title, 'medium', 'crowdstrike_falcon', CAST(:hosts AS jsonb))"
            ),
            {"id": alert_id, "t": tenant, "title": f"Alert on {host}", "hosts": f'["{host}"]'},
        )
        await self.db.commit()
        return str(alert_id)

    async def preview(self) -> httpx.Response:
        return await self.client.post("/api/v1/business-context/rules/preview", json={"yaml": CROWN_JEWEL_RULE})


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("live PostgreSQL is required")
        pytest.skip("requires PostgreSQL with the API migration chain")
    engine = create_async_engine(dsn)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if required:
            pytest.fail(f"PostgreSQL is required but unavailable: {type(exc).__name__}: {exc}")
        pytest.skip(f"PostgreSQL unavailable ({type(exc).__name__}); integration.yml runs this suite")
    tenant, other_tenant = uuid.uuid4(), uuid.uuid4()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            for tid in (tenant, other_tenant):
                await db.execute(
                    text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'Business context preview test', :slug)"),
                    {"id": tid, "slug": f"bc-preview-{tid}"},
                )
            await db.commit()
            principal = CurrentUser(
                user_id=uuid.uuid4(),
                tenant_id=tenant,
                role="admin",
                email="preview@example.test",
                resolved_permissions=frozenset({"settings:read"}),
            )
            app = FastAPI()
            app.include_router(router, prefix="/api/v1")
            app.dependency_overrides[get_current_user] = lambda: principal

            async def session():
                # Unbound, as the route's DBSession is, so RLS cannot hide a
                # missing tenant predicate in the preview's own SQL.
                yield db

            app.dependency_overrides[get_db] = session
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api.test") as client:
                    yield PreviewAPI(client, db, tenant, other_tenant)
            finally:
                await db.rollback()
                for tid in (tenant, other_tenant):
                    await bind_tenant(db, tid)
                    await db.execute(text("DELETE FROM alerts WHERE tenant_id = :t"), {"t": tid})
                    await db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": tid})
                    await db.commit()
    finally:
        await engine.dispose()


async def test_preview_runs_against_this_tenants_alerts(api: PreviewAPI) -> None:
    target = await api.alert("WS-042")
    await api.alert("SRV-7")
    await api.alert("WS-042", tenant=api.other_tenant)

    response = await api.preview()

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["sample_size"] == 2, "the preview must use this tenant's stored alerts, and only this tenant's"
    assert body["changed_count"] == 1
    changed = [row for row in body["rows"] if row["changed"]]
    assert [row["alert_id"] for row in changed] == [target]
    assert changed[0]["matched_rule_ids"] == ["crown-jewel"]


async def test_a_tenant_with_no_alerts_gets_an_empty_sample(api: PreviewAPI) -> None:
    response = await api.preview()

    assert response.status_code == 200, response.text
    assert response.json()["sample_size"] == 0
