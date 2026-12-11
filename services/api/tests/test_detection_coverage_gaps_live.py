"""Detection coverage gaps through HTTP and real PostgreSQL.

``GET /api/v1/detection-proposals/coverage-gaps`` read the tenant's connected
sources with ``... AND enabled = TRUE``. The column is ``connectors.is_enabled``,
so Postgres rejected the statement and the console's coverage-gaps panel
answered 500 on every deployment with detection-as-code on, which is the
default. ``tests/test_detection_coverage_gaps.py`` drives the ranker with a
list it builds itself, so it never ran the query.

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
from app.api.v1.endpoints.detection_proposals import router
from app.db.database import get_db
from fastapi import FastAPI
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@dataclass
class GapsAPI:
    client: httpx.AsyncClient
    db: AsyncSession
    tenant: uuid.UUID
    other_tenant: uuid.UUID

    async def connect(self, connector_type: str, *, enabled: bool = True, tenant: uuid.UUID | None = None) -> None:
        tenant = tenant or self.tenant
        await bind_tenant(self.db, tenant)
        await self.db.execute(
            text(
                "INSERT INTO connectors (tenant_id, name, connector_type, category, is_enabled) "
                "VALUES (:t, :name, :type, 'cloud', :enabled)"
            ),
            {"t": tenant, "name": f"{connector_type} test", "type": connector_type, "enabled": enabled},
        )
        await self.db.commit()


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
                    text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'Coverage gaps test', :slug)"),
                    {"id": tid, "slug": f"coverage-gaps-{tid}"},
                )
            await db.commit()
            principal = CurrentUser(
                user_id=uuid.uuid4(),
                tenant_id=tenant,
                role="analyst",
                email="gaps@example.test",
                resolved_permissions=frozenset({"rules:read"}),
            )
            app = FastAPI()
            app.include_router(router, prefix="/api/v1")
            app.dependency_overrides[get_current_user] = lambda: principal

            async def session():
                # Unbound, as the route's DBSession is, so RLS cannot hide a
                # missing tenant predicate in the route's own SQL.
                yield db

            app.dependency_overrides[get_db] = session
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api.test") as client:
                    yield GapsAPI(client, db, tenant, other_tenant)
            finally:
                await db.rollback()
                for tid in (tenant, other_tenant):
                    await bind_tenant(db, tid)
                    await db.execute(text("DELETE FROM connectors WHERE tenant_id = :t"), {"t": tid})
                    await db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": tid})
                    await db.commit()
    finally:
        await engine.dispose()


async def test_a_tenant_with_nothing_connected_has_no_gaps(api: GapsAPI) -> None:
    response = await api.client.get("/api/v1/detection-proposals/coverage-gaps")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["connected_connectors"] == []
    assert body["gaps"] == []


async def test_only_this_tenants_enabled_connectors_are_ranked(api: GapsAPI) -> None:
    await api.connect("aws_cloudtrail")
    await api.connect("box", enabled=False)
    await api.connect("azure_entra", tenant=api.other_tenant)

    response = await api.client.get("/api/v1/detection-proposals/coverage-gaps")

    assert response.status_code == 200, response.text
    assert response.json()["connected_connectors"] == ["aws_cloudtrail"]
