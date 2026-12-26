"""Exercise both SLA dashboard saves against the migrated schema and audit middleware."""

from __future__ import annotations

import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import sla
from app.db import rls
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.services.sla import DEFAULT_KPI_BAR_TARGETS
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.parametrize("service_key", [False, True])
async def test_sla_saves_record_effective_targets_once_per_request(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        tenant if service_key else actor,
        tenant,
        "api_service" if service_key else "admin",
        "api-key:fixture" if service_key else f"{actor}@example.test",
        scopes=["sla:write", "sla:read"],
        api_key_prefix="fixture",
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, user)

    monkeypatch.setattr(sla.get_settings(), "AISOC_FEATURE_KPI_BAR", True)
    app = FastAPI()
    app.include_router(sla.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.connect() as conn:
            # Both writers commit into savepoints. Closing the connection rolls back all fixtures.
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'SLA', :s)"), {"t": tenant, "s": tenant.hex})
            if not service_key:
                await conn.execute(
                    text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                    {"u": actor, "t": tenant, "e": user.email},
                )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            first = {"mttd_target": 10, "mttr_target": 30, "mttc_target": 90}
            second = {**first, "mttd_target": 8}
            kpi = {"false_positive_rate_max_pct": 3.5}
            extra = {"alert_to_incident_ratio_min": 40.0}
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver/api/v1/sla/") as client:
                for targets in (first, second):
                    response = await client.put("config/critical", json=targets)
                    assert response.status_code == 200, response.text
                config_id = response.json()["id"]
                for patch in (kpi, extra):
                    response = await client.put("kpi-targets", json=patch)
                    assert response.status_code == 200, response.text
                _observed_1 = await client.get("kpi-targets")
                assert _observed_1.json() == {**DEFAULT_KPI_BAR_TARGETS, **kpi, **extra}

            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [(r.action, r.resource_id, r.changes) for r in rows] == [
                    ("sla.config.update", config_id, {"severity": "critical", **first}),
                    ("sla.config.update", config_id, {"severity": "critical", **second}),
                    ("sla.kpi_targets.update", str(tenant), {**DEFAULT_KPI_BAR_TARGETS, **kpi}),
                    ("sla.kpi_targets.update", str(tenant), {**DEFAULT_KPI_BAR_TARGETS, **kpi, **extra}),
                ]
                for row in rows:
                    assert (row.actor_id, row.actor_email) == (None if service_key else actor, user.email)
                    assert row.metadata_ is not None
                    assert row.metadata_["api_key_prefix"] == "fixture"
    finally:
        await engine.dispose()
