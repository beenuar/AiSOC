"""Exercise investigation close, summary regeneration and export on a migrated database."""

from __future__ import annotations

import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import investigations
from app.db import rls
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.investigation import InvestigationArtifact
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.parametrize("service_key", [False, True])
async def test_close_and_regeneration_audit_distinct_summaries_once(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    tenant, actor, run = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(
        tenant if service_key else actor,
        tenant,
        "api_service" if service_key else "admin",
        "api-key:operator" if service_key else f"{actor}@example.test",
        scopes=["cases:read", "cases:write"],
        api_key_prefix="operator",
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, principal)

    app = FastAPI()
    app.include_router(investigations.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator

    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.connect() as conn:
            # Keep both writers under the test connection's outer rollback.
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'audit', :s)"), {"t": tenant, "s": tenant.hex})
            if not service_key:
                await conn.execute(
                    text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                    {"id": actor, "t": tenant, "e": principal.email},
                )
            await conn.execute(
                text("INSERT INTO investigation_runs (id, tenant_id, case_id, status) VALUES (:id, :t, 'sample case', 'completed')"),
                {"id": run, "t": tenant},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            monkeypatch.setattr(rls, "AsyncSessionLocal", sessions)
            monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", sessions)

            path = f"/api/v1/investigations/{run}"
            artifacts = []
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                for operation in ("close", "regenerate_summary"):
                    response = await client.post(
                        f"{path}/close", json={"analyst_note": "Internal note"}, headers={"x-request-id": operation}
                    )
                    assert response.status_code == 200
                    assert response.json()["status"] == "closed"
                    artifacts.append(response.json()["artifact_id"])
                pdf = await client.get(f"{path}/summary.pdf", headers={"x-request-id": "export"})
                assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")

            async with sessions() as db:
                stored = await db.scalars(select(InvestigationArtifact.id).where(InvestigationArtifact.run_id == run))
                assert len(set(artifacts)) == 2
                assert set(artifacts) == {str(value) for value in stored}
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [row.action for row in rows] == ["investigation.close", "investigation.close", "investigation.export"]
                assert rows[0].changes == {"operation": "close", "artifact_id": artifacts[0]}
                assert rows[1].changes == {"operation": "regenerate_summary", "artifact_id": artifacts[1]}
                assert rows[2].changes == {"format": "summary.pdf"}
                for row, operation in zip(rows, ("close", "regenerate_summary", "export"), strict=True):
                    assert (row.resource, row.resource_id) == ("investigation_run", str(run))
                    assert (row.actor_id, row.actor_email) == (None if service_key else actor, principal.email)
                    assert row.metadata_ is not None
                    assert row.metadata_["api_key_prefix"] == "operator"
                    assert row.metadata_["request_id"] == operation
    finally:
        await engine.dispose()
