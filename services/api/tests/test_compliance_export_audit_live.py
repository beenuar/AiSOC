"""Exercise evidence export and its audit history against a migrated PostgreSQL."""

from __future__ import annotations

import csv
import io
import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints import compliance_framework
from app.db import database
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.parametrize("service", [False, True])
async def test_only_generated_evidence_files_are_audited(service: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=tenant if service else actor,
        tenant_id=tenant,
        role="api_service" if service else "analyst",
        email=f"export-{actor.hex}@example.test",
        resolved_permissions=frozenset({"reports:read"}),
        scopes=["reports:read"] if service else None,
        api_key_prefix="export-test" if service else None,
    )

    async def operator(request: Request) -> CurrentUser:
        request.state.aisoc_authenticated_principal = user
        return user

    app = FastAPI()
    app.include_router(compliance_framework.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    try:
        async with engine.connect() as conn:
            # Roll back the fixture and audit rows together when this connection closes.
            await conn.begin()
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Exports', :s)"), {"t": tenant, "s": tenant.hex})
            if not service:
                await conn.execute(
                    text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                    {"u": actor, "t": tenant, "e": user.email},
                )
            await conn.execute(
                text(
                    "INSERT INTO aisoc_compliance_evidence (tenant_id, framework, control_id, summary, payload_hash) "
                    "VALUES (:t, 'SOC2', 'CC6.1', 'Internal evidence', 'fixture-a'), "
                    "(:t, 'SOC2', 'CC7.2', 'Review, pending', 'fixture-b')"
                ),
                {"t": tenant},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver/api/v1/compliance/") as client:
                _observed_1 = await client.get("unknown/export")
                assert _observed_1.status_code == 404
                csv_file = await client.get("soc-2/export", headers={"X-Request-ID": "csv-export"})
                assert csv_file.status_code == 200
                assert csv_file.headers["content-type"].startswith("text/csv")
                assert len(list(csv.DictReader(io.StringIO(csv_file.text)))) == 2
                json_file = await client.get("pci_dss/export?fmt=json", headers={"X-Request-ID": "json-export"})
                assert json_file.status_code == 200
                assert json_file.json()["evidence"] == []

            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [(r.resource_id, r.changes) for r in rows] == [
                    ("SOC2", {"format": "csv", "evidence_count": 2}),
                    ("PCI-DSS", {"format": "json", "evidence_count": 0}),
                ]
                for row, request_id in zip(rows, ("csv-export", "json-export"), strict=True):
                    assert (row.action, row.resource) == ("compliance:export_evidence", "compliance_framework")
                    assert row.actor_id == (None if service else actor)
                    assert row.actor_email == user.email
                    assert row.metadata_ is not None
                    assert row.metadata_["request_id"] == request_id
                    assert row.metadata_.get("api_key_prefix") == user.api_key_prefix
                    assert row.entry_hash
    finally:
        await engine.dispose()
