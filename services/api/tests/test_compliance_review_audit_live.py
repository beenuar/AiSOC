"""Exercise evidence reviews through the API and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine


async def test_each_review_records_the_saved_decision_once() -> None:
    runtime = os.environ.get("DATABASE_URL", "")
    if "postgres" not in runtime:
        pytest.skip("requires PostgreSQL with the API migration chain")

    from app.core.security import create_access_token
    from app.db.database import engine
    from app.main import app
    from app.models.audit import AuditLog

    owner = create_async_engine(os.environ.get("DATABASE_MIGRATION_URL") or runtime)
    tenant, actor, evidence = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    email = f"review-{actor.hex}@example.test"
    try:
        # Audit rows are append-only, so use a fresh tenant for each run.
        async with AsyncSession(owner) as db:
            try:
                await db.execute(text("SELECT 1"))
            except OSError as exc:
                pytest.skip(f"PostgreSQL unavailable: {exc}")
            await db.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Review', :slug)"),
                {"t": tenant, "slug": f"review-{tenant.hex}"},
            )
            await db.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active, is_verified) "
                    "VALUES (:u, :t, :email, :email, 'x', 'admin', TRUE, TRUE)"
                ),
                {"u": actor, "t": tenant, "email": email},
            )
            await db.execute(
                text(
                    "INSERT INTO aisoc_compliance_evidence (id, tenant_id, framework, control_id, summary, raw_payload) "
                    "VALUES (:e, :t, 'SOC2', 'CC7.2', 'Quarterly review', '{\"detail\":\"example\"}')"
                ),
                {"e": evidence, "t": tenant},
            )
            await db.commit()

            token = create_access_token({"sub": str(actor)})
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                for decision in ("accepted", "rejected"):
                    response = await client.post(
                        f"/api/v1/compliance/evidence/{evidence}/review",
                        headers={"Authorization": f"Bearer {token}", "X-Request-ID": decision},
                        json={"decision": decision, "reviewer": "Review team"},
                    )
                    assert response.status_code == 200, response.text
                    assert response.json()["status"] == decision

            rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
            assert len(rows) == 2
            for row, decision in zip(rows, ("accepted", "rejected"), strict=True):
                assert row.action == "compliance:review_evidence"
                assert row.resource == "compliance_evidence"
                assert row.resource_id == str(evidence)
                assert (row.actor_id, row.actor_email) == (actor, email)
                assert row.changes == {"status": decision}
                assert row.metadata_["request_id"] == decision
            assert rows[0].entry_hash and rows[1].prev_hash == rows[0].entry_hash
    finally:
        await owner.dispose()
        await engine.dispose()
