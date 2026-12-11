"""Compliance evidence collection through HTTP and real PostgreSQL.

``POST /api/v1/compliance/{framework}/collect`` wrote each automated
attestation with ``evidence_kind = 'automated'``. Migration 013 constrains that
column to ``alert | log | screenshot | attestation | policy | runbook | other``,
so the first automatable control in every framework raised a check violation
and the console's "Collect evidence" button answered 500 for SOC2, ISO27001,
NIST-CSF, HIPAA and PCI-DSS alike. The existing route tests read the handler's
source text, which is why none of them could see it.

These run the real router against the migrated schema as the runtime role.
Only the authenticated principal is supplied by the fixture.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints.compliance_framework import FRAMEWORKS, router
from app.db.database import get_db
from fastapi import FastAPI
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@dataclass
class ComplianceAPI:
    client: httpx.AsyncClient
    db: AsyncSession
    tenant: uuid.UUID

    async def collect(self, framework: str) -> httpx.Response:
        return await self.client.post(f"/api/v1/compliance/{framework}/collect")

    async def enrol_passkey(self, *, revoked: bool = False) -> None:
        user = uuid.uuid4()
        await bind_tenant(self.db, self.tenant)
        await self.db.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :email, :email, 'x')"),
            {"id": user, "t": self.tenant, "email": f"{user.hex}@example.test"},
        )
        await self.db.execute(
            text(
                "INSERT INTO passkey_credentials (tenant_id, user_id, credential_id, public_key, device_name, revoked_at) "
                "VALUES (:t, :u, :cred, 'pk', 'Test key', CASE WHEN :revoked THEN now() END)"
            ),
            {"t": self.tenant, "u": user, "cred": f"cred-{user.hex}", "revoked": revoked},
        )
        await self.db.commit()

    async def evidence(self) -> list[dict[str, Any]]:
        rows = await self.db.execute(
            text(
                "SELECT framework, control_id, evidence_kind, status FROM aisoc_compliance_evidence "
                "WHERE tenant_id = :t ORDER BY framework, control_id"
            ),
            {"t": self.tenant},
        )
        return [dict(r) for r in rows.mappings()]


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
    tenant = uuid.uuid4()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            await db.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'Compliance collect test', :slug)"),
                {"id": tenant, "slug": f"compliance-collect-{tenant}"},
            )
            await db.commit()
            principal = CurrentUser(
                user_id=uuid.uuid4(),
                tenant_id=tenant,
                role="admin",
                email="compliance@example.test",
                resolved_permissions=frozenset({"reports:read", "reports:write"}),
            )
            app = FastAPI()
            app.include_router(router, prefix="/api/v1")
            app.dependency_overrides[get_current_user] = lambda: principal

            async def session():
                # The route's DBSession is the plain `get_db`, which commits on
                # success; a separate session per request mirrors that.
                async with factory() as request_db:
                    try:
                        yield request_db
                        await request_db.commit()
                    except Exception:
                        await request_db.rollback()
                        raise

            app.dependency_overrides[get_db] = session
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api.test") as client:
                    yield ComplianceAPI(client, db, tenant)
            finally:
                await db.rollback()
                await bind_tenant(db, tenant)
                await db.execute(text("DELETE FROM aisoc_compliance_evidence WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM passkey_credentials WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM users WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": tenant})
                await db.commit()
    finally:
        await engine.dispose()


@pytest.mark.parametrize("framework", sorted(FRAMEWORKS))
async def test_collect_writes_evidence_for_every_framework(api: ComplianceAPI, framework: str) -> None:
    response = await api.collect(framework)
    assert response.status_code == 201, response.text
    body = response.json()
    collected = [c["control_id"] for c in body["results"] if c["outcome"] == "collected"]
    assert body["collected"] == len(collected)

    rows = [r for r in await api.evidence() if r["framework"] == framework]
    assert [r["control_id"] for r in rows] == sorted(collected)
    # The column's own vocabulary: a platform attesting its own state is an
    # attestation, and it lands pending until a reviewer accepts it.
    assert {r["evidence_kind"] for r in rows} <= {"attestation"}
    assert {r["status"] for r in rows} <= {"pending"}


async def test_row_level_security_control_is_collected_on_soc2(api: ComplianceAPI) -> None:
    """CC6.1 reads pg_class and is true on any migrated schema, so it is the
    one attestation that must succeed on a fresh tenant. It is also the first
    automatable SOC2 control, which is where the check violation fired."""
    response = await api.collect("SOC2")
    assert response.status_code == 201, response.text
    outcomes = {c["control_id"]: c["outcome"] for c in response.json()["results"]}
    assert outcomes["CC6.1"] == "collected"

    detail = await api.client.get("/api/v1/compliance/SOC2")
    assert detail.status_code == 200, detail.text
    status = {c["control"]["control_id"]: c["latest_status"] for c in detail.json()["controls"]}
    assert status["CC6.1"] == "pending"


async def test_an_enrolled_passkey_is_attested(api: ComplianceAPI) -> None:
    """HIPAA 164.312(d) and PCI Req-8 counted rows in `webauthn_credentials`,
    a table no migration creates, so they reported no passkeys whatever the
    tenant had enrolled in `passkey_credentials`."""
    await api.enrol_passkey()
    await api.enrol_passkey(revoked=True)

    response = await api.collect("HIPAA")
    assert response.status_code == 201, response.text
    results = {c["control_id"]: c for c in response.json()["results"]}
    assert results["164.312(d)"]["outcome"] == "collected"
    assert results["164.312(d)"]["detail"] == "1 passkey credential(s) enrolled for this tenant."


async def test_a_tenant_without_passkeys_still_collects_the_rest_of_pci(api: ComplianceAPI) -> None:
    """Req-8 (passkeys) runs before Req-10 (audit log). The failed passkey
    query aborted the transaction, so Req-10 and the final commit failed with
    it and the whole PCI collect answered 500."""
    response = await api.collect("PCI-DSS")
    assert response.status_code == 201, response.text
    results = {c["control_id"]: c["outcome"] for c in response.json()["results"]}
    assert results["Req-8"] == "manual"
    assert "Req-10" in results
