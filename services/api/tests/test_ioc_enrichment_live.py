"""An enricher plugin can write its result back to the indicator it enriched.

Both plugin SDKs offer `patch_indicator`, which sent
`PATCH /api/v1/indicators/{id}`. That route never existed, so every enricher
that tried to record a finding got a 404. The route is now
`PATCH /api/v1/threat-intel/iocs/{id}`; this drives it through the shipped
app as the runtime role and reads the row back as the owner.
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
    ioc, foreign_ioc = uuid.uuid4(), uuid.uuid4()
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'ioc enrich', :slug)"), {"id": t, "slug": f"ioc-{t.hex}"}
            )
        for row_id, row_tenant in ((ioc, tenant), (foreign_ioc, other)):
            await conn.execute(
                text("""INSERT INTO threat_intel_iocs (id, tenant_id, ioc_type, value, context)
                        VALUES (:id, :t, 'ip', '203.0.113.7', CAST(:ctx AS jsonb))"""),
                {"id": row_id, "t": row_tenant, "ctx": json.dumps({"seen_by": "feed", "enrichments": {"geo": {"country": "NL"}}})},
            )
    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="analyst",
        email="enricher@example.test",
        resolved_permissions=frozenset({"threat_intel:read", "threat_intel:write"}),
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, owner, ioc, foreign_ioc
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for t in (tenant, other):
                await conn.execute(text("DELETE FROM threat_intel_iocs WHERE tenant_id = :t"), {"t": t})
        await owner.dispose()


async def _context(owner, ioc_id: uuid.UUID) -> dict:
    async with owner.connect() as conn:
        return (await conn.execute(text("SELECT context FROM threat_intel_iocs WHERE id = :id"), {"id": ioc_id})).scalar_one()


async def test_enrichment_is_merged_by_source_and_nothing_else_moves(api) -> None:
    client, owner, ioc, _ = api
    response = await client.patch(f"/api/v1/threat-intel/iocs/{ioc}", json={"enrichments": {"virustotal": {"malicious": 12}}})
    assert response.status_code == 200, response.text
    assert response.json()["id"] == str(ioc)
    assert await _context(owner, ioc) == {
        "seen_by": "feed",
        "enrichments": {"geo": {"country": "NL"}, "virustotal": {"malicious": 12}},
    }

    again = await client.patch(f"/api/v1/threat-intel/iocs/{ioc}", json={"enrichments": {"virustotal": {"malicious": 3}}})
    assert again.status_code == 200
    assert (await _context(owner, ioc))["enrichments"]["virustotal"] == {"malicious": 3}


async def test_the_indicator_reads_back_through_the_api(api) -> None:
    """The read routes answer with the same model, which declared its datetimes
    as strings and so failed response validation on every real row."""
    client, _, ioc, _ = api
    single = await client.get(f"/api/v1/threat-intel/iocs/{ioc}")
    assert single.status_code == 200, single.text
    assert single.json()["first_seen"]
    listed = await client.get("/api/v1/threat-intel/iocs")
    assert listed.status_code == 200, listed.text
    assert [row["id"] for row in listed.json()] == [str(ioc)]


async def test_another_tenants_indicator_is_not_found(api) -> None:
    client, owner, _, foreign_ioc = api
    response = await client.patch(f"/api/v1/threat-intel/iocs/{foreign_ioc}", json={"enrichments": {"x": {}}})
    assert response.status_code == 404
    assert "x" not in (await _context(owner, foreign_ioc))["enrichments"]


async def test_an_empty_or_oversized_enrichment_is_refused(api) -> None:
    client, _, ioc, _ = api
    assert (await client.patch(f"/api/v1/threat-intel/iocs/{ioc}", json={"enrichments": {}})).status_code == 422
    huge = {"vendor": {"report": "x" * 70_000}}
    assert (await client.patch(f"/api/v1/threat-intel/iocs/{ioc}", json={"enrichments": huge})).status_code == 413
