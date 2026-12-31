"""``GET /system/usage-report``: anonymous counts the operator may choose to share.

Nothing is sent anywhere. The operator downloads the file, reads it, and posts
it if they want to tell the project how AiSOC is used. So the test is about
what the file holds: counts and connector types only, and nothing that names
the tenant, a person, a host or an address.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.core.config import settings
from app.main import app
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


async def _run(dsn: str, statements: list[tuple[str, dict]]) -> None:
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.begin() as conn:
            for sql, params in statements:
                await conn.execute(text(sql), params)
    finally:
        await engine.dispose()


@pytest.fixture
def seeded():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL")
        pytest.skip("needs live PostgreSQL (integration.yml)")
    try:
        asyncio.run(_run(dsn, [("SELECT 1", {})]))
    except Exception as exc:  # noqa: BLE001 - any failure to connect is "no database here"
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")
    tenant, other = uuid.uuid4(), uuid.uuid4()
    seed: list[tuple[str, dict]] = []
    for t, name in ((tenant, "Acme Secret Holdings"), (other, "Other")):
        seed.append(("INSERT INTO tenants (id, name, slug) VALUES (:id, :n, :s)", {"id": t, "n": name, "s": f"u-{t.hex}"}))
    for i, (ctype, enabled) in enumerate((("okta", True), ("okta", True), ("aws_cloudtrail", False))):
        seed.append(
            (
                "INSERT INTO connectors (tenant_id, name, connector_type, category, is_enabled) VALUES (:t, :n, :c, 'identity', :e)",
                {"t": tenant, "n": f"prod-{ctype}-host{i}.acme.internal", "c": ctype, "e": enabled},
            )
        )
    seed.append(("INSERT INTO connectors (tenant_id, name, connector_type, category) VALUES (:t, 'x', 'crowdstrike', 'edr')", {"t": other}))
    for _ in range(3):
        seed.append(("INSERT INTO alerts (tenant_id, title) VALUES (:t, 'jdoe@acme.com from 198.51.100.4')", {"t": tenant}))
    seed.append(("INSERT INTO alerts (tenant_id, title, created_at) VALUES (:t, 'old', now() - interval '60 days')", {"t": tenant}))
    asyncio.run(_run(dsn, seed))
    yield tenant
    cleanup: list[tuple[str, dict]] = []
    for t in (tenant, other):
        for table in ("alerts", "connectors"):
            cleanup.append((f"DELETE FROM {table} WHERE tenant_id = :t", {"t": t}))
        cleanup.append(("DELETE FROM tenants WHERE id = :t", {"t": t}))
    asyncio.run(_run(dsn, cleanup))


@pytest.fixture
def client(seeded):
    principal = CurrentUser(user_id=uuid.uuid4(), tenant_id=seeded, role="tenant_admin", email="admin@acme.com")
    app.dependency_overrides[get_current_user] = lambda: principal
    # `seeded` has already proved a database answers, so startup is quick.
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.pop(get_current_user, None)


def test_the_report_counts_this_tenant_only(client) -> None:
    response = client.get("/api/v1/system/usage-report")
    assert response.status_code == 200, response.text
    assert response.headers["content-disposition"].startswith('attachment; filename="aisoc-usage-report-')
    report = response.json()
    assert report["version"] == settings.VERSION
    assert report["connectors"] == {"aws_cloudtrail": {"configured": 1, "enabled": 0}, "okta": {"configured": 2, "enabled": 2}}
    assert report["alerts_last_30_days"] == 3
    assert "crowdstrike" not in report["connectors"], "another tenant's connector was counted"


def test_the_report_names_nobody(client) -> None:
    body = client.get("/api/v1/system/usage-report").text
    for leak in ("Acme Secret Holdings", "acme", "jdoe", "198.51.100.4", "prod-okta-host"):
        assert leak not in body.lower() if leak.islower() else leak not in body


def test_it_needs_settings_read(client) -> None:
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="viewer", email="v@example.invalid"
    )
    assert client.get("/api/v1/system/usage-report").status_code == 403
