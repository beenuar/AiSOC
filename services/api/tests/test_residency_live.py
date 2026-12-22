"""Per-tenant data residency through the shipped app, on real PostgreSQL.

Covers what the setting promises: a tenant cannot enforce a region its
deployment's storage is outside; a BYOK endpoint, an archive bucket and a
portability export outside the region are refused; a model call from the API
is refused before it leaves and the route falls back as it does for an
air-gap refusal; and every refusal is counted in ``residency_violations``,
visible only to its tenant.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

URL = "/api/v1/governance/residency"


@pytest_asyncio.fixture
async def api(monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the residency proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered: {exc}")
        pytest.skip(f"no database at the configured URL ({type(exc).__name__})")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.core.config import settings
    from app.db.database import engine as app_engine
    from app.main import app

    monkeypatch.setattr(settings, "AISOC_DATA_REGION", "")
    monkeypatch.setattr(settings, "AISOC_LLM_REGION", "")
    monkeypatch.setattr(settings, "ARCHIVE_ALLOW_PRIVATE_ENDPOINTS", True)
    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    who = {"tenant": tenant}
    perms = {"settings:read", "settings:write", "lake:query"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=who["tenant"], role="admin", email="lead@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'res', :slug)"), {"id": t, "slug": "rs-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"{uid.hex[:6]}@example.test"},
        )

    async def violations(t: uuid.UUID) -> list[tuple[str, str, str]]:
        async with seed.connect() as conn:
            rows = (
                await conn.execute(
                    text("SELECT expected_region, actual_region, operation FROM residency_violations WHERE tenant_id = :t ORDER BY at"),
                    {"t": t},
                )
            ).all()
        return [tuple(r) for r in rows]

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, settings, who, tenant, other, perms, violations, seed
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def test_enforcing_needs_storage_in_region_and_shows_where_data_goes(api, monkeypatch) -> None:
    client, settings, _who, tenant, _other, perms, _violations, seed = api
    start = (await client.get(URL)).json()
    assert (start["dataRegion"], start["enforced"]) == (None, False)
    assert start["destinations"][0]["region"] is None, "an undeclared deployment region is unknown, not assumed"

    assert (await client.put(URL, json={"dataRegion": "Not A Region!", "enforced": False})).status_code == 422
    refused = await client.put(URL, json={"dataRegion": "eu", "enforced": True})
    assert refused.status_code == 422 and "AISOC_DATA_REGION" in refused.text

    monkeypatch.setattr(settings, "AISOC_DATA_REGION", "us-east-1")
    assert (await client.put(URL, json={"dataRegion": "eu", "enforced": True})).status_code == 422, "storage in the US is not EU"

    monkeypatch.setattr(settings, "AISOC_DATA_REGION", "eu-west-1")
    ok = await client.put(URL, json={"dataRegion": "EU", "enforced": True})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert (body["dataRegion"], body["enforced"]) == ("eu", True)
    storage, own_model = body["destinations"][0], body["destinations"][-1]
    assert (storage["region"], storage["inRegion"]) == ("eu-west-1", True)
    assert own_model["inRegion"] is False, "the deployment's model has no declared region"
    async with seed.connect() as conn:
        audit = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'governance.residency.update'"), {"t": tenant}
            )
        ).scalar_one()
    assert audit == 1
    perms.discard("settings:write")
    assert (await client.put(URL, json={"dataRegion": "us", "enforced": False})).status_code == 403


async def test_out_of_region_destinations_are_refused_and_counted(api, monkeypatch) -> None:
    client, settings, who, tenant, other, _perms, violations, _seed = api
    monkeypatch.setattr(settings, "AISOC_DATA_REGION", "eu-west-1")
    assert (await client.put(URL, json={"dataRegion": "eu", "enforced": True})).status_code == 200

    us = await client.put(
        "/api/v1/llm/credentials",
        json={
            "provider": "aws-bedrock",
            "api_key": "test-key-value",
            "model": "m",
            "base_url": "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1",
            "settings": {"region": "us-east-1"},
        },
    )
    assert us.status_code == 422 and "us-east-1" in us.text
    eu = await client.put(
        "/api/v1/llm/credentials",
        json={
            "provider": "aws-bedrock",
            "api_key": "test-key-value",
            "model": "m",
            "base_url": "https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1",
            "settings": {"region": "eu-central-1"},
        },
    )
    assert eu.status_code == 200, eu.text
    undeclared = await client.put("/api/v1/llm/credentials", json={"provider": "openai", "api_key": "test-key-value", "model": "m"})
    assert undeclared.status_code == 422 and "declares no region" in undeclared.text
    declared = await client.put(
        "/api/v1/llm/credentials",
        json={"provider": "openai", "api_key": "test-key-value", "model": "m", "settings": {"data_region": "eu"}},
    )
    assert declared.status_code == 200, declared.text

    archive = {
        "enabled": True,
        "s3_endpoint": "http://10.1.2.3:9000",
        "s3_bucket": "aisoc-archive",
        "s3_access_key": "a",
        "s3_secret_key": "b",
    }
    assert (await client.put("/api/v1/lake/archive-policy", json=archive | {"s3_region": "us-east-1"})).status_code == 422
    assert (await client.put("/api/v1/lake/archive-policy", json=archive)).status_code == 422, "no region cannot be shown in region"
    assert (await client.put("/api/v1/lake/archive-policy", json=archive | {"s3_region": "eu-west-3"})).status_code == 200

    now = datetime.now(UTC)
    export = {
        "range_start": (now - timedelta(days=40)).isoformat(),
        "range_end": (now - timedelta(days=35)).isoformat(),
        "s3_endpoint": "http://10.1.2.3:9000",
        "s3_bucket": "tenant-export",
        "s3_access_key": "a",
        "s3_secret_key": "b",
        "reason": "auditor request",
        "s3_region": "ap-southeast-2",
    }
    assert (await client.post("/api/v1/lake/portability-exports", json=export)).status_code == 422

    assert await violations(tenant) == [
        ("eu", "us-east-1", "BYOK model endpoint"),
        ("eu", "(unknown)", "BYOK model endpoint"),
        ("eu", "us-east-1", "archive export"),
        ("eu", "(unknown)", "archive export"),
        ("eu", "ap-southeast-2", "portability export"),
    ]
    listed = (await client.get(f"{URL}/violations")).json()["items"]
    assert len(listed) == 5 and listed[0]["operation"] == "portability export"
    who["tenant"] = other
    assert (await client.get(f"{URL}/violations")).json()["items"] == [], "another tenant's refusals are not visible"


async def test_a_model_call_from_the_api_is_refused_before_it_leaves(api, monkeypatch) -> None:
    client, settings, _who, tenant, _other, _perms, violations, _seed = api
    monkeypatch.setattr(settings, "AISOC_DATA_REGION", "eu-west-1")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key-value")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    # A closed local port: an allowed call fails at once instead of travelling.
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.delenv("AISOC_AIRGAPPED", raising=False)
    assert (await client.put(URL, json={"dataRegion": "eu", "enforced": True})).status_code == 200

    sent: list[str] = []
    real_send = httpx.AsyncClient.send

    async def _record(self, request, **kwargs):  # noqa: ANN001, ANN003
        if request.url.host != "testserver":
            sent.append(str(request.url))
        return await real_send(self, request, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "send", _record)
    created = await client.post("/api/v1/hunts", json={"title": "Beaconing", "hypothesis": "A host beacons to a rare domain nightly"})
    assert created.status_code == 201, created.text
    assert created.json()["query_kql"], "the deterministic queries stand in, as for an air-gap refusal"
    assert sent == [], "nothing went to a model endpoint"
    assert ("eu", "(unknown)", "model call") in await violations(tenant)

    # With the deployment's model declared in region the call is allowed through
    # the gate (it then fails to connect here, and the route still falls back).
    monkeypatch.setattr(settings, "AISOC_LLM_REGION", "eu-central-1")
    again = await client.post("/api/v1/hunts", json={"title": "Beaconing 2", "hypothesis": "A host beacons to a rare domain nightly"})
    assert again.status_code == 201
    assert sent, "an in-region call is attempted"
