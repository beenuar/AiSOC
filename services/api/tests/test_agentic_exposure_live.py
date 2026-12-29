"""Agent-reachable exposure, scored from a tenant's own inventory, on real PostgreSQL.

Seeds external assets, the internal assets they resolve to and those assets'
vulnerability findings for one tenant (and an exposed host for another, which
must not count), then reads the score through the shipped app.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


async def _seed_engine():  # noqa: ANN202 - an AsyncEngine, or a skip
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the agent-reachable exposure proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if REQUIRED:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")
    return seed


@pytest_asyncio.fixture
async def world():
    seed = await _seed_engine()
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, empty, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    async with seed.begin() as conn:
        for t in (tenant, other, empty):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'exp', :s)"), {"id": t, "s": "ex-" + t.hex})

        async def external(t: uuid.UUID, kind: str, value: str, meta: dict) -> None:
            await conn.execute(
                text(
                    "INSERT INTO external_assets (id, tenant_id, asset_type, value, metadata_json) "
                    "VALUES (:id, :t, :k, :v, CAST(:m AS jsonb))"
                ),
                {"id": uuid.uuid4(), "t": t, "k": kind, "v": value, "m": json.dumps(meta)},
            )

        async def asset(name: str, *, ips: list[str], fqdn: str | None, criticality: str) -> uuid.UUID:
            aid = uuid.uuid4()
            await conn.execute(
                text("INSERT INTO assets (id, tenant_id, name, fqdn, ip_addresses, criticality) VALUES (:id, :t, :n, :f, :ips, :c)"),
                {"id": aid, "t": tenant, "n": name, "f": fqdn, "ips": ips, "c": criticality},
            )
            return aid

        async def vuln(aid: uuid.UUID, cve: str, *, cvss: float, epss: float, exploited: bool, fixed: bool = False) -> None:
            await conn.execute(
                text(
                    "INSERT INTO asset_vulnerabilities (id, tenant_id, asset_id, cve_id, title, severity, cvss_score, "
                    "epss_score, is_exploited, source, remediated_at) "
                    "VALUES (:id, :t, :a, :cve, :cve, 'high', :cvss, :epss, :x, 'scanner', :r)"
                ),
                {
                    "id": uuid.uuid4(),
                    "t": tenant,
                    "a": aid,
                    "cve": cve,
                    "cvss": cvss,
                    "epss": epss,
                    "x": exploited,
                    "r": datetime.now(UTC) if fixed else None,
                },
            )

        # An inference server answering on its default port, on a host with an
        # exploited, unremediated finding, that the inventory calls critical.
        await external(tenant, "ip", "198.51.100.10", {"ports": [11434, 443]})
        gpu = await asset("gpu-01", ips=["198.51.100.10"], fqdn=None, criticality="critical")
        await vuln(gpu, "CVE-2024-0001", cvss=9.8, epss=0.9, exploited=True)
        await vuln(gpu, "CVE-2024-0002", cvss=9.8, epss=0.9, exploited=True, fixed=True)  # remediated: ignored
        # SSH only.
        await external(tenant, "ip", "198.51.100.11", {"ports": [22]})
        # A web application resolved by name, with a medium finding.
        await external(tenant, "web_service", "https://shop.example.com", {})
        shop = await asset("shop", ips=[], fqdn="shop.example.com", criticality="medium")
        await vuln(shop, "CVE-2024-0003", cvss=5.0, epss=0.01, exploited=False)
        # A bare domain: internet-facing, nothing listening that we know of.
        await external(tenant, "domain", "example.com", {})
        # Another tenant's open Docker API must never appear.
        await external(other, "ip", "203.0.113.5", {"ports": [2375]})

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uid, tenant_id=t, role="analyst", email="e@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, as_user, {"tenant": tenant, "other": other, "empty": empty}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            for table in ("asset_vulnerabilities", "assets", "external_assets"):
                await conn.execute(
                    text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b, :c)"),  # noqa: S608
                    {"a": tenant, "b": other, "c": empty},
                )
            await conn.execute(text("DELETE FROM tenants WHERE id IN (:a, :b, :c)"), {"a": tenant, "b": other, "c": empty})
        await seed.dispose()


async def test_assets_are_ranked_by_what_an_agent_gets_from_reaching_them(world) -> None:
    client, _as_user, _ids = world
    body = (await client.get("/api/v1/agentic/exposure")).json()
    by_value = {a["value"]: a for a in body["assets"]}
    # Equal scores break by value, so the order is stable between reads.
    assert list(by_value) == ["198.51.100.10", "198.51.100.11", "https://shop.example.com", "example.com"]

    gpu = by_value["198.51.100.10"]
    # 1 internet-facing + 4 inference server + 2 web + 5 exploited + 3 critical CVSS + 2 EPSS + 3 critical asset.
    assert gpu["score"] == 20
    assert gpu["band"] == "critical"
    assert gpu["matched_asset"]["name"] == "gpu-01"
    reasons = {r["factor"]: r for r in gpu["reasons"]}
    assert reasons["ai_service_unauthenticated_by_default"]["points"] == 4
    assert "Ollama" in reasons["ai_service_unauthenticated_by_default"]["detail"]
    assert reasons["exploited_vulnerability"]["detail"] == "CVE-2024-0001"
    assert sum(r["points"] for r in gpu["reasons"]) == gpu["score"]

    assert by_value["198.51.100.11"]["score"] == 4  # 1 + 3 remote access
    assert by_value["https://shop.example.com"]["score"] == 4  # 1 + 2 web + 1 medium criticality, no points for a CVSS 5
    assert by_value["https://shop.example.com"]["matched_asset"]["name"] == "shop"
    assert by_value["example.com"]["score"] == 1
    assert by_value["example.com"]["band"] == "low"

    assert body["summary"] == {
        "assets_scored": 4,
        "by_band": {"critical": 1, "high": 0, "medium": 2, "low": 1},
        "matched_to_inventory": 2,
        "with_vulnerability_data": True,
    }
    assert "203.0.113.5" not in by_value


async def test_a_tenant_with_no_inventory_is_told_how_to_get_one(world) -> None:
    client, as_user, ids = world
    as_user(ids["empty"])
    body = (await client.get("/api/v1/agentic/exposure")).json()
    assert body["assets"] == []
    assert body["summary"]["assets_scored"] == 0
    assert body["summary"]["with_vulnerability_data"] is False
    assert "attack surface" in body["next_step"].lower()


async def test_another_tenant_sees_only_its_own_exposure(world) -> None:
    client, as_user, ids = world
    as_user(ids["other"])
    body = (await client.get("/api/v1/agentic/exposure")).json()
    assert [a["value"] for a in body["assets"]] == ["203.0.113.5"]
    docker = body["assets"][0]
    assert {r["factor"] for r in docker["reasons"]} == {"internet_facing", "service_unauthenticated_by_default"}
    assert docker["score"] == 5


async def test_limit_bounds_the_list_but_not_the_summary(world) -> None:
    client, _as_user, _ids = world
    body = (await client.get("/api/v1/agentic/exposure", params={"limit": 1})).json()
    assert len(body["assets"]) == 1
    assert body["summary"]["assets_scored"] == 4
