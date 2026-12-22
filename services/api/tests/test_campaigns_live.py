"""A campaign is the attack story fusion linked, read whole, in one tenant.

Drives `GET /api/v1/campaigns` and `GET /api/v1/campaigns/{chain_id}` through
the shipped app as the runtime role. Tenant A has a story over three days on
two hosts, one alert of which sits in a case, and a one-alert story. Tenant B
has alerts under the same `chain_id`, which must never appear in A's view.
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
CHAIN = "chain-7f3a"

#: (title, severity, status, hours after the start, position, stage, hosts, users)
STORY = (
    ("Phishing link clicked", "medium", "resolved", 0, 1, "initial-access", ["WS-17"], ["dana"]),
    ("Encoded PowerShell", "high", "new", 6, 2, "execution", ["WS-17"], ["dana"]),
    ("Credential dumping", "critical", "investigating", 30, 3, "credential-access", ["WS-17"], ["dana"]),
    ("Remote service on DC", "high", "new", 70, 4, "lateral-movement", [{"name": "DC-01"}], ["svc-backup"]),
)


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
    ids: list[uuid.UUID] = []
    start = "now() - interval '4 days'"
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'campaigns', :slug)"), {"id": t, "slug": f"cmp-{t.hex}"}
            )
        for title, severity, status, hours, position, stage, hosts, users in STORY:
            alert_id = uuid.uuid4()
            ids.append(alert_id)
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, status, event_time, chain_id, chain_position, "
                    "chain_stage, affected_hosts, affected_users) VALUES (:id, :t, :title, :sev, :status, "
                    f"{start} + make_interval(hours => :h), :chain, :pos, :stage, CAST(:hosts AS jsonb), CAST(:users AS jsonb))"
                ),
                {
                    "id": alert_id,
                    "t": tenant,
                    "title": title,
                    "sev": severity,
                    "status": status,
                    "h": hours,
                    "chain": CHAIN,
                    "pos": position,
                    "stage": stage,
                    "hosts": json.dumps(hosts),
                    "users": json.dumps(users),
                },
            )
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, event_time, chain_id, chain_position, chain_stage) "
                "VALUES (:t, 'lonely', 'low', now(), 'chain-single', 1, 'discovery')"
            ),
            {"t": tenant},
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, event_time, chain_id, chain_position, chain_stage) "
                "VALUES (:t, 'other tenant secret', 'critical', now(), :chain, 1, 'impact'), "
                "       (:t, 'other tenant secret 2', 'critical', now(), :chain, 2, 'impact')"
            ),
            {"t": other, "chain": CHAIN},
        )
        await conn.execute(
            text("INSERT INTO aisoc_cases (tenant_id, title, alert_ids) VALUES (:t, 'Dana workstation compromise', CAST(:ids AS uuid[]))"),
            {"t": tenant, "ids": [str(ids[1])]},
        )

    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="analyst",
        email="campaigns@example.test",
        resolved_permissions=frozenset({"alerts:read"}),
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for t in (tenant, other):
                await conn.execute(text("DELETE FROM aisoc_cases WHERE tenant_id = :t"), {"t": t})
                await conn.execute(text("DELETE FROM alerts WHERE tenant_id = :t"), {"t": t})
        await owner.dispose()


async def test_the_list_holds_multi_alert_stories_only(api) -> None:
    response = await api.get("/api/v1/campaigns", params={"days": 30})
    assert response.status_code == 200, response.text
    campaigns = {c["chain_id"]: c for c in response.json()["campaigns"]}
    assert set(campaigns) == {CHAIN}, "a one-alert story was listed as a campaign"
    story = campaigns[CHAIN]
    assert story["alerts"] == 4, "another tenant's alerts under the same chain id were counted"
    assert story["open_alerts"] == 3
    assert story["multi_day"] is True
    assert story["highest_severity"] == "critical"


async def test_one_campaign_reads_in_order_with_its_stages_and_case(api) -> None:
    response = await api.get(f"/api/v1/campaigns/{CHAIN}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert [a["title"] for a in body["alerts"]] == [s[0] for s in STORY]
    assert [s["stage"] for s in body["stages_reached"]] == ["initial-access", "execution", "credential-access", "lateral-movement"]
    assert body["hosts"] == ["WS-17", "DC-01"]
    assert body["cases"] == [{"id": body["cases"][0]["id"], "title": "Dana workstation compromise"}]
    assert "other tenant" not in json.dumps(body)


async def test_the_narrative_says_only_what_the_rows_show(api) -> None:
    body = (await api.get(f"/api/v1/campaigns/{CHAIN}")).json()
    text_ = body["narrative"]
    assert "(3 days)" in text_
    assert "4 linked alerts involved hosts WS-17 and DC-01 and users dana and svc-backup" in text_
    assert "reached initial-access, execution, credential-access and lateral-movement" in text_
    assert 'The most severe was critical: "Credential dumping".' in text_
    assert "1 of 4 alerts are resolved and 3 remain open." in text_
    assert "Cases holding these alerts: Dana workstation compromise." in text_
    assert body["disclaimer"].endswith("not a confirmed account of what caused what.")


async def test_another_tenants_story_is_not_found(api) -> None:
    response = await api.get("/api/v1/campaigns/chain-that-is-not-ours")
    assert response.status_code == 404
