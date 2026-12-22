"""Community rule precision, end to end through the shipped app on real PostgreSQL.

One process plays both parts: a deployment whose tenants opt in or not, and
the collector other deployments publish to. The deployment's exchange talks
to the collector over HTTP (the app's own routes, through an ASGI transport),
so what is asserted is what crosses the wire: only shipped rule keys and
counts, only from opted-in tenants, only at the floor; and pooled figures
published only once enough deployments contribute.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

pytestmark = pytest.mark.asyncio

BASE = "/api/v1/community/precision"
SHIPPED = "det-application-001"
SHIPPED_KEY = "sql-injection-attempt"
THIN = "det-application-002"
IMPORTED = "sigmahq-sigma-002bdb95-0cf1-46a6-9e08-d38c128a6127"
CUSTOM = "acme-custom-vpn-rule"


@pytest_asyncio.fixture
async def env(monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the community precision proof requires live PostgreSQL")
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

    monkeypatch.setattr(settings, "AISOC_COMMUNITY_PRECISION_COLLECTOR", True)
    monkeypatch.setattr(settings, "AISOC_COMMUNITY_PRECISION_URL", "http://collector.test")
    contributor = "contributor-" + uuid.uuid4().hex
    monkeypatch.setattr(settings, "AISOC_COMMUNITY_PRECISION_TOKEN", contributor)
    monkeypatch.setattr(settings, "AISOC_COMMUNITY_PRECISION_COLLECTOR_TOKENS", f"someone-else, {contributor}")
    opted, quiet, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    who = {"tenant": opted}
    perms = {"settings:read", "settings:write", "alerts:read"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=who["tenant"], role="admin", email="lead@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        # These tables are process-wide; start each run from a known state.
        await conn.execute(text("DELETE FROM aisoc_precision_sharing"))
        await conn.execute(text("DELETE FROM aisoc_community_precision_submissions"))
        await conn.execute(text("DELETE FROM aisoc_precision_deployment"))
        for t in (opted, quiet):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'cp', :slug)"), {"id": t, "slug": "cp-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": opted, "e": f"{uid.hex[:6]}@example.test"},
        )

        async def alerts(t: uuid.UUID, rule: str, dispositions: list[str]) -> None:
            for d in dispositions:
                await conn.execute(
                    text(
                        "INSERT INTO alerts (id, tenant_id, title, severity, status, rule_id, rule_name, disposition) "
                        "VALUES (:id, :t, 'x', 'medium', 'closed', :r, :r, :d)"
                    ),
                    {"id": uuid.uuid4(), "t": t, "r": rule, "d": d},
                )

        await alerts(opted, SHIPPED, ["true_positive"] * 4 + ["false_positive"] * 2)
        await alerts(opted, THIN, ["false_positive", "true_positive"])
        await alerts(opted, IMPORTED, ["benign_true_positive"] * 5)
        await alerts(opted, CUSTOM, ["false_positive"] * 10)
        await alerts(quiet, SHIPPED, ["false_positive"] * 10)

    sessions = async_sessionmaker(seed, class_=AsyncSession, expire_on_commit=False)
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            # What the deployment's exchange uses to reach the collector.
            collector = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://collector.test", headers={"Authorization": f"Bearer {contributor}"}
            )
            yield client, collector, sessions, settings, who, opted, quiet, perms, seed
            await collector.aclose()
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def _exchange(sessions, collector) -> dict:
    from app.services import community_precision as cp

    async with sessions() as db:
        result = await cp.exchange(db, client=collector)
        await db.commit()
    return result


async def test_only_opted_in_counts_on_shipped_rules_leave_and_pool_at_three(env) -> None:
    client, collector, sessions, _settings, who, opted, quiet, _perms, seed = env
    assert (await client.get(f"{BASE}/sharing")).json()["enabled"] is False
    preview = (await client.get(f"{BASE}/preview")).json()
    assert {r["rule"] for r in preview["rules"]} == {SHIPPED_KEY, "xss-attempt", IMPORTED}, "the tenant's own rule is never a candidate"

    nothing = await _exchange(sessions, collector)
    assert (nothing["published"], nothing["fetched"]) == (False, True), "no tenant opted in: nothing is sent"

    assert (await client.put(f"{BASE}/sharing", json={"enabled": True})).json()["enabled"] is True
    sent = await _exchange(sessions, collector)
    assert sent == {"published": True, "fetched": True}
    async with seed.connect() as conn:
        (stored,) = (await conn.execute(text("SELECT rules FROM aisoc_community_precision_submissions"))).scalars().all()
    assert stored == [
        {"rule": IMPORTED, "decided": 5, "falsePositives": 0, "validDetections": 5},
        {"rule": SHIPPED_KEY, "decided": 6, "falsePositives": 2, "validDetections": 4},
    ], "the quiet tenant's ten false positives, the thin rule and the custom rule stay home"
    assert (await client.get(BASE)).status_code == 401, "the pooled figures need a contributor token"
    assert (await collector.get(BASE)).json()["rules"] == [], "one deployment is not published"

    for valid, fp in ((9, 1), (5, 5)):
        other = {
            "deploymentId": str(uuid.uuid4()),
            "windowDays": 30,
            "rules": [{"rule": SHIPPED_KEY, "decided": valid + fp, "falsePositives": fp, "validDetections": valid}],
        }
        assert (await collector.post(f"{BASE}/submissions", json=other)).status_code == 202
    pooled = (await collector.get(BASE)).json()["rules"]
    assert pooled == [
        {"rule": SHIPPED_KEY, "deployments": 3, "decided": 26, "falsePositives": 8, "validDetections": 18, "precision": round(18 / 26, 4)}
    ]

    await _exchange(sessions, collector)
    overlay = {i["ruleId"]: i for i in (await client.get(f"{BASE}/rules")).json()["items"]}
    assert overlay[SHIPPED]["precision"] == round(4 / 6, 4)
    assert overlay[SHIPPED]["community"] == {"precision": round(18 / 26, 4), "deployments": 3, "decided": 26}
    assert overlay[CUSTOM]["communityKey"] is None and overlay[CUSTOM]["community"] is None

    who["tenant"] = quiet
    quiet_overlay = {i["ruleId"]: i for i in (await client.get(f"{BASE}/rules")).json()["items"]}
    assert quiet_overlay[SHIPPED]["precision"] == 0.0, "each tenant sees its own figure beside the pooled one"


async def test_the_collector_takes_only_shipped_rules_at_the_floor(env) -> None:
    client, collector, _sessions, settings, _who, opted, _quiet, perms, seed = env
    dep = str(uuid.uuid4())

    def body(rule: str, decided: int, fp: int, valid: int) -> dict:
        return {
            "deploymentId": dep,
            "windowDays": 30,
            "rules": [{"rule": rule, "decided": decided, "falsePositives": fp, "validDetections": valid}],
        }

    for bad, why in (
        (body(CUSTOM, 10, 1, 9), "not a shipped corpus rule"),
        (body(SHIPPED_KEY, 3, 1, 2), "sharing floor"),
        (body(SHIPPED_KEY, 6, 5, 5), "inconsistent"),
        ({"deploymentId": "x", "windowDays": 30, "rules": []}, "UUID"),
    ):
        resp = await collector.post(f"{BASE}/submissions", json=bad)
        assert resp.status_code == 422 and why in resp.text, (bad, resp.text)

    unsigned = await client.post(f"{BASE}/submissions", json=body(SHIPPED_KEY, 6, 1, 5))
    assert unsigned.status_code == 401, "no contributor token, no submission"
    forged = await client.post(f"{BASE}/submissions", json=body(SHIPPED_KEY, 6, 1, 5), headers={"Authorization": "Bearer guessed"})
    assert forged.status_code == 401
    settings.AISOC_COMMUNITY_PRECISION_COLLECTOR = False
    assert (await collector.post(f"{BASE}/submissions", json=body(SHIPPED_KEY, 6, 1, 5))).status_code == 404
    assert (await collector.get(BASE)).status_code == 404

    assert (await client.put(f"{BASE}/sharing", json={"enabled": True})).status_code == 200
    async with seed.connect() as conn:
        audit = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'community_precision.sharing.update'"), {"t": opted}
            )
        ).scalar_one()
    assert audit == 1
    perms.discard("settings:write")
    assert (await client.put(f"{BASE}/sharing", json={"enabled": False})).status_code == 403
    perms.discard("settings:read")
    assert (await client.get(f"{BASE}/preview")).status_code == 403
