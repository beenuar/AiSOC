"""One AI attack agent across an MSSP's customers, on real PostgreSQL.

Provider P manages tenants A, B and E; provider Q manages C. The same agent
(one TLS fingerprint) hits A, then C, then B. In B it arrives under a second
fingerprint as well, from an address it also used against A. A second agent
hits A alone. E is never touched.

P's owner sees one agent across A and B, in the order it reached them, with E
as the customer it has not reached yet. Nothing about C, which belongs to
another provider, appears in any answer. P's operator, granted A alone, sees
nothing of B. Someone outside every organisation is refused.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")

SHARED_FP = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
SECOND_FP = "t13d1516h2_8daaf6152771_bbbbbbbbbbbb"
SHARED_IP = "203.0.113.50"


def _actor(key: str, *, fp: str = "", addresses: list[str], mode: str = "agentic") -> dict:
    return {
        "actor_key": key,
        "key_kind": "tls" if fp else "ip",
        "mode": mode,
        "score": 2.4 if mode == "agentic" else 0.4,
        "threshold": 2.0,
        "signals": [{"kind": "blocked_then_mutated", "label": "x", "detail": "retried", "weight": 2.4}] if mode == "agentic" else [],
        "addresses": addresses,
        "tls_fingerprint": fp,
        "requests_in_window": 200,
    }


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the portfolio cluster proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    owner_engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await owner_engine.dispose()
        if REQUIRED:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    t = {name: uuid.uuid4() for name in ("A", "B", "C", "E", "home_stranger")}
    org_p, org_q = uuid.uuid4(), uuid.uuid4()
    users = {name: uuid.uuid4() for name in ("owner", "operator", "stranger")}
    now = datetime.now(UTC)
    agent_fp = "fp:" + uuid.uuid4().hex[:16]
    second_fp_key = "fp:" + uuid.uuid4().hex[:16]
    lone_ip = "ip:198.51.100.9"

    async with owner_engine.begin() as conn:
        for name, tid in t.items():
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, :name, :slug)"),
                {"id": tid, "name": f"Customer {name}", "slug": f"cl-{name.lower()}-{tid.hex[:8]}"},
            )
        for name, uid in users.items():
            home = t["home_stranger"] if name == "stranger" else t["A"]
            await conn.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role) "
                    "VALUES (:id, :t, :email, :username, 'x', 'soc_analyst')"
                ),
                {"id": uid, "t": home, "email": f"{name}-{uid.hex[:8]}@cl.test", "username": f"{name}-{uid.hex[:8]}"},
            )
        await conn.execute(
            text(
                "INSERT INTO organizations (id, slug, name, home_tenant_id) VALUES "
                "(:p, :ps, 'Provider P', :a), (:q, :qs, 'Provider Q', NULL)"
            ),
            {"p": org_p, "q": org_q, "ps": f"cl-p-{org_p.hex[:8]}", "qs": f"cl-q-{org_q.hex[:8]}", "a": t["A"]},
        )
        await conn.execute(
            text("INSERT INTO organization_tenants (org_id, tenant_id) VALUES (:p, :a), (:p, :b), (:p, :e), (:q, :c)"),
            {"p": org_p, "q": org_q, "a": t["A"], "b": t["B"], "e": t["E"], "c": t["C"]},
        )
        await conn.execute(
            text("INSERT INTO organization_members (org_id, user_id, org_role) VALUES (:p, :owner, 'owner'), (:p, :op, 'operator')"),
            {"p": org_p, "owner": users["owner"], "op": users["operator"]},
        )
        await conn.execute(
            text("INSERT INTO organization_member_tenants (org_id, user_id, tenant_id) VALUES (:p, :op, :a)"),
            {"p": org_p, "op": users["operator"], "a": t["A"]},
        )

        async def alert(tenant: uuid.UUID, actor: dict, minutes_ago: int, *, synthetic: bool = False) -> None:
            at = now - timedelta(minutes=minutes_ago)
            await conn.execute(
                text(
                    "INSERT INTO alerts (tenant_id, title, severity, status, rule_id, enrichment_data, "
                    "event_time, first_seen, last_seen, created_at, is_synthetic) "
                    "VALUES (:t, 'agent', 'high', 'new', 'agentic-tempo', CAST(:e AS jsonb), :at, :at, :at, :at, :syn)"
                ),
                {"t": tenant, "e": json.dumps({"agentic_actor": actor}), "at": at, "syn": synthetic},
            )

        await alert(t["A"], _actor(agent_fp, fp=SHARED_FP, addresses=[SHARED_IP, "203.0.113.51"]), 60)
        await alert(t["C"], _actor(agent_fp, fp=SHARED_FP, addresses=["192.0.2.200"]), 30)
        await alert(t["B"], _actor(agent_fp, fp=SHARED_FP, addresses=["203.0.113.52"]), 20)
        # The same agent under a second fingerprint, from an address it used against A.
        await alert(t["B"], _actor(second_fp_key, fp=SECOND_FP, addresses=[SHARED_IP]), 15)
        await alert(t["A"], _actor(lone_ip, addresses=["198.51.100.9"], mode="automated"), 10)
        # A seeded demo row is never part of a real cluster.
        await alert(t["E"], _actor(agent_fp, fp=SHARED_FP, addresses=["192.0.2.201"]), 5, synthetic=True)

    def as_user(uid: uuid.UUID, home: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uid, tenant_id=home, role="soc_analyst", email="cl@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(users["owner"], t["A"])
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {
                "client": client,
                "as_user": as_user,
                "t": t,
                "users": users,
                "agent_fp": agent_fp,
                "second_fp": second_fp_key,
                "lone": lone_ip,
            }
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner_engine.begin() as conn:
            ids = [str(x) for x in t.values()]
            await conn.execute(text("DELETE FROM alerts WHERE tenant_id = ANY(CAST(:ids AS uuid[]))"), {"ids": ids})
            await conn.execute(text("DELETE FROM organizations WHERE id IN (:p, :q)"), {"p": org_p, "q": org_q})
            await conn.execute(text("DELETE FROM users WHERE id = ANY(CAST(:ids AS uuid[]))"), {"ids": [str(u) for u in users.values()]})
            await conn.execute(text("DELETE FROM tenants WHERE id = ANY(CAST(:ids AS uuid[]))"), {"ids": ids})
        await owner_engine.dispose()


URL = "/api/v1/mssp/portfolio/agentic-clusters"


async def test_one_agent_across_two_customers_in_the_order_it_reached_them(world) -> None:
    t = world["t"]
    response = await world["client"].get(URL)
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body["clusters"]) == 1
    cluster = body["clusters"][0]
    assert [x["tenant_id"] for x in cluster["tenants"]] == [str(t["A"]), str(t["B"])]
    assert cluster["first_tenant"]["tenant_id"] == str(t["A"])
    assert cluster["spread_minutes"] == 40
    assert cluster["mode"] == "agentic"
    assert cluster["actor_keys"] == sorted([world["agent_fp"], world["second_fp"]]), "joined across fingerprints by the address it reused"
    assert [x["tenant_id"] for x in cluster["not_yet_hit"]] == [str(t["E"])]
    assert body["totals"] == {"clusters": 1, "tenants_affected": 2, "tenants_in_scope": 3}


async def test_another_providers_customer_never_appears(world) -> None:
    text_body = (await world["client"].get(URL, params={"min_tenants": 1})).text
    assert str(world["t"]["C"]) not in text_body
    assert "Customer C" not in text_body
    assert "192.0.2.200" not in text_body


async def test_single_customer_agents_on_request(world) -> None:
    body = (await world["client"].get(URL, params={"min_tenants": 1})).json()
    keys = [c["actor_keys"] for c in body["clusters"]]
    assert len(body["clusters"]) == 2
    assert [world["lone"]] in keys


async def test_an_operator_granted_one_customer_sees_nothing_of_the_others(world) -> None:
    world["as_user"](world["users"]["operator"], world["t"]["A"])
    shared = (await world["client"].get(URL)).json()
    assert shared["clusters"] == [], "one customer in scope cannot show a shared agent"
    one = (await world["client"].get(URL, params={"min_tenants": 1})).text
    assert str(world["t"]["B"]) not in one and "Customer B" not in one
    assert str(world["t"]["E"]) not in one, "not-yet-hit is limited to the caller's own scope"


async def test_narrowing_to_one_customer(world) -> None:
    body = (await world["client"].get(URL, params={"min_tenants": 1, "tenant_id": str(world["t"]["B"])})).json()
    assert {x["tenant_id"] for c in body["clusters"] for x in c["tenants"]} == {str(world["t"]["B"])}


async def test_someone_outside_every_organisation_is_refused(world) -> None:
    world["as_user"](world["users"]["stranger"], world["t"]["home_stranger"])
    assert (await world["client"].get(URL)).status_code == 403
