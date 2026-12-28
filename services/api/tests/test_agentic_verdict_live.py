"""'Is this an AI agent?' answered with its evidence, on real PostgreSQL.

Seeds four actors in one tenant: one that adapted after blocks (an agent), one
that only moved at machine speed (automated, nothing shows it reasoning), one
like that but from an address a feed tags as agentic-framework infrastructure,
and one agent that is inside a signed authorised test. Each is asked through
the shipped app, by actor and by alert.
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

AGENT = "fp:0d4c2b8e91a7f3c5"
SCRIPT = "ip:192.0.2.10"
KNOWN = "ip:198.51.100.23"
TESTER = "fp:7e1a9c3b55d0e2f4"


def _signal(kind: str, weight: float, detail: str = "seen") -> dict[str, object]:
    return {"kind": kind, "label": kind, "detail": detail, "weight": weight}


ACTORS = {
    AGENT: {
        "actor_key": AGENT,
        "key_kind": "tls",
        "mode": "agentic",
        "score": 4.0,
        "threshold": 2.0,
        "signals": [
            _signal("blocked_then_mutated", 2.4, "3 blocked payload(s) retried in a different form"),
            _signal("rotating_addresses", 1.2, "3 addresses behind one ja4 fingerprint"),
            _signal("machine_rate", 0.4),
        ],
        "addresses": ["203.0.113.5", "203.0.113.6", "203.0.113.7"],
        "requests_in_window": 240,
        "think_cycles": 0,
        "mutations": 3,
        "host": "shop.example.test",
    },
    SCRIPT: {
        "actor_key": SCRIPT,
        "key_kind": "ip",
        "mode": "automated",
        "score": 1.0,
        "threshold": 2.0,
        "signals": [_signal("machine_rate", 0.4), _signal("path_breadth", 0.6)],
        "addresses": ["192.0.2.10"],
        "requests_in_window": 400,
        "host": "shop.example.test",
    },
    KNOWN: {
        "actor_key": KNOWN,
        "key_kind": "ip",
        "mode": "automated",
        "score": 0.4,
        "threshold": 2.0,
        "signals": [_signal("machine_rate", 0.4)],
        "addresses": ["198.51.100.23"],
        "requests_in_window": 90,
        "host": "shop.example.test",
    },
    TESTER: {
        "actor_key": TESTER,
        "key_kind": "tls",
        "mode": "agentic",
        "score": 2.0,
        "threshold": 2.0,
        "signals": [_signal("burst_think_cycles", 2.0)],
        "addresses": ["100.64.9.9"],
        "requests_in_window": 120,
        "think_cycles": 6,
        "host": "staging.example.test",
    },
}


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the verdict proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await owner.dispose()
        if REQUIRED:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app
    from app.services.agentic_containment import sign_scope

    tenant, other = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(UTC)
    alerts: dict[str, uuid.UUID] = {}
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'vd', :s)"), {"id": t, "s": "vd-" + t.hex})
        for key, actor in ACTORS.items():
            aid = uuid.uuid4()
            alerts[key] = aid
            machine = key == AGENT
            enrichment = {"agentic_actor": actor, "attack_chain": {"machine_speed": machine, "parallel_chains": 2 if machine else 0}}
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, chain_id, enrichment_data, affected_hosts, "
                    "event_time, first_seen, last_seen) "
                    "VALUES (:id, :t, :title, 'high', 'agentic-tempo', :chain, CAST(:e AS jsonb), CAST(:hosts AS jsonb), :at, :at, :at)"
                ),
                {
                    "id": aid,
                    "t": tenant,
                    "title": f"actor {key}",
                    "chain": f"chain-{key}",
                    "e": json.dumps(enrichment),
                    "hosts": json.dumps([{"name": actor["host"]}]),
                    "at": now - timedelta(minutes=30),
                },
            )
        plain = uuid.uuid4()
        alerts["plain"] = plain
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, enrichment_data, event_time, first_seen, last_seen) "
                "VALUES (:id, :t, 'endpoint finding', 'medium', 'edr-rule', '{}'::jsonb, :at, :at, :at)"
            ),
            {"id": plain, "t": tenant, "at": now},
        )
        elsewhere = uuid.uuid4()
        alerts["elsewhere"] = elsewhere
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, enrichment_data, event_time, first_seen, last_seen) "
                "VALUES (:id, :t, 'elsewhere', 'high', 'agentic-tempo', CAST(:e AS jsonb), :at, :at, :at)"
            ),
            {"id": elsewhere, "t": other, "e": json.dumps({"agentic_actor": ACTORS[AGENT]}), "at": now},
        )
        await conn.execute(
            text(
                "INSERT INTO threat_intel_iocs (tenant_id, ioc_type, value, confidence, tags, source, malware_family) VALUES "
                "(:t, 'ip', '198.51.100.23', 80, ARRAY['agentic-offensive-framework'], 'feed-b', 'ARTEX')"
            ),
            {"t": tenant},
        )
        test_id = uuid.uuid4()
        starts, ends = now - timedelta(hours=2), now + timedelta(hours=6)
        scope = {
            "name": "Q4 purple team",
            "tester": "red team",
            "source_networks": ["100.64.9.0/24"],
            "target_patterns": ["staging.example.test"],
            "starts_at": starts,
            "ends_at": ends,
        }
        await conn.execute(
            text(
                "INSERT INTO authorised_tests "
                "(id, tenant_id, name, tester, source_networks, target_patterns, starts_at, ends_at, signature) "
                "VALUES (:id, :t, :name, :tester, CAST(:nets AS cidr[]), :targets, :starts, :ends, :sig)"
            ),
            {
                "id": test_id,
                "t": tenant,
                "name": scope["name"],
                "tester": scope["tester"],
                "nets": scope["source_networks"],
                "targets": scope["target_patterns"],
                "starts": starts,
                "ends": ends,
                "sig": sign_scope(tenant_id=tenant, test_id=test_id, **scope),
            },
        )

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uuid.uuid4(), tenant_id=t, role="analyst", email="vd@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {"client": client, "as_user": as_user, "owner": owner, "tenant": tenant, "other": other, "alerts": alerts}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for table in ("authorised_tests", "threat_intel_iocs", "alerts"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await owner.dispose()


async def _verdict(client: httpx.AsyncClient, key: str) -> dict:
    response = await client.get(f"/api/v1/agentic/actors/{key}/verdict")
    assert response.status_code == 200, response.text
    return response.json()


async def test_an_actor_that_adapted_after_blocks_is_an_agent_with_its_evidence(world) -> None:
    body = await _verdict(world["client"], AGENT)
    assert body["verdict"] == "ai_agent"
    assert body["confidence"] == "high"
    kinds = {e["kind"]: e["strength"] for e in body["evidence_for"]}
    assert kinds["blocked_then_mutated"] == "strong"
    assert kinds["machine_speed_chain"] == "supporting"
    assert kinds["parallel_chains"] == "supporting"
    assert body["headline"]
    assert body["would_change"], "every verdict says what would change it"


async def test_machine_speed_alone_is_automated_and_says_what_is_missing(world) -> None:
    body = await _verdict(world["client"], SCRIPT)
    assert body["verdict"] == "automated"
    assert any(e["kind"] == "no_adaptation" for e in body["evidence_against"])
    assert "blocked_then_mutated" not in {e["kind"] for e in body["evidence_for"]}


async def test_agentic_framework_infrastructure_moves_an_automated_actor_up(world) -> None:
    body = await _verdict(world["client"], KNOWN)
    assert body["verdict"] == "likely_ai_agent"
    known = [e for e in body["evidence_for"] if e["kind"] == "known_agentic_infrastructure"]
    assert known and known[0]["strength"] == "strong"


async def test_an_agent_inside_a_signed_authorised_test_is_your_own_test(world) -> None:
    body = await _verdict(world["client"], TESTER)
    assert body["verdict"] == "authorised_test"
    assert body["authorised_test"]["name"] == "Q4 purple team"


async def test_a_test_whose_signature_no_longer_verifies_covers_nothing(world) -> None:
    async with world["owner"].begin() as conn:
        await conn.execute(text("UPDATE authorised_tests SET tester = 'someone else' WHERE tenant_id = :t"), {"t": world["tenant"]})
    body = await _verdict(world["client"], TESTER)
    assert body["verdict"] == "ai_agent"
    assert body["authorised_test"] is None


async def test_asked_by_alert(world) -> None:
    alerts = world["alerts"]
    body = (await world["client"].get(f"/api/v1/agentic/alerts/{alerts[AGENT]}/verdict")).json()
    assert body["verdict"] == "ai_agent"
    assert body["alert_id"] == str(alerts[AGENT])
    assert body["actor_key"] == AGENT

    plain = (await world["client"].get(f"/api/v1/agentic/alerts/{alerts['plain']}/verdict")).json()
    assert plain["verdict"] == "inconclusive"
    assert plain["actor_key"] is None
    assert plain["would_change"]

    missing = await world["client"].get(f"/api/v1/agentic/alerts/{alerts['elsewhere']}/verdict")
    assert missing.status_code == 404, "another tenant's alert is not found, not judged"


async def test_unknown_actor_and_other_tenant(world) -> None:
    assert (await world["client"].get("/api/v1/agentic/actors/ip:192.0.2.250/verdict")).status_code == 404
    world["as_user"](world["other"])
    assert (await world["client"].get(f"/api/v1/agentic/actors/{SCRIPT}/verdict")).status_code == 404
