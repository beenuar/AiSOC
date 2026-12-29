"""Agentic actors, read back from the stamps fusion wrote, in one tenant.

Drives `GET /api/v1/agentic/actors`, `GET /api/v1/agentic/actors/{key}/alerts`
and the campaign flags through the shipped app as the runtime role. Tenant A
has an agentic actor behind three addresses with a tempo alert and a rule
alert in one machine-speed story, and an automated scanner. Tenant B has an
actor under the same key, which must never appear in A's view.

The rows are written with exactly the JSON fusion stamps
(`ActorState.as_dict()` and `ChainAssignment.to_dict()`), so a field renamed
on either side fails here rather than reading as an empty page.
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
AGENT = "fp:0d4c2b8e91a7f3c5d6e2"
SCANNER = "ip:198.51.100.40"
CHAIN = "chain-agentic-1"


def _actor(key: str, mode: str, **extra: object) -> dict:
    base: dict[str, object] = {
        "actor_key": key,
        "key_kind": "fingerprint" if key.startswith("fp:") else "address",
        "mode": mode,
        "score": 4.6 if mode == "agentic" else 1.0,
        "threshold": 2.0,
        "signals": [],
        "addresses": [],
        "requests_in_window": 0,
        "think_cycles": 0,
        "mutations": 0,
        "distinct_paths": 0,
        "user_agent_family": "",
        "tls_kind": "",
        "host": "",
        "first_seen": None,
        "last_seen": None,
        "window_seconds": 900,
        "mutation_examples": [],
    }
    base.update(extra)
    return base


AGENT_STATE = _actor(
    AGENT,
    "agentic",
    signals=[
        {"kind": "blocked_then_mutated", "label": "A blocked payload came back re-encoded, split or padded", "detail": "2", "weight": 2.4},
        {"kind": "rotating_addresses", "label": "One TLS fingerprint behind several source addresses", "detail": "3", "weight": 1.2},
    ],
    addresses=["192.0.2.44", "198.51.100.7", "203.0.113.1"],
    requests_in_window=42,
    mutations=2,
    tls_kind="ja4",
    tls_fingerprint="t13d1516h2_8daaf6152771_02713d6af862",
    host="shop.example.com",
    mutation_examples=[{"blocked": "/search?q=1' UNION SELECT 1--", "retried_as": "/search?q=1%27%20UN/**/ION%20SELECT%201--"}],
)
SCANNER_STATE = _actor(SCANNER, "automated", signals=[{"kind": "machine_rate", "label": "x", "detail": "300", "weight": 0.4}])


def _chain(*, machine_speed: bool, agentic: bool, parallel: int) -> dict:
    return {"chain_id": CHAIN, "machine_speed": machine_speed, "agentic": agentic, "parallel_chains": parallel, "stage_seconds": 240.0}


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
    rows = [
        # (tenant, title, severity, rule_id, minutes ago, chain, stage, enrichment)
        (
            tenant,
            "AI attack agent tempo from 3 addresses behind one fingerprint",
            "high",
            "agentic-tempo",
            30,
            CHAIN,
            "reconnaissance",
            {"agentic_actor": AGENT_STATE, "attack_chain": _chain(machine_speed=False, agentic=True, parallel=1)},
        ),
        (
            tenant,
            "SQL injection attempt",
            "medium",
            "web-sqli",
            20,
            CHAIN,
            "initial-access",
            {"agentic_actor": AGENT_STATE, "attack_chain": _chain(machine_speed=True, agentic=True, parallel=2)},
        ),
        (tenant, "Directory brute force", "low", "web-dirbust", 10, None, None, {"agentic_actor": SCANNER_STATE}),
        (tenant, "Unrelated alert", "critical", "edr-x", 5, None, None, {}),
        (
            tenant,
            "Too old to count",
            "critical",
            "web-sqli",
            60 * 24 * 3,
            None,
            None,
            {"agentic_actor": _actor("ip:192.0.2.250", "agentic")},
        ),
        (
            other,
            "Other tenant's agent",
            "critical",
            "agentic-tempo",
            5,
            CHAIN,
            "impact",
            {
                "agentic_actor": _actor(AGENT, "agentic", addresses=["10.9.9.9"]),
                "attack_chain": _chain(machine_speed=True, agentic=True, parallel=9),
            },
        ),
        (tenant, "Web shell upgrade chain on web-01: 3 stages in order", "critical", "agentic-web-shell-chain", 8, None, None, {}),
        (tenant, "Web Server Process Installs Tooling At Runtime", "high", "det-endpoint-297", 9, None, None, {}),
        (
            tenant,
            "One identity changed credentials and granted privileges in a burst: deploy-bot",
            "high",
            "weak-signal-credential-and-privilege",
            12,
            None,
            None,
            {},
        ),
        (other, "Other tenant's web shell", "critical", "agentic-web-shell-chain", 3, None, None, {}),
    ]
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'agentic', :slug)"), {"id": t, "slug": f"agt-{t.hex}"}
            )
        for t, title, severity, rule_id, minutes, chain, stage, enrichment in rows:
            await conn.execute(
                text(
                    "INSERT INTO alerts (tenant_id, title, severity, rule_id, event_time, created_at, chain_id, chain_stage, "
                    "enrichment_data, affected_hosts) "
                    "VALUES (:t, :title, :sev, :rule, now() - make_interval(mins => :m), now() - make_interval(mins => :m), "
                    ":chain, :stage, CAST(:enrichment AS jsonb), CAST(:hosts AS jsonb))"
                ),
                {
                    "t": t,
                    "title": title,
                    "sev": severity,
                    "rule": rule_id,
                    "m": minutes,
                    "chain": chain,
                    "stage": stage,
                    "enrichment": json.dumps(enrichment),
                    "hosts": json.dumps([{"name": "web-01"}] if rule_id == "agentic-web-shell-chain" else []),
                },
            )

    async with owner.begin() as conn:
        # One plain indicator on an agent address, one agentic-tagged range
        # covering another, and one in the other tenant on the third.
        await conn.execute(
            text(
                "INSERT INTO threat_intel_iocs (tenant_id, ioc_type, value, confidence, tags, source, malware_family) VALUES "
                "(:t, 'ip', '192.0.2.44', 60, ARRAY['scanner'], 'feed-a', NULL), "
                "(:t, 'cidr', '198.51.100.0/24', 70, ARRAY['agentic-offensive-framework'], 'feed-b', 'ARTEX'), "
                "(:o, 'ip', '203.0.113.1', 90, ARRAY['agentic-offensive-framework'], 'feed-c', 'ARTEX')"
            ),
            {"t": tenant, "o": other},
        )

    user_id = uuid.uuid4()
    async with owner.begin() as conn:
        # A real user row: promotion writes an audit entry that references it.
        await conn.execute(
            text(
                "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
                "VALUES (:id, :t, :email, :username, :pw, 'soc_analyst', TRUE)"
            ),
            {
                "id": user_id,
                "t": tenant,
                "email": f"agentic-{user_id.hex[:8]}@example.test",
                "username": f"agentic-{user_id.hex[:8]}",
                "pw": "x" * 60,
            },
        )

    principal = CurrentUser(
        user_id=user_id,
        tenant_id=tenant,
        role="analyst",
        email="agentic@example.test",
        resolved_permissions=frozenset({"alerts:read", "rules:read", "threat_intel:write"}),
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
                await conn.execute(text("DELETE FROM alerts WHERE tenant_id = :t"), {"t": t})
                await conn.execute(text("DELETE FROM threat_intel_iocs WHERE tenant_id = :t"), {"t": t})
                # The audit log is append-only by design, so the user row its
                # entries reference stays, inside a tenant no other test uses.
        await owner.dispose()


async def test_actors_are_grouped_and_ordered_agentic_first(api) -> None:
    response = await api.get("/api/v1/agentic/actors", params={"hours": 24})
    assert response.status_code == 200, response.text
    body = response.json()
    keys = [a["actor_key"] for a in body["actors"]]
    assert keys == [AGENT, SCANNER]

    agent = body["actors"][0]
    assert agent["mode"] == "agentic"
    assert agent["alerts"] == 2 and agent["tempo_alerts"] == 1
    assert agent["stories"] == 1 and agent["machine_speed_stories"] == 1
    assert agent["parallel_chains"] == 2
    assert agent["highest_severity"] == "high"
    assert agent["addresses"] == ["192.0.2.44", "198.51.100.7", "203.0.113.1"]
    assert agent["tls_fingerprint"] == "t13d1516h2_8daaf6152771_02713d6af862"
    assert agent["mutation_examples"][0]["retried_as"].startswith("/search?q=1%27")
    assert {s["kind"] for s in agent["signals"]} == {"blocked_then_mutated", "rotating_addresses"}

    assert body["totals"] == {
        "actors": 2,
        "agentic": 1,
        "automated": 1,
        "unknown": 0,
        "tempo_alerts": 1,
        "machine_speed_stories": 1,
        "rotating_actors": 1,
        "known_infrastructure": 1,
    }


async def test_the_mode_filter(api) -> None:
    response = await api.get("/api/v1/agentic/actors", params={"mode": "automated"})
    assert response.status_code == 200
    assert [a["actor_key"] for a in response.json()["actors"]] == [SCANNER]
    assert (await api.get("/api/v1/agentic/actors", params={"mode": "sentient"})).status_code == 422


async def test_the_window_is_honoured(api) -> None:
    wide = await api.get("/api/v1/agentic/actors", params={"hours": 96})
    assert "ip:192.0.2.250" in {a["actor_key"] for a in wide.json()["actors"]}
    narrow = await api.get("/api/v1/agentic/actors", params={"hours": 24})
    assert "ip:192.0.2.250" not in {a["actor_key"] for a in narrow.json()["actors"]}


async def test_one_actors_alerts_and_another_tenant_stays_invisible(api) -> None:
    response = await api.get(f"/api/v1/agentic/actors/{AGENT}/alerts")
    assert response.status_code == 200, response.text
    titles = [a["title"] for a in response.json()["alerts"]]
    assert titles == ["SQL injection attempt", "AI attack agent tempo from 3 addresses behind one fingerprint"]
    assert "Other tenant's agent" not in titles
    assert response.json()["alerts"][0]["machine_speed"] is True


async def test_an_unknown_actor_is_not_found(api) -> None:
    response = await api.get("/api/v1/agentic/actors/fp:nobody/alerts")
    assert response.status_code == 404


async def test_the_campaign_says_machine_speed_and_agentic(api) -> None:
    response = await api.get("/api/v1/campaigns", params={"days": 2})
    assert response.status_code == 200, response.text
    campaign = next(c for c in response.json()["campaigns"] if c["chain_id"] == CHAIN)
    assert campaign["machine_speed"] is True and campaign["agentic"] is True
    assert campaign["alerts"] == 2  # the other tenant's alert under the same chain id is not counted


async def test_behaviours_are_counted_per_kind_in_one_tenant(api) -> None:
    response = await api.get("/api/v1/agentic/behaviours", params={"hours": 24})
    assert response.status_code == 200, response.text
    body = {b["rule_id"]: b for b in response.json()["behaviours"]}
    assert set(body) == {
        "agentic-web-shell-chain",
        "det-endpoint-297",
        "agentic-callback-rotation",
        "agentic-llm-egress-first",
        "weak-signal-credential-and-privilege",
        "agentic-decoy-marker-used",
        "agentic-delegated-action-unprecedented",
        "agentic-unattributed-sensitive-action",
    }
    assert body["agentic-delegated-action-unprecedented"]["label"] == "An agent doing for a person what they never do"
    assert body["agentic-decoy-marker-used"]["alerts"] == 0  # listed with an honest zero before any decoy is planted
    chain = body["agentic-web-shell-chain"]
    assert chain["alerts"] == 1  # the other tenant's chain is not counted
    assert chain["recent"][0]["hosts"] == ["web-01"]
    assert body["det-endpoint-297"]["alerts"] == 1
    assert body["agentic-callback-rotation"]["alerts"] == 0 and body["agentic-callback-rotation"]["recent"] == []
    assert body["weak-signal-credential-and-privilege"]["label"] == "Credentials and privileges in a burst"


async def test_known_infrastructure_is_this_tenants_indicators_only(api) -> None:
    body = (await api.get("/api/v1/agentic/actors")).json()
    agent = next(a for a in body["actors"] if a["actor_key"] == AGENT)
    known = {(k["value"], k["agentic_framework"]) for k in agent["known_infrastructure"]}
    # The plain indicator matches but is not agentic; the tagged range covers
    # 198.51.100.7; the other tenant's indicator on 203.0.113.1 is invisible.
    assert known == {("192.0.2.44", False), ("198.51.100.0/24", True)}
    framework = next(k for k in agent["known_infrastructure"] if k["agentic_framework"])
    assert framework["framework"] == "ARTEX"


async def test_coverage_is_served_from_the_artefact(api) -> None:
    response = await api.get("/api/v1/agentic/coverage")
    assert response.status_code == 200, response.text
    artex = next(f for f in response.json()["frameworks"] if f["id"] == "S9069")
    totals = artex["totals"]
    assert totals["techniques"] == totals["covered"] + totals["indirect"] + totals["gap"]
    by_id = {t["id"]: t for t in artex["techniques"]}
    assert "agentic-callback-rotation" in by_id["T1567.004"]["fusion_detections"]
    assert by_id["T1567.004"]["status"] == "covered"


async def test_promoting_an_actor_records_its_addresses_once_with_an_audit_row(api) -> None:
    first = await api.post(f"/api/v1/agentic/actors/{AGENT}/indicators")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["confidence"] == 80 and "agentic-offensive-framework" in body["tags"]
    created = {i["value"]: i["created"] for i in body["indicators"]}
    plain_id = next(i["id"] for i in body["indicators"] if i["value"] == "192.0.2.44")
    # 192.0.2.44 already existed (plain); it gains the tags rather than a second row.
    assert created == {"192.0.2.44": False, "198.51.100.7": True, "203.0.113.1": True}
    again = (await api.post(f"/api/v1/agentic/actors/{AGENT}/indicators")).json()
    assert {i["created"] for i in again["indicators"]} == {False}

    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            tags = (
                await conn.execute(text("SELECT tags FROM threat_intel_iocs WHERE id = CAST(:id AS uuid)"), {"id": plain_id})
            ).scalar_one()
            audits = (
                await conn.execute(
                    text(
                        "SELECT count(*) FROM audit_log WHERE action = 'agentic:promote_indicators' "
                        "AND tenant_id = (SELECT tenant_id FROM threat_intel_iocs WHERE id = CAST(:id AS uuid))"
                    ),
                    {"id": plain_id},
                )
            ).scalar_one()
    finally:
        await owner.dispose()
    assert {"scanner", "agentic-offensive-framework", "agentic-mode:agentic", "observed-by-aisoc"} <= set(tags)
    assert audits == 2


async def test_promoting_an_unknown_actor_is_not_found(api) -> None:
    assert (await api.post("/api/v1/agentic/actors/fp:nobody/indicators")).status_code == 404
