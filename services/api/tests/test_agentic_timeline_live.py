"""One agent's intrusion and our response on one clock, on real PostgreSQL.

Seeds an agentic actor's alerts across kill-chain stages, a containment run
for one of them with a block that was later released, a fingerprint edge
rule, and decoy touches from the actor's address, then reads the timeline
through the shipped app.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
AGENT = "fp:timeline-agent"
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
ADDRESS = "203.0.113.77"


# The honeytokens service owns its tables; load its models straight from the
# file so this test builds the same schema the decoy-coverage test does.
MODELS = Path(__file__).resolve().parents[2] / "honeytokens" / "app" / "models" / "honeytoken.py"
POLICY = (
    "USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid "
    "OR (NULLIF(current_setting('app.current_tenant_id', true), '')) IS NULL)"
)


def _honeytoken_metadata():  # noqa: ANN202 - a SQLAlchemy MetaData
    spec = importlib.util.spec_from_file_location("aisoc_honeytoken_models", MODELS)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["aisoc_honeytoken_models"] = module
    spec.loader.exec_module(module)
    return module.Base.metadata


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the timeline proof requires live PostgreSQL")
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

    tenant, other = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(UTC)
    t0 = now - timedelta(hours=2)
    actor = {"actor_key": AGENT, "mode": "agentic", "addresses": [ADDRESS], "tls_fingerprint": JA4, "score": 0.9}
    alert_ids: dict[str, uuid.UUID] = {}
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'tl', :s)"), {"id": t, "s": "tl-" + t.hex})
        for name, stage, minutes, machine in (
            ("recon", "reconnaissance", 0, False),
            ("access", "initial-access", 3, True),
            ("exec", "execution", 5, True),
            ("exfil", "exfiltration", 40, False),
        ):
            aid = uuid.uuid4()
            alert_ids[name] = aid
            enrichment = {"agentic_actor": actor, "attack_chain": {"machine_speed": machine}}
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, chain_stage, enrichment_data, "
                    "event_time, first_seen, last_seen, created_at) "
                    "VALUES (:id, :t, :title, 'high', 'agentic-tempo', :stage, CAST(:e AS jsonb), :at, :at, :at, :created)"
                ),
                {
                    "id": aid,
                    "t": tenant,
                    "title": f"agent {name}",
                    "stage": stage,
                    "e": json.dumps(enrichment),
                    "at": t0 + timedelta(minutes=minutes),
                    # Promoted a minute after it happened: the timeline uses the event's own time.
                    "created": t0 + timedelta(minutes=minutes + 1),
                },
            )
        # Another tenant's alert from the same key must never appear.
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, enrichment_data, event_time, first_seen, last_seen) "
                "VALUES (:id, :t, 'elsewhere', 'high', 'agentic-tempo', CAST(:e AS jsonb), :at, :at, :at)"
            ),
            {"id": uuid.uuid4(), "t": other, "e": json.dumps({"agentic_actor": actor}), "at": t0},
        )
        record = uuid.uuid4()
        await conn.execute(
            text(
                "INSERT INTO agentic_containment_records "
                "(id, tenant_id, alert_id, scenario, run_id, status, actions, contained, finished_at) "
                "VALUES (:id, :t, :a, 'tempo_intrusion', 'run-tl-1', 'completed', CAST(:acts AS jsonb), true, :at)"
            ),
            {
                "id": record,
                "t": tenant,
                "a": alert_ids["exec"],
                "acts": json.dumps([{"capability": "block_ip", "target": ADDRESS, "status": "executed"}]),
                "at": t0 + timedelta(minutes=6),
            },
        )
        await conn.execute(
            text(
                "INSERT INTO agentic_block_expiries (tenant_id, record_id, vendor_id, target, expires_at, state, settled_at) "
                "VALUES (:t, :r, 'cloudflare', :ip, :at, 'released', :at)"
            ),
            {"t": tenant, "r": record, "ip": ADDRESS, "at": t0 + timedelta(minutes=66)},
        )
        await conn.execute(
            text(
                "INSERT INTO agentic_edge_rules (tenant_id, kind, target, reason, state, created_at) "
                "VALUES (:t, 'fingerprint', :fp, 'r', 'active', :at)"
            ),
            {"t": tenant, "fp": JA4, "at": t0 + timedelta(minutes=8)},
        )

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uuid.uuid4(), tenant_id=t, role="analyst", email="tl@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {"client": client, "as_user": as_user, "owner": owner, "tenant": tenant, "other": other, "t0": t0}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for table in ("agentic_edge_rules", "agentic_block_expiries", "agentic_containment_records", "alerts"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await owner.dispose()


async def test_both_sides_are_on_one_clock(world) -> None:
    body = (await world["client"].get(f"/api/v1/agentic/actors/{AGENT}/timeline")).json()
    kinds = [(e["side"], e["kind"]) for e in body["entries"] if e["kind"] != "decoy_touch"]
    assert kinds == [
        ("attacker", "alert"),
        ("attacker", "alert"),
        ("attacker", "alert"),
        ("defender", "containment"),
        ("defender", "edge_rule"),
        ("attacker", "alert"),
        ("defender", "block_released"),
    ]
    first = body["entries"][0]
    assert first["at"] == world["t0"].isoformat(), "the event's own time, not when fusion promoted it"
    summary = body["summary"]
    assert summary["time_to_contain_seconds"] == 6 * 60
    assert summary["stage_reached_before_containment"] == "execution"
    assert summary["furthest_stage"] == "exfiltration"
    assert summary["acted_after_containment"] is True
    assert summary["verdict"] == "contained_but_kept_acting"
    assert summary["machine_speed"] is True


async def test_an_actor_nobody_contained_says_so(world) -> None:
    async with world["owner"].begin() as conn:
        await conn.execute(text("DELETE FROM agentic_containment_records WHERE tenant_id = :t"), {"t": world["tenant"]})
    body = (await world["client"].get(f"/api/v1/agentic/actors/{AGENT}/timeline")).json()
    assert body["summary"]["verdict"] == "not_contained"
    assert body["summary"]["time_to_contain_seconds"] is None
    assert body["summary"]["stage_reached_before_containment"] == "exfiltration"


async def test_another_tenant_cannot_read_this_actor(world) -> None:
    world["as_user"](world["other"])
    body = (await world["client"].get(f"/api/v1/agentic/actors/{AGENT}/timeline")).json()
    assert [e["title"] for e in body["entries"]] == ["elsewhere"]
    assert body["summary"]["verdict"] == "not_contained"
    world["as_user"](world["tenant"])
    assert (await world["client"].get("/api/v1/agentic/actors/fp:nobody/timeline")).status_code == 404


async def test_decoy_touches_from_the_actors_address_are_on_it(world) -> None:
    owner = world["owner"]
    metadata = _honeytoken_metadata()
    async with owner.begin() as conn:
        existed = bool((await conn.execute(text("SELECT to_regclass('public.honeytokens')"))).scalar())
        if not existed:
            await conn.run_sync(metadata.create_all)
            for table in ("honeytokens", "honeytoken_triggers"):
                await conn.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
                await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
                await conn.execute(text(f"CREATE POLICY {table}_tenant ON {table} {POLICY}"))
            await conn.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {', '.join(metadata.tables)} TO aisoc_app"))
        token = uuid.uuid4()
        await conn.execute(
            text(
                "INSERT INTO honeytokens (id, tenant_id, name, token_type, token_value, metadata, status) "
                "VALUES (:id, :t, 'd', 'decoy', 'x', '{}'::jsonb, 'active')"
            ),
            {"id": token, "t": world["tenant"]},
        )
        for ip in (ADDRESS, "198.51.100.200"):
            await conn.execute(
                text(
                    "INSERT INTO honeytoken_triggers (honeytoken_id, tenant_id, source_ip, request_body, triggered_at) "
                    "VALUES (:id, :t, :ip, '{}'::jsonb, :at)"
                ),
                {"id": token, "t": world["tenant"], "ip": ip, "at": world["t0"] + timedelta(minutes=1)},
            )
    try:
        body = (await world["client"].get(f"/api/v1/agentic/actors/{AGENT}/timeline")).json()
        touches = [e for e in body["entries"] if e["kind"] == "decoy_touch"]
        assert [t["title"] for t in touches] == [f"Touched a decoy from {ADDRESS}"], "only the actor's own address"
        assert body["entries"][1]["kind"] == "decoy_touch", "in time order, between recon and access"
        assert body["summary"]["decoys_read"] is True
    finally:
        async with owner.begin() as conn:
            if existed:
                await conn.execute(text("DELETE FROM honeytoken_triggers WHERE tenant_id = :t"), {"t": world["tenant"]})
                await conn.execute(text("DELETE FROM honeytokens WHERE tenant_id = :t"), {"t": world["tenant"]})
            else:
                await conn.run_sync(metadata.drop_all)
