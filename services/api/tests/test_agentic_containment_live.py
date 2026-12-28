"""Agentic containment policy, authorised tests and approval escalation, live.

Drives `/api/v1/agentic/containment`, `/api/v1/agentic/containment/decide`,
`/api/v1/agentic/authorised-tests` and `POST /api/v1/approvals/{id}/escalate`
through the shipped app as the runtime role, in two tenants:

* a scenario nobody configured is off, and the decision says so;
* a tenant turns one scenario live with a subset of its actions, and the
  decision carries exactly that, with the approval timing it chose;
* actions outside a scenario are refused on write and dropped on read, so a
  row edited in the database cannot widen what a scenario does;
* a registered test covering the alert's source and target stands
  containment down and names itself; one edited after it was signed, revoked,
  or not covering the alert does not;
* one tenant's policy and tests never decide for the other;
* an approval escalates once, to the tenant's admins, and never after it was
  decided.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")

ADMIN_PERMS = frozenset({"settings:read", "settings:write", "alerts:read", "approvals:write"})
READER_PERMS = frozenset({"settings:read", "alerts:read"})

WEB_SHELL = {"rule_id": "agentic-web-shell-chain", "src_ip": "192.0.2.10", "hostname": "web-01"}


class _Ctx:
    def __init__(self, owner, client, tenant, other, users) -> None:
        self.owner = owner
        self.client = client
        self.tenant = tenant
        self.other = other
        self.users = users
        self.admins: dict[str, uuid.UUID] = {}
        self.principal: Any = None

    def act_as(self, tenant: uuid.UUID, perms: frozenset[str], user: uuid.UUID | None = None) -> None:
        from app.api.v1.deps import CurrentUser

        self.principal = CurrentUser(
            user_id=user or self.users[tenant],
            tenant_id=tenant,
            role="tenant_admin" if "settings:write" in perms else "viewer",
            email="containment@example.test",
            resolved_permissions=perms,
        )


async def _user(conn, tenant: uuid.UUID, role: str, *, active: bool = True) -> uuid.UUID:
    user_id = uuid.uuid4()
    await conn.execute(
        text(
            "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
            "VALUES (:id, :t, :email, :username, :pw, :role, :active)"
        ),
        {
            "id": user_id,
            "t": tenant,
            "email": f"cont-{user_id.hex[:8]}@example.test",
            "username": f"cont-{user_id.hex[:8]}",
            "pw": "x" * 60,
            "role": role,
            "active": active,
        },
    )
    return user_id


@pytest_asyncio.fixture
async def ctx():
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

    from app.api.v1.deps import get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other = uuid.uuid4(), uuid.uuid4()
    users: dict[uuid.UUID, uuid.UUID] = {}
    admins: dict[str, uuid.UUID] = {}
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'containment', :slug)"), {"id": t, "slug": f"cnt-{t.hex}"}
            )
            users[t] = await _user(conn, t, "tenant_admin")
        admins["lead"] = await _user(conn, tenant, "soc_lead")
        admins["analyst"] = await _user(conn, tenant, "soc_analyst")
        admins["inactive"] = await _user(conn, tenant, "tenant_admin", active=False)
        admins["other"] = users[other]

    previous = app.dependency_overrides.get(get_current_user)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        c = _Ctx(owner, client, tenant, other, users)
        c.admins = admins
        c.act_as(tenant, ADMIN_PERMS)
        app.dependency_overrides[get_current_user] = lambda: c.principal
        try:
            yield c
        finally:
            if previous is None:
                app.dependency_overrides.pop(get_current_user, None)
            else:
                app.dependency_overrides[get_current_user] = previous
            await app_engine.dispose()
            async with owner.begin() as conn:
                for t in (tenant, other):
                    await conn.execute(text("DELETE FROM agentic_containment_policies WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM authorised_tests WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM agent_approvals WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM agentic_block_expiries WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM agentic_edge_rules WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM agentic_containment_records WHERE tenant_id = :t"), {"t": t})
                    await conn.execute(text("DELETE FROM alerts WHERE tenant_id = :t"), {"t": t})
            await owner.dispose()


async def _decide(c: _Ctx, alert: dict) -> dict:
    response = await c.client.post("/api/v1/agentic/containment/decide", json=alert)
    assert response.status_code == 200, response.text
    return response.json()


async def _put(c: _Ctx, scenario: str, **body) -> httpx.Response:
    return await c.client.put(f"/api/v1/agentic/containment/{scenario}", json=body)


async def _register(c: _Ctx, **overrides) -> httpx.Response:
    now = datetime.now(UTC)
    body = {
        "name": "Q1 purple team",
        "tester": "red-team@example.test",
        "source_networks": ["192.0.2.0/24"],
        "target_patterns": ["web-*"],
        "starts_at": (now - timedelta(minutes=5)).isoformat(),
        "ends_at": (now + timedelta(hours=2)).isoformat(),
    }
    body.update(overrides)
    return await c.client.post("/api/v1/agentic/authorised-tests", json=body)


async def test_a_scenario_nobody_configured_is_off(ctx) -> None:
    response = await ctx.client.get("/api/v1/agentic/containment")
    assert response.status_code == 200, response.text
    body = response.json()
    assert {s["scenario"] for s in body["scenarios"]} >= {"web_shell_chain", "credential_burst", "decoy_credential_used"}
    assert all(s["mode"] == "off" and not s["configured"] for s in body["scenarios"])

    decision = await _decide(ctx, WEB_SHELL)
    assert decision["scenario"] == "web_shell_chain"
    assert decision["mode"] == "off" and decision["actions"] == []
    assert "off for this tenant" in decision["reason"]

    unrelated = await _decide(ctx, {"rule_id": "web-sqli", "src_ip": "192.0.2.10"})
    assert unrelated["scenario"] is None and unrelated["mode"] == "off"


async def test_live_carries_exactly_the_chosen_actions_and_timing(ctx) -> None:
    response = await _put(ctx, "web_shell_chain", mode="live", actions=["isolate_host"], approval_minutes=10, escalate_after_minutes=4)
    assert response.status_code == 200, response.text
    assert response.json()["version"] == 1

    decision = await _decide(ctx, WEB_SHELL)
    assert decision["mode"] == "live"
    assert decision["actions"] == ["isolate_host"]
    assert decision["require_approval"] is True
    assert decision["approval"] == {"expires_hours": round(10 / 60, 4), "escalate_after_minutes": 4}

    again = await _put(ctx, "web_shell_chain", mode="preview", actions=["block_ip", "isolate_host"], require_approval=False)
    assert again.json()["version"] == 2
    decision = await _decide(ctx, WEB_SHELL)
    assert decision["mode"] == "preview"
    # Catalogue order, whatever order they were sent in.
    assert decision["actions"] == ["isolate_host", "block_ip"]
    assert decision["require_approval"] is False

    async with ctx.owner.connect() as conn:
        audits = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'agentic:containment_policy'"),
                {"t": ctx.tenant},
            )
        ).scalar_one()
    assert audits == 2


async def test_a_scenario_cannot_be_widened_on_write_or_by_editing_the_row(ctx) -> None:
    outside = await _put(ctx, "credential_burst", mode="live", actions=["isolate_host"])
    assert outside.status_code == 422
    assert "isolate_host" in outside.json()["detail"]
    assert (await _put(ctx, "no_such_scenario", mode="live")).status_code == 404
    late = await _put(ctx, "credential_burst", mode="live", approval_minutes=10, escalate_after_minutes=10)
    assert late.status_code == 422
    assert (await _put(ctx, "credential_burst", mode="live", actions=[])).status_code == 422

    assert (await _put(ctx, "credential_burst", mode="live", actions=["revoke_session"])).status_code == 200
    async with ctx.owner.begin() as conn:
        await conn.execute(
            text(
                "UPDATE agentic_containment_policies SET actions = ARRAY['isolate_host', 'disable_user'] "
                "WHERE tenant_id = :t AND scenario = 'credential_burst'"
            ),
            {"t": ctx.tenant},
        )
    decision = await _decide(ctx, {"rule_id": "weak-signal-credential-and-privilege", "username": "deploy-bot"})
    assert decision["actions"] == ["disable_user"]


async def test_writing_a_policy_needs_settings_write(ctx) -> None:
    ctx.act_as(ctx.tenant, READER_PERMS)
    assert (await _put(ctx, "web_shell_chain", mode="live")).status_code == 403
    assert (await ctx.client.get("/api/v1/agentic/containment")).status_code == 200
    assert (await _register(ctx)).status_code == 403


async def test_an_authorised_test_stands_containment_down_inside_its_scope_only(ctx) -> None:
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["isolate_host"])).status_code == 200
    registered = await _register(ctx)
    assert registered.status_code == 201, registered.text
    test = registered.json()
    assert test["state"] == "active" and test["signature_verified"] is True
    assert "signature" not in test

    inside = await _decide(ctx, WEB_SHELL)
    assert inside["mode"] == "off"
    assert inside["authorised_test"]["id"] == test["id"]
    assert "Q1 purple team" in inside["reason"]

    # Outside the networks, outside the targets, or naming no target: contained.
    assert (await _decide(ctx, {**WEB_SHELL, "src_ip": "198.51.100.10"}))["mode"] == "live"
    assert (await _decide(ctx, {**WEB_SHELL, "hostname": "db-01"}))["mode"] == "live"
    assert (await _decide(ctx, {"rule_id": "agentic-web-shell-chain", "src_ip": "192.0.2.10"}))["mode"] == "live"

    # Widened in the database after it was signed: it no longer verifies and
    # stands nothing down.
    async with ctx.owner.begin() as conn:
        await conn.execute(
            text("UPDATE authorised_tests SET target_patterns = ARRAY['db-*', 'web-*'] WHERE id = CAST(:id AS uuid)"),
            {"id": test["id"]},
        )
    assert (await _decide(ctx, WEB_SHELL))["mode"] == "live"
    listed = (await ctx.client.get("/api/v1/agentic/authorised-tests")).json()["tests"]
    assert [t["state"] for t in listed] == ["signature_invalid"]


async def test_a_revoked_or_ended_test_stands_nothing_down(ctx) -> None:
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["isolate_host"])).status_code == 200
    test = (await _register(ctx)).json()
    assert (await _decide(ctx, WEB_SHELL))["mode"] == "off"
    ended = await ctx.client.delete(f"/api/v1/agentic/authorised-tests/{test['id']}")
    ended_again = await ctx.client.delete(f"/api/v1/agentic/authorised-tests/{test['id']}")
    assert (ended.status_code, ended_again.status_code) == (204, 404)
    assert (await _decide(ctx, WEB_SHELL))["mode"] == "live"

    later = await _register(
        ctx,
        starts_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        ends_at=(datetime.now(UTC) + timedelta(hours=3)).isoformat(),
    )
    assert later.json()["state"] == "scheduled"
    assert (await _decide(ctx, WEB_SHELL))["mode"] == "live"


async def test_a_test_must_be_a_narrow_window(ctx) -> None:
    assert (await _register(ctx, source_networks=["0.0.0.0/0"])).status_code == 422
    assert (await _register(ctx, target_patterns=["*"])).status_code == 422
    assert (await _register(ctx, ends_at=(datetime.now(UTC) + timedelta(days=40)).isoformat())).status_code == 422
    assert (
        await _register(
            ctx,
            ends_at=(datetime.now(UTC) - timedelta(minutes=10)).isoformat(),
            starts_at=(datetime.now(UTC) - timedelta(hours=1)).isoformat(),
        )
    ).status_code == 422


async def test_one_tenant_never_decides_for_another(ctx) -> None:
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["isolate_host"])).status_code == 200
    assert (await _register(ctx, source_networks=["198.51.100.0/24"])).status_code == 201

    ctx.act_as(ctx.other, ADMIN_PERMS)
    assert (await _decide(ctx, WEB_SHELL))["mode"] == "off"
    body = (await ctx.client.get("/api/v1/agentic/containment")).json()
    assert all(not s["configured"] for s in body["scenarios"])
    assert (await ctx.client.get("/api/v1/agentic/authorised-tests")).json()["tests"] == []

    # The other tenant turns it live, and the first tenant's test does not
    # stand the other's containment down.
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"])).status_code == 200
    decision = await _decide(ctx, {**WEB_SHELL, "src_ip": "198.51.100.10"})
    assert decision["mode"] == "live" and decision["authorised_test"] is None
    assert decision["actions"] == ["block_ip"]


async def test_an_approval_escalates_once_to_the_tenants_admins(ctx, monkeypatch) -> None:
    from app.api.v1.endpoints import approvals

    sent: list[dict] = []

    async def _capture(row, *, event, notify_user_ids=None):
        sent.append({"event": event, "ids": sorted(notify_user_ids or [])})

    monkeypatch.setattr(approvals, "_notify_realtime", _capture)
    created = await ctx.client.post(
        "/api/v1/approvals",
        json={"title": "Approve containing this agentic intrusion", "summary": "web-01", "requested_by": "playbook:x"},
    )
    assert created.status_code == 201, created.text
    approval_id = created.json()["id"]
    sent.clear()

    first = await ctx.client.post(f"/api/v1/approvals/{approval_id}/escalate")
    assert first.status_code == 200, first.text
    assert first.json()["escalated_at"]
    expected = sorted(str(u) for u in (ctx.users[ctx.tenant], ctx.admins["lead"]))
    assert sent == [{"event": "approval_escalated", "ids": expected}]

    second = await ctx.client.post(f"/api/v1/approvals/{approval_id}/escalate")
    assert second.status_code == 200
    assert second.json()["escalated_at"] == first.json()["escalated_at"]
    assert len(sent) == 1

    ctx.act_as(ctx.other, ADMIN_PERMS)
    assert (await ctx.client.post(f"/api/v1/approvals/{approval_id}/escalate")).status_code == 404

    ctx.act_as(ctx.tenant, ADMIN_PERMS)
    decided = await ctx.client.post(
        "/api/v1/approvals",
        json={"title": "Another", "summary": "x", "requested_by": "playbook:x"},
    )
    async with ctx.owner.begin() as conn:
        await conn.execute(text("UPDATE agent_approvals SET status = 'denied' WHERE id = CAST(:id AS uuid)"), {"id": decided.json()["id"]})
    assert (await ctx.client.post(f"/api/v1/approvals/{decided.json()['id']}/escalate")).status_code == 409


async def test_every_scenario_names_a_detection_that_exists() -> None:
    """A renamed rule would leave its scenario matching nothing, silently."""
    from app.services.agentic_actors import BEHAVIOURS
    from app.services.agentic_containment import ACTIONS, SCENARIOS

    known = set(BEHAVIOURS) | {"agentic-tempo"}
    for scenario in SCENARIOS.values():
        assert set(scenario.rules) <= known, scenario.key
        assert set(scenario.default_actions) <= set(scenario.allowed) <= set(ACTIONS), scenario.key
    assert set(BEHAVIOURS) <= {r for s in SCENARIOS.values() for r in s.rules}


# ── Records and tempo ────────────────────────────────────────────────────────

SERVICE = {"X-AiSOC-Service-Token": "engine-secret"}


async def _alert(
    c: _Ctx, tenant: uuid.UUID, *, at: datetime, chain: str | None, stage: str | None, rule: str = "agentic-web-shell-chain"
) -> str:
    async with c.owner.begin() as conn:
        row = await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, rule_id, event_time, created_at, chain_id, chain_stage) "
                "VALUES (:t, :title, 'critical', :rule, :at, :at, :chain, :stage) RETURNING id::text"
            ),
            {"t": tenant, "title": f"{rule} {stage}", "rule": rule, "at": at, "chain": chain, "stage": stage},
        )
        return str(row.scalar_one())


async def _record(
    c: _Ctx,
    tenant: uuid.UUID,
    alert_id: str,
    run_id: str,
    *,
    finished: datetime,
    executed: bool,
    headers=SERVICE,
    scenario: str = "web_shell_chain",
) -> httpx.Response:
    return await c.client.post(
        "/api/v1/playbook-steps/containment-records",
        headers=headers,
        json={
            "tenant_id": str(tenant),
            "alert_id": alert_id,
            "scenario": scenario,
            "run_id": run_id,
            "status": "completed",
            "actions": [{"capability": "isolate_host", "executed": executed, "status": "executed" if executed else "pending_approval"}],
            "finished_at": finished.isoformat(),
        },
    )


async def test_containment_is_set_against_the_attackers_own_pace(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    t0 = datetime.now(UTC) - timedelta(hours=1)
    chain = f"chain-{uuid.uuid4().hex[:8]}"
    # The attacker's story: three stages, 120 s then 180 s apart, so its pace
    # is a median of 150 s per stage.
    await _alert(ctx, ctx.tenant, at=t0, chain=chain, stage="reconnaissance", rule="agentic-tempo")
    shell = await _alert(ctx, ctx.tenant, at=t0 + timedelta(seconds=120), chain=chain, stage="initial-access")
    await _alert(ctx, ctx.tenant, at=t0 + timedelta(seconds=300), chain=chain, stage="execution", rule="det-endpoint-297")
    lone = await _alert(ctx, ctx.tenant, at=t0, chain=None, stage=None)

    seen = t0 + timedelta(seconds=120)
    assert (await _record(ctx, ctx.tenant, shell, "run-ahead", finished=seen + timedelta(seconds=60), executed=True)).status_code == 201
    assert (await _record(ctx, ctx.tenant, shell, "run-behind", finished=seen + timedelta(seconds=400), executed=True)).status_code == 201
    assert (await _record(ctx, ctx.tenant, shell, "run-held", finished=seen + timedelta(seconds=30), executed=False)).status_code == 201
    assert (await _record(ctx, ctx.tenant, lone, "run-alone", finished=t0 + timedelta(seconds=45), executed=True)).status_code == 201

    body = (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()
    by_run = {r["run_id"]: r for r in body["runs"]}
    assert by_run["run-ahead"]["verdict"] == "ahead"
    assert by_run["run-ahead"]["time_to_contain_seconds"] == 60.0
    assert by_run["run-ahead"]["attacker_stage_seconds"] == 150.0
    assert by_run["run-behind"]["verdict"] == "behind"
    assert by_run["run-held"]["verdict"] == "not_contained" and by_run["run-held"]["contained"] is False
    assert by_run["run-alone"]["verdict"] == "not_measured" and by_run["run-alone"]["attacker_stage_seconds"] is None
    assert body["totals"] == {
        "runs": 4,
        "contained": 3,
        "median_time_to_contain_seconds": 60.0,
        "measured": 2,
        "ahead": 1,
        "ahead_rate": 0.5,
    }
    assert set(body["scenarios"]) == {"web_shell_chain"}


async def test_a_record_is_the_engines_alone_and_stays_in_its_tenant(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    now = datetime.now(UTC)
    alert = await _alert(ctx, ctx.tenant, at=now - timedelta(minutes=5), chain=None, stage=None)

    assert (await _record(ctx, ctx.tenant, alert, "r1", finished=now, executed=True, headers={})).status_code == 401
    assert (
        await _record(ctx, ctx.tenant, alert, "r1", finished=now, executed=True, headers={"X-AiSOC-Service-Token": "guess"})
    ).status_code == 401
    assert (await _record(ctx, ctx.tenant, alert, "r1", finished=now, executed=True, scenario="sentient")).status_code == 422

    # Idempotent on the run: a resumed run updates its own row.
    assert (await _record(ctx, ctx.tenant, alert, "r1", finished=now, executed=False)).status_code == 201
    assert (await _record(ctx, ctx.tenant, alert, "r1", finished=now, executed=True)).status_code == 201
    runs = (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"]
    assert [(r["run_id"], r["contained"]) for r in runs] == [("r1", True)]

    ctx.act_as(ctx.other, ADMIN_PERMS)
    assert (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"] == []


# ── Blocks that end ─────────────────────────────────────────────────────────

CF_HANDLE = {"ip": "203.0.113.9", "zone_id": "zone-1", "rule_id": "rule-1", "vendor": "cloudflare"}


async def _block_record(c: _Ctx, alert_id: str, run_id: str, *, finished: datetime, handle: dict) -> httpx.Response:
    return await c.client.post(
        "/api/v1/playbook-steps/containment-records",
        headers=SERVICE,
        json={
            "tenant_id": str(c.tenant),
            "alert_id": alert_id,
            "scenario": "web_shell_chain",
            "run_id": run_id,
            "status": "completed",
            "actions": [
                {"capability": "block_ip", "executed": True, "status": "executed", "vendor_id": "cloudflare", "rollback_data": handle},
                {"capability": "isolate_host", "executed": True, "status": "executed", "vendor_id": "crowdstrike"},
            ],
            "finished_at": finished.isoformat(),
        },
    )


class _Report:
    def __init__(self, status: str) -> None:
        self.status = status
        self.summary = f"{status} summary"
        self.detail = ""


async def _release(c: _Ctx, tenant: uuid.UUID, *, now: datetime) -> list[dict]:
    from app.db.database import AsyncSessionLocal
    from app.db.rls import set_rls_context
    from app.services import agentic_containment

    async with AsyncSessionLocal() as db:
        await set_rls_context(db, tenant)
        settled = await agentic_containment.release_due(db, tenant, now=now)
        await db.commit()
    return settled


async def test_a_block_ends_when_the_policy_says_through_governed_dispatch(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    from app.services import execution_switches, playbook_step_dispatch

    sent: list[dict] = []
    outcome = {"status": "executed"}

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        sent.append(kwargs)
        if outcome["status"] == "boom":
            raise RuntimeError("actions service down")
        return _Report(outcome["status"])

    async def _permitted(db, tenant_id, switch):  # noqa: ANN001, ANN202
        return switch == "playbook_actions_execute"

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    monkeypatch.setattr(execution_switches, "execution_permitted", _permitted)

    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"], block_expires_minutes=2)).status_code == 422
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"], block_expires_minutes=60)).status_code == 200
    assert (await _decide(ctx, WEB_SHELL))["block_expires_minutes"] == 60

    finished = datetime.now(UTC) - timedelta(minutes=5)
    alert = await _alert(ctx, ctx.tenant, at=finished - timedelta(minutes=1), chain=None, stage=None)
    assert (await _block_record(ctx, alert, "run-block", finished=finished, handle=CF_HANDLE)).status_code == 201
    # A vendor that reported no handle: recorded, never guessed at.
    assert (
        await _block_record(ctx, alert, "run-sim", finished=finished, handle={"ip": "198.51.100.3", "rule_type": "block_ip"})
    ).status_code == 201

    runs = {r["run_id"]: r for r in (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"]}
    (pending,) = runs["run-block"]["block_expiries"]
    assert pending["state"] == "pending" and pending["target"] == "203.0.113.9" and pending["vendor_id"] == "cloudflare"
    assert datetime.fromisoformat(pending["expires_at"]) == finished + timedelta(minutes=60)
    (unsupported,) = runs["run-sim"]["block_expiries"]
    assert unsupported["state"] == "unsupported" and "by hand" in unsupported["detail"]

    # Not yet due: nothing is released.
    assert await _release(ctx, ctx.tenant, now=finished + timedelta(minutes=59)) == []
    assert sent == []

    settled = await _release(ctx, ctx.tenant, now=finished + timedelta(minutes=61))
    assert [s["state"] for s in settled] == ["released"]
    (call,) = sent
    assert call["capability"] == "allow_ip" and call["vendor_id"] == "cloudflare" and call["target"] == "203.0.113.9"
    assert call["params"] == {"rule_id": "rule-1", "cf_zone_id": "zone-1"}
    assert call["dry_run"] is False and call["requested_by"] == "agentic-containment:block-expiry"

    # Claimed once: a second sweep releases nothing.
    assert await _release(ctx, ctx.tenant, now=finished + timedelta(minutes=90)) == []

    # The other tenant's sweep never touches this tenant's blocks.
    assert await _release(ctx, ctx.other, now=finished + timedelta(days=1)) == []


@pytest.mark.parametrize(
    ("status", "state"), [("pending_approval", "held"), ("dry_run", "previewed"), ("failed", "failed"), ("boom", "failed")]
)
async def test_a_release_records_what_governance_and_the_vendor_said(ctx, monkeypatch, status, state) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    from app.services import execution_switches, playbook_step_dispatch

    previews: list[bool] = []

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        previews.append(kwargs["dry_run"])
        if status == "boom":
            raise RuntimeError("actions service down")
        return _Report(status)

    async def _not_permitted(db, tenant_id, switch):  # noqa: ANN001, ANN202
        return False

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    monkeypatch.setattr(execution_switches, "execution_permitted", _not_permitted)
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"], block_expires_minutes=5)).status_code == 200
    finished = datetime.now(UTC) - timedelta(minutes=10)
    alert = await _alert(ctx, ctx.tenant, at=finished, chain=None, stage=None)
    assert (await _block_record(ctx, alert, f"run-{status}", finished=finished, handle=CF_HANDLE)).status_code == 201
    settled = await _release(ctx, ctx.tenant, now=datetime.now(UTC))
    assert [s["state"] for s in settled] == [state]
    # The tenant does not let playbooks execute, so the release is a preview.
    assert previews == [True]
    (run,) = (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"]
    assert run["block_expiries"][0]["state"] == state and run["block_expiries"][0]["settled_at"]


async def test_no_expiry_means_the_block_stands(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"])).status_code == 200
    finished = datetime.now(UTC) - timedelta(days=2)
    alert = await _alert(ctx, ctx.tenant, at=finished, chain=None, stage=None)
    assert (await _block_record(ctx, alert, "run-stand", finished=finished, handle=CF_HANDLE)).status_code == 201
    (run,) = (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"]
    assert run["block_expiries"] == []


async def test_the_worker_releases_due_blocks_in_each_tenant(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
    from app.services import execution_switches, playbook_step_dispatch
    from app.workers import agentic_block_expiry

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        return _Report("executed")

    async def _permitted(db, tenant_id, switch):  # noqa: ANN001, ANN202
        return True

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    monkeypatch.setattr(execution_switches, "execution_permitted", _permitted)
    assert (await _put(ctx, "web_shell_chain", mode="live", actions=["block_ip"], block_expires_minutes=5)).status_code == 200
    finished = datetime.now(UTC) - timedelta(minutes=30)
    alert = await _alert(ctx, ctx.tenant, at=finished, chain=None, stage=None)
    assert (await _block_record(ctx, alert, "run-worker", finished=finished, handle=CF_HANDLE)).status_code == 201

    released = await agentic_block_expiry.run_once()
    assert released.get(str(ctx.tenant)) == 1
    (run,) = (await ctx.client.get("/api/v1/agentic/containment/tempo")).json()["runs"]
    assert run["block_expiries"][0]["state"] == "released"


# ── Edge rules ───────────────────────────────────────────────────────────────

JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
EXEC_PERMS = ADMIN_PERMS | {"actions:execute"}


class _Placed:
    def __init__(self, status: str, handle: dict | None = None) -> None:
        self.status = status
        self.summary = f"{status} summary"
        self.detail = "vendor said no" if status == "failed" else ""
        self.rollback_data = handle or {}
        self.executed = status in ("executed", "awaiting_completion")


def _wire_dispatch(monkeypatch, statuses: list[str], *, permitted: bool = True) -> list[dict]:
    from app.services import execution_switches, playbook_step_dispatch

    sent: list[dict] = []

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        sent.append(kwargs)
        status = statuses.pop(0)
        handle = {"vendor": "cloudflare", "zone_id": "Z1", "ruleset_id": "RS1", "rule_id": f"rule-{len(sent)}"}
        return _Placed(status, handle if status == "executed" else None)

    async def _permitted(db, tenant_id, switch):  # noqa: ANN001, ANN202
        return permitted

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    monkeypatch.setattr(execution_switches, "execution_permitted", _permitted)
    return sent


async def test_a_fingerprint_block_is_placed_and_removed_by_its_handle(ctx, monkeypatch) -> None:
    ctx.act_as(ctx.tenant, EXEC_PERMS)
    sent = _wire_dispatch(monkeypatch, ["executed", "executed"])
    placed = await ctx.client.post(
        "/api/v1/agentic/edge-rules",
        json={"kind": "fingerprint", "fingerprint": JA4.upper(), "reason": "agent tempo", "expires_minutes": 60},
    )
    assert placed.status_code == 201, placed.text
    rule = placed.json()
    assert rule["state"] == "active" and rule["removable"] is True and rule["target"] == JA4
    assert rule["expires_at"]
    assert sent[0]["capability"] == "block_fingerprint" and sent[0]["vendor_id"] == "cloudflare"
    assert sent[0]["target"] == JA4 and sent[0]["dry_run"] is False

    removed = await ctx.client.delete(f"/api/v1/agentic/edge-rules/{rule['id']}")
    assert removed.json() == {"id": rule["id"], "state": "removed"}
    assert sent[1]["capability"] == "allow_fingerprint"
    assert sent[1]["params"] == {"rule_id": "rule-1", "ruleset_id": "RS1", "cf_zone_id": "Z1"}
    gone = await ctx.client.delete(f"/api/v1/agentic/edge-rules/{rule['id']}")
    assert gone.status_code == 404

    async with ctx.owner.connect() as conn:
        audits = (
            (
                await conn.execute(
                    text("SELECT action FROM audit_log WHERE tenant_id = :t AND resource = 'agentic_edge_rule' ORDER BY created_at"),
                    {"t": ctx.tenant},
                )
            )
            .scalars()
            .all()
        )
    assert audits == ["agentic:edge_rule_fingerprint", "agentic:edge_rule_removed"]


async def test_a_virtual_patch_names_host_path_and_methods(ctx, monkeypatch) -> None:
    ctx.act_as(ctx.tenant, EXEC_PERMS)
    sent = _wire_dispatch(monkeypatch, ["executed"])
    placed = await ctx.client.post(
        "/api/v1/agentic/edge-rules",
        json={
            "kind": "virtual_patch",
            "host": "Shop.Example.com",
            "path": "/api/upload",
            "methods": ["post", "put"],
            "reason": "exploited",
        },
    )
    assert placed.json()["target"] == "shop.example.com/api/upload"
    assert placed.json()["expires_at"] is None
    assert sent[0]["capability"] == "virtual_patch"
    assert sent[0]["params"] == {"reason": "exploited", "host": "shop.example.com", "path": "/api/upload", "methods": ["POST", "PUT"]}


@pytest.mark.parametrize(
    ("status", "state", "removable"),
    [("pending_approval", "held", False), ("dry_run", "previewed", False), ("failed", "failed", False)],
)
async def test_a_rule_that_was_not_placed_says_so_and_has_nothing_to_remove(ctx, monkeypatch, status, state, removable) -> None:
    ctx.act_as(ctx.tenant, EXEC_PERMS)
    _wire_dispatch(monkeypatch, [status], permitted=status != "dry_run")
    rule = (
        await ctx.client.post(
            "/api/v1/agentic/edge-rules", json={"kind": "fingerprint", "fingerprint": JA4, "reason": "r", "expires_minutes": 30}
        )
    ).json()
    assert rule["state"] == state and rule["removable"] is removable
    assert rule["expires_at"] is None, "a rule that was never placed has nothing to expire"
    if status == "failed":
        assert "vendor said no" in rule["detail"]
    gone = await ctx.client.delete(f"/api/v1/agentic/edge-rules/{rule['id']}")
    assert gone.status_code == 404


async def test_edge_rules_need_actions_execute_and_stay_in_their_tenant(ctx, monkeypatch) -> None:
    _wire_dispatch(monkeypatch, ["executed"])
    ctx.act_as(ctx.tenant, READER_PERMS)
    body = {"kind": "fingerprint", "fingerprint": JA4, "reason": "r"}
    assert (await ctx.client.post("/api/v1/agentic/edge-rules", json=body)).status_code == 403
    ctx.act_as(ctx.tenant, EXEC_PERMS)
    assert (await ctx.client.post("/api/v1/agentic/edge-rules", json={"kind": "virtual_patch", "reason": "r"})).status_code == 422
    assert (await ctx.client.post("/api/v1/agentic/edge-rules", json={**body, "expires_minutes": 1})).status_code == 422
    rule = (await ctx.client.post("/api/v1/agentic/edge-rules", json=body)).json()

    ctx.act_as(ctx.other, EXEC_PERMS)
    assert (await ctx.client.get("/api/v1/agentic/edge-rules")).json()["rules"] == []
    gone = await ctx.client.delete(f"/api/v1/agentic/edge-rules/{rule['id']}")
    assert gone.status_code == 404


async def test_an_edge_rule_with_an_end_time_is_removed_by_the_worker(ctx, monkeypatch) -> None:
    from app.workers import agentic_block_expiry

    ctx.act_as(ctx.tenant, EXEC_PERMS)
    sent = _wire_dispatch(monkeypatch, ["executed", "executed"])
    rule = (
        await ctx.client.post(
            "/api/v1/agentic/edge-rules", json={"kind": "fingerprint", "fingerprint": JA4, "reason": "r", "expires_minutes": 5}
        )
    ).json()
    async with ctx.owner.begin() as conn:
        await conn.execute(
            text("UPDATE agentic_edge_rules SET expires_at = now() - interval '1 minute' WHERE id = CAST(:id AS uuid)"), {"id": rule["id"]}
        )
    released = await agentic_block_expiry.run_once()
    assert released.get(str(ctx.tenant)) == 1
    assert sent[1]["capability"] == "allow_fingerprint" and sent[1]["requested_by"] == "agentic-edge-rule:expiry"
    (listed,) = (await ctx.client.get("/api/v1/agentic/edge-rules")).json()["rules"]
    assert listed["state"] == "removed" and listed["removed_at"]


# ── Exposed secrets ──────────────────────────────────────────────────────────


class _Read:
    def __init__(self, *, executed: bool, output=None, status: str = "executed") -> None:  # noqa: ANN001
        self.executed = executed
        self.output = output
        self.status = status
        self.summary = "read" if executed else "GitHub credentials not configured"
        self.detail = ""


SCANNING = [
    {"number": 1, "secret_type": "aws_access_key_id", "repository": "acme/infra", "validity": "inactive", "publicly_leaked": False},
    {"number": 2, "secret_type": "anthropic_api_key", "repository": "acme/site", "validity": "active", "publicly_leaked": True},
    {"number": 3, "secret_type": "mystery_token", "repository": "acme/site", "validity": "unknown", "publicly_leaked": True},
]


async def test_exposed_secrets_say_which_an_agent_can_reach_and_what_takes_each_away(ctx, monkeypatch) -> None:
    from app.services import playbook_step_dispatch

    sent: list[dict] = []

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        sent.append(kwargs)
        return _Read(executed=True, output=SCANNING)

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    async with ctx.owner.begin() as conn:
        await conn.execute(
            text("INSERT INTO connectors (id, tenant_id, name, connector_type, category) VALUES (:i, :t, 'aws', 'aws', 'cloud')"),
            {"i": uuid.uuid4(), "t": ctx.tenant},
        )
    body = (await ctx.client.get("/api/v1/agentic/exposed-secrets", params={"org": "acme"})).json()
    assert sent[0]["capability"] == "get_secret_scanning_alerts" and sent[0]["target"] == "acme"
    assert body["read"] is True
    assert [s["number"] for s in body["secrets"]] == [2, 3, 1], "reachable and public first, then those with a verb"
    anthropic, mystery, aws = body["secrets"]
    assert anthropic["agent_reachable"] and anthropic["why"] == ["leaked in public", "the provider still accepts it"]
    assert anthropic["rotation"]["capability"] == "revoke_token" and anthropic["rotation"]["integration"] is False
    assert mystery["rotation"] is None
    assert aws["agent_reachable"] is False
    assert aws["rotation"] == {
        "vendor_id": "aws",
        "capability": "deactivate_access_key",
        "target": "the access key id (AKIA...)",
        "requires": ["user_name"],
        "reversible": True,
        "integration": True,
    }
    assert body["totals"] == {"open": 3, "agent_reachable": 2, "publicly_leaked": 2, "active": 1, "with_a_verb": 2}
    async with ctx.owner.begin() as conn:
        await conn.execute(text("DELETE FROM connectors WHERE tenant_id = :t"), {"t": ctx.tenant})


async def test_a_read_that_did_not_happen_is_not_an_empty_list(ctx, monkeypatch) -> None:
    from app.services import playbook_step_dispatch

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        return _Read(executed=False, status="no_integration")

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    body = (await ctx.client.get("/api/v1/agentic/exposed-secrets", params={"org": "acme"})).json()
    assert body["read"] is False and body["totals"] is None
    assert "not configured" in body["reason"]
    assert (await ctx.client.get("/api/v1/agentic/exposed-secrets", params={"org": "acme/x"})).status_code == 422


async def test_an_exposed_key_is_taken_away_through_governed_dispatch(ctx, monkeypatch) -> None:
    from app.services import execution_switches, playbook_step_dispatch

    sent: list[dict] = []

    async def _dispatch(db, **kwargs):  # noqa: ANN001, ANN003, ANN202
        sent.append(kwargs)
        return _Placed("pending_approval")

    async def _permitted(db, tenant_id, switch):  # noqa: ANN001, ANN202
        return True

    monkeypatch.setattr(playbook_step_dispatch, "dispatch_step", _dispatch)
    monkeypatch.setattr(execution_switches, "execution_permitted", _permitted)
    ctx.act_as(ctx.tenant, READER_PERMS)
    body = {"secret_type": "aws_access_key_id", "target": "AKIAEXAMPLE1234", "params": {"user_name": "deploy"}, "reason": "public repo"}
    assert (await ctx.client.post("/api/v1/agentic/exposed-secrets/contain", json=body)).status_code == 403

    ctx.act_as(ctx.tenant, EXEC_PERMS)
    missing = await ctx.client.post("/api/v1/agentic/exposed-secrets/contain", json={**body, "params": {}})
    assert missing.status_code == 422 and "user_name" in missing.json()["detail"]
    unknown = await ctx.client.post("/api/v1/agentic/exposed-secrets/contain", json={**body, "secret_type": "mystery_token"})
    assert unknown.status_code == 422
    assert sent == []

    result = (await ctx.client.post("/api/v1/agentic/exposed-secrets/contain", json=body)).json()
    assert result["status"] == "pending_approval" and result["executed"] is False
    (call,) = sent
    assert call["capability"] == "deactivate_access_key" and call["vendor_id"] == "aws"
    assert call["target"] == "AKIAEXAMPLE1234" and call["params"] == {"user_name": "deploy", "reason": "public repo"}
    assert call["dry_run"] is False

    async with ctx.owner.connect() as conn:
        changes = (
            await conn.execute(
                text("SELECT changes FROM audit_log WHERE tenant_id = :t AND action = 'agentic:exposed_secret_contained'"),
                {"t": ctx.tenant},
            )
        ).scalar_one()
    assert changes["target_suffix"] == "1234" and "AKIAEXAMPLE1234" not in str(changes)
