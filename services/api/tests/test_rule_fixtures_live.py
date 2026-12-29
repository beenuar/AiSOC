"""Custom rule fixtures, through the shipped app and real PostgreSQL.

Every door that can switch a custom rule on or rewrite it is driven as
shipped: the rules API, the console's compatibility routes, bulk toggle and
proposal promotion. Fixtures are rows in ``detection_rule_fixtures``
(migration 189) under row-level security, and the evaluation is the real rule
engine. Only the authenticated identity is substituted.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
import pytest_asyncio
from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

ROOT_LOGIN = """
title: AWS Root Console Login
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    event_name: ConsoleLogin
    user_type: Root
  condition: selection
"""
# The same rule broken the way an edit breaks one: it no longer matches the
# attack it was written for.
BROKEN = ROOT_LOGIN.replace("user_type: Root", "user_type: Rooot")
# And the other way: it now fires on the benign near-miss too.
NOISY = ROOT_LOGIN.replace("    user_type: Root\n", "")

POSITIVE = {"kind": "positive", "label": "root login", "event": {"event_name": "ConsoleLogin", "user_type": "Root"}}
NEGATIVE = {"kind": "negative", "label": "IAM user login", "event": {"event_name": "ConsoleLogin", "user_type": "IAMUser"}}


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the rule fixture proof requires live PostgreSQL with the API migration chain")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, user_id = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=user_id,
        tenant_id=tenant,
        role="detection_engineer",
        email=f"de-{tenant.hex}@example.test",
        resolved_permissions=frozenset({"rules:read", "rules:write", "detections:write", "detections:approve"}),
    )
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'fixtures test', :slug)"), {"id": tenant, "slug": "rf-" + tenant.hex}
        )
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": user_id, "t": tenant, "e": user.email},
        )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, seed, tenant
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            await conn.execute(text("DELETE FROM detection_rules WHERE tenant_id=:t"), {"t": tenant})
        await seed.dispose()


async def _create(client: httpx.AsyncClient, **extra) -> dict:
    body = {"name": "Root console login", "rule_language": "sigma", "rule_body": ROOT_LOGIN, "category": "cloud", **extra}
    resp = await client.post("/api/v1/rules", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def test_a_custom_rule_cannot_be_activated_without_a_positive_and_a_benign_fixture(api) -> None:
    client, _seed, _tenant = api
    rule = await _create(client)

    refused = await client.patch(f"/api/v1/rules/{rule['id']}", json={"status": "active"})
    assert refused.status_code == 409, refused.text
    assert "true-positive fixture and one benign fixture" in refused.json()["detail"]["reason"]

    added = await client.post(f"/api/v1/rules/{rule['id']}/fixtures", json=[POSITIVE])
    assert added.status_code == 201, added.text
    assert (await client.patch(f"/api/v1/rules/{rule['id']}", json={"status": "active"})).status_code == 409

    added = await client.post(f"/api/v1/rules/{rule['id']}/fixtures", json=[NEGATIVE])
    view = added.json()
    assert view["positive"] == 1 and view["negative"] == 1 and view["evaluation"]["passed"] is True

    activated = await client.patch(f"/api/v1/rules/{rule['id']}", json={"status": "active"})
    assert activated.status_code == 200, activated.text
    assert activated.json()["status"] == "active"


async def test_a_body_edit_that_breaks_a_fixture_is_refused_and_nothing_changes(api) -> None:
    client, seed, _tenant = api
    rule = await _create(client, fixtures=[POSITIVE, NEGATIVE])

    for body, what in ((BROKEN, "positive #0 did not fire"), (NOISY, "negative #0 fired")):
        resp = await client.patch(f"/api/v1/rules/{rule['id']}", json={"rule_body": body})
        assert resp.status_code == 409, resp.text
        assert what in resp.json()["detail"]["reason"]

    async with seed.connect() as conn:
        stored = (
            await conn.execute(text("SELECT rule_body, version FROM detection_rules WHERE id=:id"), {"id": uuid.UUID(rule["id"])})
        ).one()
    assert stored.rule_body == ROOT_LOGIN and stored.version == 1

    # A compatible edit goes through.
    ok = await client.patch(f"/api/v1/rules/{rule['id']}", json={"rule_body": ROOT_LOGIN.replace("AWS Root", "AWS root account")})
    assert ok.status_code == 200, ok.text


async def test_the_console_doors_hold_the_same_line(api) -> None:
    client, _seed, _tenant = api
    created = await client.post(
        "/api/v1/detection/rules", json={"name": "Root login", "language": "sigma", "body": ROOT_LOGIN, "enabled": True}
    )
    assert created.status_code == 409, "enabled with no fixtures"
    created = await client.post(
        "/api/v1/detection/rules",
        json={"name": "Root login", "language": "sigma", "body": ROOT_LOGIN, "enabled": True, "fixtures": [POSITIVE, NEGATIVE]},
    )
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    assert (await client.patch(f"/api/v1/detection/rules/{rid}", json={"body": BROKEN})).status_code == 409

    bare = await client.post("/api/v1/detection/rules", json={"name": "Draft", "language": "sigma", "body": ROOT_LOGIN, "enabled": False})
    assert bare.status_code == 201
    toggled = (await client.post("/api/v1/detection/rules/bulk-toggle", json={"ruleIds": [rid, bare.json()["id"]], "enabled": True})).json()
    assert toggled["updated"] == 1
    assert [r["id"] for r in toggled["refused"]] == [bare.json()["id"]]


@pytest.mark.parametrize("outcome", ["reject", "create", "update"])
async def test_proposal_decision_and_promotion_have_separate_actors(api, monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
    from app.core.config import settings
    from app.main import app

    client, seed, tenant = api
    monkeypatch.setattr(settings, "AISOC_FEATURE_DAC", True)
    monkeypatch.setattr(settings, "AISOC_GITHUB_TOKEN", "")
    base_id = (await _create(client))["id"] if outcome == "update" else None
    created = await client.post(
        "/api/v1/detection-proposals",
        json={
            "base_rule_id": base_id,
            "name": "Candidate",
            "category": "cloud",
            "rule_language": "sigma",
            "rule_body": ROOT_LOGIN,
            "positive_fixtures": [POSITIVE["event"]],
            "negative_fixtures": [NEGATIVE["event"]],
        },
    )
    assert created.status_code == 201, created.text
    proposal_id = created.json()["id"]
    path = f"/api/v1/detection-proposals/{proposal_id}"
    evaluated = await client.post(f"{path}/evaluate-rule", json={})
    assert evaluated.status_code == 200, evaluated.text
    assert evaluated.json()["status"] == "eval_passed"

    reviewer = uuid.uuid4()
    email = f"{reviewer}@example.test"
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": reviewer, "t": tenant, "e": email},
        )
    principal = CurrentUser(reviewer, tenant, "admin", email)

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, principal)

    app.dependency_overrides[get_current_user] = operator
    decision = "reject" if outcome == "reject" else "approve"
    reviewed = await client.post(f"{path}/decide", json={"decision": decision, "comment": "private review"})
    assert reviewed.status_code == 200, reviewed.text
    expected: list[tuple[str, uuid.UUID, dict[str, object]]] = [("detection_proposal.decide", reviewer, {"decision": decision})]
    author = uuid.UUID(created.json()["proposed_by_id"])
    principal = CurrentUser(author, tenant, "admin", f"de-{tenant.hex}@example.test")
    promoted = await client.post(f"{path}/promote")
    if outcome == "reject":
        assert promoted.status_code == 412, promoted.text
    else:
        assert promoted.status_code == 200, promoted.text
        assert promoted.json()["decided_by_id"] == str(reviewer)
        rule_id = promoted.json()["promoted_rule_id"]
        assert rule_id and (base_id is None or base_id == rule_id)
        expected.append(("detection_proposal.promote", author, {"rule_id": rule_id, "operation": outcome, "version": 2 if base_id else 1}))
        assert (await client.post(f"{path}/promote")).status_code == 412

    async with seed.connect() as conn:
        rows = (
            await conn.execute(
                text("SELECT * FROM audit_log WHERE tenant_id=:t AND resource_id=:id ORDER BY chain_index"),
                {"t": tenant, "id": proposal_id},
            )
        ).all()
    changes = [row for row in rows if row.metadata.get("status_code", 200) < 400 and "evaluate-rule" not in row.action]
    assert [(row.action, row.actor_id, row.changes) for row in changes] == expected
    assert all(row.resource == "detection_proposal" for row in changes)


async def test_the_last_fixture_of_a_kind_cannot_be_removed_from_an_active_rule(api) -> None:
    client, _seed, _tenant = api
    rule = await _create(client, fixtures=[POSITIVE, NEGATIVE])
    assert (await client.patch(f"/api/v1/rules/{rule['id']}", json={"status": "active"})).status_code == 200
    listed = (await client.get(f"/api/v1/rules/{rule['id']}/fixtures")).json()
    negative = next(f for f in listed["fixtures"] if f["kind"] == "negative")
    resp = await client.delete(f"/api/v1/rules/{rule['id']}/fixtures/{negative['id']}")
    assert resp.status_code == 409
    # And a fixture the active body fails is not added to it.
    failing = {"kind": "positive", "event": {"event_name": "AssumeRole", "user_type": "Root"}}
    assert (await client.post(f"/api/v1/rules/{rule['id']}/fixtures", json=[failing])).status_code == 409


async def test_fixtures_are_tenant_scoped_rows(api) -> None:
    client, seed, tenant = api
    rule = await _create(client, fixtures=[POSITIVE, NEGATIVE])
    async with seed.connect() as conn:
        rows = (
            await conn.execute(text("SELECT tenant_id, kind FROM detection_rule_fixtures WHERE rule_id=:id"), {"id": uuid.UUID(rule["id"])})
        ).all()
    assert sorted(r.kind for r in rows) == ["negative", "positive"]
    assert {r.tenant_id for r in rows} == {tenant}
