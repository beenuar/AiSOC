"""Training mode, through the shipped app and real PostgreSQL.

A closed case with a decided disposition, recorded techniques and an
approved action is replayed blind and scored. The scenario must not carry
anything that gives the ending away, and the score must come from what the
case recorded.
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


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the training mode proof requires live PostgreSQL")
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

    tenant, uid, other_uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    who = {"user": uid}
    perms = {"cases:read"}
    closed, still_open, undecided = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    a1, a2, a3 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=who["user"],
            tenant_id=tenant,
            role="analyst",
            email=f"{who['user'].hex[:6]}@example.test",
            resolved_permissions=frozenset(perms),
        )

    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'train', :slug)"), {"id": tenant, "slug": "tr-" + tenant.hex}
        )
        for u in (uid, other_uid):
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                {"id": u, "t": tenant, "e": f"{u.hex[:6]}@example.test"},
            )
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, description, severity, status, disposition, ai_summary, "
                "affected_hosts, raw_event) VALUES "
                "(:a1, :t, 'Beacon to rare domain', 'Periodic HTTPS to a new domain', 'high', 'resolved', 'true_positive', "
                "'AGENT VERDICT: confirmed C2', '[\"WS-12\"]', CAST(:raw AS jsonb)), "
                "(:a2, :t, 'Odd login', 'Login from a new country', 'low', 'resolved', NULL, NULL, '[]', '{}'), "
                "(:a3, :t, 'Scanner noise', 'Port scan from a vendor range', 'low', 'closed', 'false_positive', NULL, '[]', '{}')"
            ),
            {"a1": a1, "a2": a2, "a3": a3, "t": tenant, "raw": json.dumps({"full_log": "GET /beacon HTTP/1.1 Host: rare-domain.example"})},
        )
        await conn.execute(
            text(
                "INSERT INTO aisoc_cases (id, tenant_id, title, severity, status, alert_ids, mitre_techniques, summary, resolution) VALUES "
                "(:c1, :t, 'C2 on WS-12', 'high', 'resolved', ARRAY[:a1]::uuid[], '[\"T1071.001\", \"T1573\"]', "
                "'SUMMARY GIVES IT AWAY', 'RESOLUTION GIVES IT AWAY'), "
                "(:c2, :t, 'Still open', 'medium', 'investigating', ARRAY[:a1]::uuid[], '[]', NULL, NULL), "
                "(:c3, :t, 'Never decided', 'low', 'closed', ARRAY[:a2]::uuid[], '[]', NULL, NULL)"
            ),
            {"c1": closed, "c2": still_open, "c3": undecided, "t": tenant, "a1": a1, "a2": a2},
        )
        await conn.execute(
            text(
                "INSERT INTO agent_approvals (id, tenant_id, case_id, title, summary, status, action, risk_level, requested_by) VALUES "
                "(:id, :t, :c, 'Isolate WS-12', 'Isolate the beaconing host', 'approved', "
                "'{\"capability\": \"isolate_host\"}', 'high', 'agent'), "
                "(:id2, :t, :c, 'Wipe WS-12', 'Reimage the host', 'denied', '{\"capability\": \"wipe_host\"}', 'critical', 'agent')"
            ),
            {"id": uuid.uuid4(), "id2": uuid.uuid4(), "t": tenant, "c": str(closed)},
        )

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, who, other_uid, closed, still_open, undecided
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def test_only_closed_cases_with_a_recorded_outcome_are_scenarios(api) -> None:
    client, _perms, _seed, _who, _other, closed, still_open, undecided = api
    items = (await client.get("/api/v1/training/scenarios")).json()["items"]
    assert [i["caseId"] for i in items] == [str(closed)]
    for case in (still_open, undecided):
        assert (await client.post("/api/v1/training/attempts", json={"caseId": str(case)})).status_code == 422


async def test_the_scenario_is_blind_and_the_score_comes_from_the_case(api) -> None:
    client, _perms, seed, _who, _other, closed, _open, _undecided = api
    started = await client.post("/api/v1/training/attempts", json={"caseId": str(closed)})
    assert started.status_code == 201, started.text
    attempt = started.json()
    # The question prompts list every choice, so they are left out of the check.
    blob = json.dumps({k: v for k, v in attempt["scenario"].items() if k != "questions"})
    for spoiler in ("AGENT VERDICT", "true_positive", "GIVES IT AWAY", "T1071", "isolate_host"):
        assert spoiler not in blob, f"the scenario gives away {spoiler!r}"
    assert attempt["scenario"]["alerts"][0]["evidence"].startswith("GET /beacon")
    assert attempt["answers"] is None and attempt["score"] is None

    submitted = await client.post(
        f"/api/v1/training/attempts/{attempt['id']}/submit",
        json={"verdict": "true_positive", "severity": "medium", "techniques": ["t1071.001"], "actions": ["isolate_host", "disable_user"]},
    )
    assert submitted.status_code == 200, submitted.text
    result = submitted.json()
    parts = result["breakdown"]["parts"]
    assert parts["verdict"]["earned"] == 1.0
    assert parts["severity"]["earned"] == 0.5, "one tier off earns half"
    assert parts["techniques"]["earned"] == 0.5, "one of the two recorded techniques"
    assert parts["actions"]["earned"] == 0.5, "the denied wipe is not part of the key"
    assert result["score"] == round(40 + 10 + 12.5 + 7.5)
    assert result["answerKey"] == {
        "verdict": "true_positive",
        "severity": "high",
        "techniques": ["T1071.001", "T1573"],
        "actions": ["isolate_host"],
    }

    again = await client.post(f"/api/v1/training/attempts/{attempt['id']}/submit", json={"verdict": "false_positive", "severity": "high"})
    assert again.status_code == 409
    async with seed.connect() as conn:
        untouched = (await conn.execute(text("SELECT status, severity FROM aisoc_cases WHERE id = :id"), {"id": closed})).one()
    assert tuple(untouched) == ("resolved", "high"), "training never writes to the case"


async def test_parts_the_case_did_not_record_are_not_scored(api) -> None:
    client, _perms, seed, _who, _other, closed, _open, _undecided = api
    async with seed.begin() as conn:
        await conn.execute(text("UPDATE aisoc_cases SET mitre_techniques = '[]' WHERE id = :id"), {"id": closed})
        await conn.execute(text("DELETE FROM agent_approvals WHERE case_id = :c"), {"c": str(closed)})
    attempt = (await client.post("/api/v1/training/attempts", json={"caseId": str(closed)})).json()
    result = (
        await client.post(f"/api/v1/training/attempts/{attempt['id']}/submit", json={"verdict": "true_positive", "severity": "high"})
    ).json()
    assert result["breakdown"]["parts"]["techniques"] == {"scored": False, "reason": "the case recorded no ATT&CK techniques"}
    assert result["breakdown"]["outOf"] == 60
    assert result["score"] == 100, "full marks over the parts that could be scored"


async def test_attempts_are_personal_and_the_team_view_needs_reports_read(api) -> None:
    client, perms, _seed, who, other, closed, _open, _undecided = api
    attempt = (await client.post("/api/v1/training/attempts", json={"caseId": str(closed)})).json()
    who["user"] = other
    assert (await client.get(f"/api/v1/training/attempts/{attempt['id']}")).status_code == 404
    assert (
        await client.post(f"/api/v1/training/attempts/{attempt['id']}/submit", json={"verdict": "true_positive", "severity": "high"})
    ).status_code == 404
    assert (await client.get("/api/v1/training/attempts")).json()["items"] == []
    assert (await client.get("/api/v1/training/attempts", params={"scope": "team"})).status_code == 403
    perms.add("reports:read")
    team = (await client.get("/api/v1/training/attempts", params={"scope": "team"})).json()["items"]
    assert [t["id"] for t in team] == [attempt["id"]]
    assert team[0]["answers"] is None, "an unsubmitted attempt shows no answers"
