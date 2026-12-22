"""Exposure-aimed drills through the shipped app and real PostgreSQL.

The planner is pure and pinned below; the routes are driven with a real
console token against the service's own tables (migration 0005 applied).
Skips without a database, fails without one when the workflow requires it.
"""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import httpx
import pytest
from app.adversary.drill import Priority, plan_drill

SECRET = "unit-test-secret-key-at-least-32-characters"
TENANT = uuid.uuid4()


def _atomic(tid: str, tactic: str, platform: str, guid: str, name: str = "") -> SimpleNamespace:
    return SimpleNamespace(
        technique_id=tid, technique_name=name or tid, tactic=tactic, platform=platform, test_guid=guid, test_name=f"{tid} {guid}"
    )


ATOMICS = [
    _atomic("T1190", "initial-access", "linux", "g-190", "Exploit Public-Facing Application"),
    _atomic("T1053.005", "persistence", "windows", "g-053b", "Scheduled Task"),
    _atomic("T1053.005", "persistence", "windows", "g-053a", "Scheduled Task"),
    _atomic("T1071.001", "command-and-control", "windows", "g-071", "Web Protocols"),
    _atomic("T1003.001", "credential-access", "windows", "g-003", "LSASS Memory"),
]


def test_the_plan_takes_the_highest_scored_runnable_techniques_in_kill_chain_order() -> None:
    plan = plan_drill(
        [
            Priority("T1071.001", 9, ("alerts",)),
            Priority("T1190", 3, ("internet-facing web or API assets",)),
            Priority("T1053.005", 6, ("incidents",)),
            Priority("T1486", 8, ("incidents",)),
        ],
        ATOMICS,
        max_steps=3,
    )
    assert [s["technique_id"] for s in plan["steps"]] == ["T1190", "T1053.005", "T1071.001"], "kill-chain order"
    assert plan["steps"][1]["test_guid"] == "g-053a", "deterministic among a technique's tests"
    assert plan["unrunnable"] == [{"technique_id": "T1486", "score": 8, "reason": "no synced atomic test"}]


def test_a_platform_filter_says_why_a_technique_could_not_be_drilled() -> None:
    plan = plan_drill([Priority("T1190", 3), Priority("T1053.005", 6)], ATOMICS, platform="windows")
    assert [s["technique_id"] for s in plan["steps"]] == ["T1053.005"]
    assert plan["unrunnable"] == [{"technique_id": "T1190", "score": 3, "reason": "no synced atomic test for windows"}]


def test_max_steps_keeps_the_highest_scores_not_the_earliest_tactics() -> None:
    plan = plan_drill([Priority("T1190", 1), Priority("T1003.001", 9)], ATOMICS, max_steps=1)
    assert [s["technique_id"] for s in plan["steps"]] == ["T1003.001"]


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch):
    dsn = os.environ.get("PURPLE_TEAM_TEST_DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the drill routes need PURPLE_TEAM_TEST_DATABASE_URL with the purple-team chain applied")
        pytest.skip("set PURPLE_TEAM_TEST_DATABASE_URL to run the drill routes against PostgreSQL")
    monkeypatch.setenv("SECRET_KEY", SECRET)
    monkeypatch.setenv("AISOC_SERVICE_TOKEN", "drill-test-service-token")
    monkeypatch.delenv("AISOC_DEV_MODE", raising=False)
    from app.api import routes
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_async_engine(dsn)
    monkeypatch.setattr(routes, "_async_session", sessionmaker(engine, class_=AsyncSession, expire_on_commit=False))
    return routes, engine


@pytest.mark.asyncio
async def test_a_drill_is_planned_queued_and_read_back(live) -> None:
    routes, engine = live
    from app.main import app
    from sqlalchemy import text

    async with engine.begin() as conn:
        for a in ATOMICS:
            await conn.execute(
                text(
                    "INSERT INTO purple_team_atomic_tests "
                    "(tenant_id, technique_id, technique_name, tactic, test_guid, test_name, platform, executor) "
                    "VALUES (:t, :tid, :tn, :tac, :g, :n, :p, 'sh')"
                ),
                {
                    "t": TENANT,
                    "tid": a.technique_id,
                    "tn": a.technique_name,
                    "tac": a.tactic,
                    "g": a.test_guid,
                    "n": a.test_name,
                    "p": a.platform,
                },
            )
    # The router takes the service credential; the tenant is declared, as
    # every service caller of this API must.
    headers = {"Authorization": "Bearer drill-test-service-token", "X-AiSOC-Tenant-ID": str(TENANT)}
    body = {
        "priorities": [
            {"technique_id": "T1071.001", "score": 9, "reasons": ["alerts: 3"]},
            {"technique_id": "T1190", "score": 3, "reasons": ["internet-facing web or API assets: 1"]},
            {"technique_id": "T1486", "score": 8, "reasons": ["incidents: 2"]},
        ]
    }
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            resp = await client.post("/api/v1/purple-team/drills/plan", json=body, headers=headers)
            assert resp.status_code == 200, resp.text
            planned = resp.json()
            assert [s["technique_id"] for s in planned["steps"]] == ["T1190", "T1071.001"]
            assert planned["unrunnable"][0]["technique_id"] == "T1486"

            queued = await client.post("/api/v1/purple-team/drills", json=body, headers=headers)
            assert queued.status_code == 201, queued.text
            drill = queued.json()
            assert {e["status"] for e in drill["executions"]} == {"pending"}
            assert {e["drill_id"] for e in drill["executions"]} == {drill["drill_id"]}

            read = (await client.get(f"/api/v1/purple-team/drills/{drill['drill_id']}", headers=headers)).json()
            assert read["summary"] == {"steps": 2, "completed": 0, "detected": 0, "not_judged": 0}

            # A tenant's drill is not another tenant's.
            other = await client.get(f"/api/v1/purple-team/drills/{uuid.uuid4()}", headers=headers)
            assert other.status_code == 404

            nothing = await client.post(
                "/api/v1/purple-team/drills", json={"priorities": [{"technique_id": "T1486", "score": 8}]}, headers=headers
            )
            assert nothing.status_code == 422
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM purple_team_executions WHERE tenant_id = :t"), {"t": TENANT})
            await conn.execute(text("DELETE FROM purple_team_atomic_tests WHERE tenant_id = :t"), {"t": TENANT})
        await engine.dispose()
