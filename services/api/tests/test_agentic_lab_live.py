"""The training lab through the shipped app, with attempts on real PostgreSQL.

A learner sees drills without their answers, answers one, and gets the score,
the key and the reason back. Their attempts are theirs: a colleague in the
same tenant does not see them in their own list, and another tenant sees
nothing of either.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the lab proof requires live PostgreSQL")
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
    learner, colleague = uuid.uuid4(), uuid.uuid4()
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'lab', :s)"), {"id": t, "s": "lab-" + t.hex})

    def as_user(uid: uuid.UUID, t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uid, tenant_id=t, role="analyst", email="lab@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(learner, tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {"client": client, "as_user": as_user, "tenant": tenant, "other": other, "learner": learner, "colleague": colleague}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            await conn.execute(text("DELETE FROM agentic_lab_attempts WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})
            await conn.execute(text("DELETE FROM tenants WHERE id IN (:a, :b)"), {"a": tenant, "b": other})
        await owner.dispose()


async def test_a_drill_is_shown_without_its_answer(world) -> None:
    lab = (await world["client"].get("/api/v1/agentic/lab")).json()
    assert lab["synthetic"] is True and len(lab["drills"]) >= 8
    drill = (await world["client"].get("/api/v1/agentic/lab/mutation-after-block")).json()
    assert drill["synthetic"] is True
    assert "key" not in drill and "explanation" not in drill
    assert {o["value"] for o in drill["questions"]["verdict"]} >= {"ai_agent", "automated", "authorised_test"}
    assert (await world["client"].get("/api/v1/agentic/lab/no-such-drill")).status_code == 404


async def test_an_attempt_is_scored_stored_and_explained(world) -> None:
    response = await world["client"].post(
        "/api/v1/agentic/lab/delegated-assistant/attempts",
        json={"verdict": "ai_agent", "scenario": "delegated_action", "action": "disable_user", "evidence": ["on_behalf", "never_done"]},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["score"] == 80
    assert body["breakdown"]["action"] == {"given": "disable_user", "expected": "revoke_session", "points": 0, "of": 20}
    assert "Revoke the assistant's own session" in body["explanation"]
    mine = (await world["client"].get("/api/v1/agentic/lab")).json()["attempts"]
    assert [(a["scenario_id"], a["score"]) for a in mine] == [("delegated-assistant", 80)]


async def test_attempts_are_the_learners_own(world) -> None:
    await world["client"].post(
        "/api/v1/agentic/lab/too-little/attempts",
        json={"verdict": "inconclusive", "scenario": "none", "action": "watch", "evidence": ["few_requests"]},
    )
    world["as_user"](world["colleague"], world["tenant"])
    assert (await world["client"].get("/api/v1/agentic/lab")).json()["attempts"] == []
    world["as_user"](world["learner"], world["other"])
    assert (await world["client"].get("/api/v1/agentic/lab")).json()["attempts"] == [], "another tenant sees nothing"
