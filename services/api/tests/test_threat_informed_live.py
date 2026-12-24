"""Threat-informed coverage gaps, through the shipped app and real PostgreSQL.

The profile is stored on the tenant row and read back under the tenant's
session; the ranking is computed from the committed, pinned artefacts. The
expected ranking is recomputed here from the raw artefacts rather than
trusted from the service.
"""

from __future__ import annotations

import json
import os
import uuid
from collections import Counter
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio
DATA = Path(__file__).resolve().parents[1] / "app" / "data"


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the threat-informed coverage proof requires live PostgreSQL")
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

    tenant, uid = uuid.uuid4(), uuid.uuid4()
    perms = {"rules:read"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=tenant, role="admin", email=f"t-{tenant.hex}@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'tic test', :slug)"), {"id": tenant, "slug": "tic-" + tenant.hex}
        )
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"t-{tenant.hex}@example.test"},
        )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, tenant
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def test_no_profile_ranks_nothing_and_says_why(api) -> None:
    client, _perms, _seed, _tenant = api
    body = (await client.get("/api/v1/detection/coverage/threat-informed")).json()
    assert body["profile"] is None and body["techniques"] == []
    assert "No threat profile" in body["note"]


async def test_the_profile_needs_settings_write_and_known_values(api) -> None:
    client, perms, _seed, _tenant = api
    assert (await client.put("/api/v1/threat-profile", json={"sectors": ["finance"]})).status_code == 403
    perms.add("settings:write")
    bad = await client.put("/api/v1/threat-profile", json={"sectors": ["banking-ish"], "countries": ["ZZ"]})
    assert bad.status_code == 422 and "banking-ish" in bad.json()["detail"] and "ZZ" in bad.json()["detail"]


async def test_the_ranking_follows_the_profile_and_matches_the_artefacts(api) -> None:
    client, perms, seed, tenant = api
    perms.add("settings:write")
    saved = await client.put("/api/v1/threat-profile", json={"sectors": ["finance", "Government"], "countries": ["us"]})
    assert saved.status_code == 200, saved.text
    assert saved.json()["profile"]["sectors"] == ["finance", "government"]
    async with seed.connect() as conn:
        stored = (await conn.execute(text("SELECT settings->'threat_profile' FROM tenants WHERE id=:t"), {"t": tenant})).scalar_one()
    assert stored["countries"] == ["US"]

    body = (await client.get("/api/v1/detection/coverage/threat-informed", params={"limit": 500})).json()

    profiles = json.loads((DATA / "threat_actor_profiles.json").read_text())
    coverage = json.loads((DATA / "threat_informed_coverage.json").read_text())["executable_rules"]
    expected: Counter[str] = Counter()
    relevant = 0
    for actor in profiles["actors"]:
        w = (1 if {"finance", "government"} & set(actor["sectors"]) else 0) + (1 if "US" in actor["countries"] else 0)
        if w:
            relevant += 1
            for t in actor["techniques"]:
                expected[t] += w
    expected_gaps = {t: s for t, s in expected.items() if not coverage.get(t)}

    assert len(body["relevant_groups"]) == relevant > 0
    got = {t["id"]: t["score"] for t in body["techniques"]}
    assert got == expected_gaps, "every gap, with the score recomputed from the artefacts"
    assert all(t["executable_rules"] == 0 for t in body["techniques"])
    scores = [t["score"] for t in body["techniques"]]
    assert scores == sorted(scores, reverse=True)
    assert body["summary"]["gaps"] == len(expected_gaps)
    assert body["groups_without_sector_or_country"] > 0, "the groups the ranking cannot see are counted"

    with_covered = (await client.get("/api/v1/detection/coverage/threat-informed", params={"limit": 500, "include_covered": True})).json()
    assert len(with_covered["techniques"]) == len(expected)
    first_covered = next(i for i, t in enumerate(with_covered["techniques"]) if t["executable_rules"])
    assert all(t["executable_rules"] for t in with_covered["techniques"][first_covered:]), "gaps first"
