"""The executable-gap route reports the shipped index, through the real app.

The figures are compared with the committed corpus statistics, which
``scripts/generate_corpus_stats.py`` derives independently from the rulesets
the engine loads, so the route cannot report a different corpus than the one
the docs and console publish.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.asyncio

REPO = Path(__file__).resolve().parents[3]


async def test_the_gap_matches_the_published_corpus_figures() -> None:
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="viewer", email="v@example.test", resolved_permissions=frozenset()
        )

    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            body = (await client.get("/api/v1/marketplace/executable-gap")).json()
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    stats = json.loads((REPO / "apps" / "web" / "src" / "data" / "corpus-stats.json").read_text())
    assert (body["executable"], body["onDisk"]) == (stats["executable"], stats["onDisk"])
    assert body["notExecutable"] == stats["quarantined"] == body["onDisk"] - body["executable"]
    by_source = {s["source"]: s for s in body["sources"]}
    sigma = by_source["sigma-imports"]
    assert sigma["executable"] > 0 and sigma["notExecutable"] > 0
    assert all(r["rules"] > 0 and r["reason"] for s in body["sources"] for r in s["reasons"])
    assert by_source["splunk-imports"]["executable"] == 0, "no SPL translator exists; the route must not say otherwise"
