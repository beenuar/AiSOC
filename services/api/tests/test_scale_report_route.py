"""The scale report route serves what the committed results say, through the real app.

Each headline is recomputed here from the raw result file it names, so the
route cannot publish a figure the results do not hold, and the figures no run
measured must arrive with no value rather than as zero.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.asyncio

REPO = Path(__file__).resolve().parents[3]


async def _get(role: str, permissions: frozenset[str]) -> httpx.Response:
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            role=role,
            email="p@example.test",
            resolved_permissions=permissions,
        )

    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            return await client.get("/api/v1/performance/scale-report")
    finally:
        app.dependency_overrides.pop(get_current_user, None)


async def test_every_headline_is_the_value_in_the_run_it_names() -> None:
    response = await _get("analyst", frozenset({"settings:read"}))
    assert response.status_code == 200
    body = response.json()
    assert body["not_a_production_slo"] is True and body["slo_disclaimer"]
    assert {"compose", "kind"} <= set(body["headlines"])
    for deployment in body["headlines"].values():
        for key in ("highest_ingest_accepted_eps", "highest_pipeline_eps"):
            headline = deployment[key]
            raw = json.loads((REPO / headline["run"]).read_text())
            metric = key.removeprefix("highest_")
            assert headline["value"] == round(raw["metrics"][metric]["value"], 2)
            assert headline["measured_at"] == raw["measured_at"]


async def test_what_no_run_measured_reads_as_not_measured_never_zero() -> None:
    body = (await _get("analyst", frozenset({"settings:read"}))).json()
    for key in ("compute_usd_per_gb_ingested", "total_usd_per_gb_ingested"):
        assert body["cost"][key]["measured"] is False and "value" not in body["cost"][key]
        assert body["cost"][key]["reason"]
    storage = body["cost"]["storage_usd_per_raw_tb"]
    assert storage["modeled"] is True and storage["measured"] is False
    model = json.loads((REPO / "docs" / "decisions" / "storage-cost-model.json").read_text())
    assert storage["value"] == model["usd_per_raw_tb_ingested"]
    reference = body["reference_hardware"]
    committed = sorted(p.name for p in (REPO / "docs" / "perf" / "results").glob("*-reference-*.json"))
    assert reference["measured"] is bool(committed)
    if not committed:
        assert "value" not in reference and reference["reason"]


async def test_a_user_without_settings_read_is_refused() -> None:
    response = await _get("viewer", frozenset({"alerts:read"}))
    assert response.status_code == 403
