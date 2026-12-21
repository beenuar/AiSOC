"""What fusion learned about an alert survives the write.

``FusionEngine`` fills ``FusedAlert.enrichments`` with indicator matches
from the tenant's IOC store, external threat-intel hits, asset context,
the principal's privilege at event time and the attack story. The confidence
scorer reads them in memory, and then the alert row was written without
them: ``alerts.enrichment_data`` had no writer anywhere, so the narrative
projection and the entity rail, which both read it, always saw ``{}``, and
nothing in Postgres could say which intel feed an alert matched.
"""

from __future__ import annotations

import json

import pytest
from app.models.alert import FusionDecision
from app.services.alert_sink import AlertSink, PersistOutcome

from tests.test_alert_sink_issue_1244 import (
    _column_value,
    _fused,
    _insert_statement,
    _StubPool,
)


async def _persist(fused):
    pool = _StubPool(row={"id": fused.id})
    sink = AlertSink("postgresql://x")
    sink._pool = pool
    result = await sink.persist(fused)
    assert result.outcome is PersistOutcome.INSERTED
    return _insert_statement(pool)


@pytest.mark.asyncio
async def test_indicator_matches_reach_the_enrichment_column() -> None:
    fused = _fused(FusionDecision.NEW_ALERT)
    fused.enrichments["ti_hits"] = [{"ioc_type": "ip", "value": "203.0.113.7", "source": "feed-a", "effective_confidence": 72.0}]
    fused.enrichments["ti_source"] = "tenant_ioc_store"

    sql, args = await _persist(fused)
    stored = json.loads(_column_value(sql, args, "enrichment_data"))
    assert stored["ti_source"] == "tenant_ioc_store"
    assert stored["ti_hits"][0]["source"] == "feed-a"


@pytest.mark.asyncio
async def test_an_alert_with_no_enrichment_writes_an_empty_object() -> None:
    """The column is NOT NULL with a `{}` default; the sink must not send NULL."""
    fused = _fused(FusionDecision.NEW_ALERT)
    fused.enrichments.clear()

    sql, args = await _persist(fused)
    assert json.loads(_column_value(sql, args, "enrichment_data")) == {}


@pytest.mark.asyncio
async def test_values_json_cannot_encode_are_written_as_text() -> None:
    """A datetime in an enrichment must not fail the insert and lose the alert."""
    from datetime import UTC, datetime

    fused = _fused(FusionDecision.NEW_ALERT)
    fused.enrichments["asset_context"] = {"seen_at": datetime(2026, 12, 1, tzinfo=UTC)}

    sql, args = await _persist(fused)
    stored = json.loads(_column_value(sql, args, "enrichment_data"))
    assert stored["asset_context"]["seen_at"].startswith("2026-12-01")
