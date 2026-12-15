"""Windowed detection costs one Redis round trip per rule per event.

Each windowed rule used to await ZADD, ZREMRANGEBYSCORE, EXPIRE and two
ZCOUNTs one after another, and each sequence rule three writes per matched
stage plus a read per stage. At a few rules and a few thousand events per
second that is tens of thousands of sequential round trips, and Redis
latency, not CPU, sets fusion's ceiling. These tests pin the count so the
pipelining cannot quietly regress, and pin the export of the skip counter
that tells an operator Redis is failing.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import pytest
from app.services.windowed_detection import SequenceRule, WindowedDetectionEngine, WindowRule
from app.workers.consumer import FusionWorker

from tests.redis_doubles import FakeRedis

_THRESHOLD = WindowRule(
    id="wd-rt-bruteforce",
    name="Brute force",
    severity="high",
    category="identity",
    mitre=["T1110"],
    match_when={"event_type": "authentication", "outcome": "failure"},
    group_by="user",
    threshold=3,
    window_seconds=600,
)

_SEQUENCE = SequenceRule(
    id="wd-rt-spray-then-success",
    name="Failures then a success",
    severity="high",
    category="identity",
    mitre=["T1110"],
    sequence=(
        {"event_type": "authentication", "outcome": "failure"},
        {"event_type": "authentication", "outcome": "success"},
    ),
    group_by="user",
    window_seconds=600,
)


def _event(tenant: str, outcome: str, when: float) -> dict[str, Any]:
    raw = {"event_type": "authentication", "outcome": outcome, "user": "alice", "event_time": when}
    return {"tenant_id": tenant, "ocsf_event": {"tenant_uid": tenant, "raw_data": json.dumps(raw)}}


@pytest.mark.asyncio
async def test_a_threshold_rule_below_its_threshold_costs_one_round_trip() -> None:
    redis = FakeRedis()
    engine = WindowedDetectionEngine(redis, rules=(_THRESHOLD,), sequences=())
    tenant = str(uuid4())
    assert await engine.evaluate(_event(tenant, "failure", 1000.0), event_id="e1") == []
    assert redis.round_trips == 1


@pytest.mark.asyncio
async def test_a_crossing_adds_only_the_claim() -> None:
    redis = FakeRedis()
    engine = WindowedDetectionEngine(redis, rules=(_THRESHOLD,), sequences=())
    tenant = str(uuid4())
    for n in range(2):
        await engine.evaluate(_event(tenant, "failure", 1000.0 + n), event_id=f"e{n}")
    before = redis.round_trips
    hits = await engine.evaluate(_event(tenant, "failure", 1002.0), event_id="e2")
    assert [h.rule_id for h in hits] == [_THRESHOLD.id]
    assert redis.round_trips - before == 2, "one pipeline for the observation, one SET NX for the claim"


@pytest.mark.asyncio
async def test_a_sequence_step_costs_one_round_trip_until_it_fires() -> None:
    redis = FakeRedis()
    engine = WindowedDetectionEngine(redis, rules=(), sequences=(_SEQUENCE,))
    tenant = str(uuid4())
    assert not await engine.evaluate(_event(tenant, "failure", 1000.0))
    assert redis.round_trips == 1
    hits = await engine.evaluate(_event(tenant, "success", 1060.0))
    assert [h.rule_id for h in hits] == [_SEQUENCE.id]
    assert redis.round_trips == 3, "the completing event adds its pipeline and the fired marker"


@pytest.mark.asyncio
async def test_a_redis_failure_is_counted_and_exported() -> None:
    redis = FakeRedis()
    redis.failing = True
    engine = WindowedDetectionEngine(redis, rules=(_THRESHOLD,), sequences=(_SEQUENCE,))
    assert await engine.evaluate(_event(str(uuid4()), "failure", 1000.0), event_id="e1") == []
    assert engine.rule_errors == 2

    worker = FusionWorker.__new__(FusionWorker)
    worker._windowed = engine  # noqa: SLF001
    assert worker.get_metrics()["windowed_rule_errors"] == 2


def test_no_windowed_engine_means_no_sample() -> None:
    worker = FusionWorker.__new__(FusionWorker)
    worker._windowed = None  # noqa: SLF001
    assert "windowed_rule_errors" not in worker.get_metrics()
