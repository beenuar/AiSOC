"""A decoy's marker used later raises an alert, through the real worker.

The markers are read from the decoys' own rows in a real Postgres that holds
the honeytokens schema (``AISOC_TEST_DECOY_DSN``), as the runtime role, and
the watch runs inside the fusion worker on a real Redis
(``AISOC_TEST_REDIS``). Events are the envelopes connectors publish.

Run locally:

    redis-server --port 6379 --daemonize yes
    AISOC_TEST_REDIS=redis://127.0.0.1:6379/0 \\
    AISOC_TEST_DECOY_DSN=postgresql://aisoc_app:...@127.0.0.1:5432/<db with the honeytokens chain> \\
    pytest tests/integration/test_decoy_markers_live.py
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from app.models.alert import AlertSeverity, IncidentSummary, RawAlert
from app.services.agentic_behaviours import AgenticBehaviours, DecoyMarkerSource
from app.services.detection_engine import DetectionEngine
from app.services.fusion_engine import FusionEngine
from app.workers.consumer import FusionWorker

from tests.kafka_doubles import TwoStageProducer

REDIS = os.getenv("AISOC_TEST_REDIS", "").strip()
DSN = os.getenv("AISOC_TEST_DECOY_DSN", "").strip().replace("postgresql+asyncpg://", "postgresql://")
pytestmark = [
    pytest.mark.skipif(not (REDIS and DSN), reason="set AISOC_TEST_REDIS and AISOC_TEST_DECOY_DSN to run the live proof"),
    pytest.mark.asyncio,
]

TENANT = str(uuid.UUID("44444444-4444-4444-4444-444444444444"))
OTHER = str(uuid.UUID("44444444-4444-4444-4444-555555555555"))
MARKER = "pg-primary-k3x9q2.corp.internal"
OTHER_MARKER = "vault-z8w1m4.corp.internal"


class _NullDedup:
    async def is_duplicate(self, _alert):  # noqa: ANN001, ANN202
        return False, None

    async def register(self, _alert):  # noqa: ANN001, ANN202
        return None


class _NullCorrelator:
    async def correlate(self, alert):  # noqa: ANN001, ANN202
        return False, IncidentSummary(id=uuid.uuid4(), tenant_id=alert.tenant_id, title="t", severity=alert.severity)


@pytest_asyncio.fixture
async def redis():  # noqa: ANN201
    aioredis = pytest.importorskip("redis.asyncio")
    client = aioredis.from_url(REDIS, decode_responses=True)
    await client.flushdb()
    yield client
    await client.aclose()


@pytest_asyncio.fixture
async def decoys():  # noqa: ANN201
    import asyncpg

    conn = await asyncpg.connect(DSN)
    ids: list[uuid.UUID] = []

    async def plant(tenant: str, marker: str, *, status: str = "active", retired: list[str] | None = None) -> None:
        decoy = {
            "kind": "env_file",
            "host": "shop.example.com",
            "path": "/.env",
            "markers": [marker, "etl-0a0a0a.corp.internal"],
            "retired_markers": retired or [],
        }
        token_id = uuid.uuid4()
        ids.append(token_id)
        await conn.execute(
            "INSERT INTO honeytokens (id, tenant_id, name, token_type, token_value, metadata, status, expires_at) "
            "VALUES ($1, $2::uuid, 'marker test', 'decoy', 'x', $3::jsonb, $4, $5)",
            token_id,
            tenant,
            json.dumps({"decoy": decoy}),
            status,
            datetime.now(UTC) + timedelta(days=1),
        )

    yield plant
    await conn.execute("DELETE FROM honeytokens WHERE id = ANY($1::uuid[])", ids)
    await conn.close()


class _Harness:
    def __init__(self, redis: Any) -> None:
        self.engine = FusionEngine(_NullDedup(), _NullCorrelator())  # type: ignore[arg-type]
        self.alerts: list[RawAlert] = []
        original = self.engine.process

        async def capture(alert: RawAlert) -> Any:
            self.alerts.append(alert)
            return await original(alert)

        self.engine.process = capture  # type: ignore[method-assign]
        self.source = DecoyMarkerSource(DSN, cache_seconds=0)
        self.worker = FusionWorker(
            self.engine,
            detector=DetectionEngine(rules=[]),
            agentic_behaviours=AgenticBehaviours(redis, decoy_markers=self.source),
        )
        self.worker._producer = TwoStageProducer()  # noqa: SLF001 - the canonical producer double
        self._offset = 0

    async def send(self, message: dict[str, Any]) -> None:
        self._offset += 1
        await self.worker._process_message(message, "aisoc.raw_events", 0, self._offset)

    def markers(self) -> list[RawAlert]:
        return [a for a in self.alerts if a.rule_id == "agentic-decoy-marker-used"]


def _dns(query: str, *, tenant: str = TENANT, client: str = "10.0.4.20") -> dict[str, Any]:
    """A resolver log line as the DNS connectors publish it."""
    normalized = {
        "source": "infoblox_dns",
        "category": "network",
        "severity": "info",
        "title": f"DNS query {query}",
        "src_ip": client,
        "raw_event": {"query": query, "client_ip": client, "rcode": "NXDOMAIN", "timestamp": datetime.now(UTC).isoformat()},
    }
    return {
        "tenant_id": tenant,
        "ocsf_event": {"tenant_uid": tenant, "time": datetime.now(UTC).isoformat(), "raw_data": json.dumps(normalized)},
    }


async def test_a_lookup_of_a_decoy_s_database_host_is_a_critical_alert(redis, decoys) -> None:
    await decoys(TENANT, MARKER)
    h = _Harness(redis)
    await h.send(_dns(MARKER))
    alerts = h.markers()
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity == AlertSeverity.CRITICAL
    assert alert.src_ip == "10.0.4.20" and MARKER in alert.title
    assert alert.mitre_techniques == ["T1552.001", "T1078"]
    # The same source using it again is not news; another source is.
    await h.send(_dns(MARKER))
    await h.send(_dns(MARKER.upper(), client="10.0.9.9"))
    assert [a.src_ip for a in h.markers()] == ["10.0.4.20", "10.0.9.9"]


async def test_ordinary_names_and_another_tenant_s_markers_are_silent(redis, decoys) -> None:
    await decoys(TENANT, MARKER)
    await decoys(OTHER, OTHER_MARKER)
    h = _Harness(redis)
    await h.send(_dns("db.corp.internal"))
    await h.send(_dns(OTHER_MARKER))  # OTHER's decoy, seen in TENANT's telemetry
    await h.send(_dns(MARKER, tenant=OTHER))  # TENANT's decoy, seen in OTHER's telemetry
    assert h.markers() == []


async def test_a_revoked_decoy_s_marker_is_not_watched(redis, decoys) -> None:
    await decoys(TENANT, MARKER, status="revoked")
    h = _Harness(redis)
    await h.send(_dns(MARKER))
    assert h.markers() == []


async def test_the_decoy_s_own_trip_is_not_a_later_use(redis, decoys) -> None:
    await decoys(TENANT, MARKER)
    h = _Harness(redis)
    trip = {
        "event": "honeytoken.triggered",
        "token_type": "decoy",
        "token_name": f"env_file mentioning {MARKER}",
        "source_ip": "203.0.113.9",
    }
    await h.send(
        {"tenant_id": TENANT, "ocsf_event": {"tenant_uid": TENANT, "time": datetime.now(UTC).isoformat(), "raw_data": json.dumps(trip)}}
    )
    assert h.markers() == []


async def test_a_database_without_the_honeytokens_schema_is_no_markers(redis) -> None:
    source = DecoyMarkerSource(DSN.rsplit("/", 1)[0] + "/postgres", cache_seconds=0)
    assert await source.markers(TENANT) == {}


async def test_a_marker_from_before_a_rotation_still_gives_the_reader_away(redis, decoys) -> None:
    """Rotation replaces what a decoy says; an agent that read it earlier
    still has the old hostnames, and using one is the same evidence."""
    await decoys(TENANT, MARKER, retired=["billing-db-r3t1r3.corp.internal"])
    h = _Harness(redis)
    await h.send(_dns("billing-db-r3t1r3.corp.internal"))
    assert len(h.markers()) == 1
