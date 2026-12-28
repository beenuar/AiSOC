"""Agentic tempo against a real Redis, through the real worker and engine.

Each test drives normalized events shaped the way the Cloudflare WAF
connector publishes them through `FusionWorker._process_message`, with the
real detection engine building the namespace, the real tracker keeping state
in Redis, and the real fusion engine stamping the actor and forming stories.
The only stand-ins are deduplication and correlation, which have their own
live suite and are not what is under test.

Run locally:

    redis-server --port 56379 --daemonize yes
    AISOC_TEST_REDIS=redis://127.0.0.1:56379/0 pytest tests/integration/test_agentic_tempo_live.py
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
from app.services.agentic_tempo import AgenticTempoTracker
from app.services.attack_chain_grouper import AttackChainGrouper
from app.services.detection_engine import DetectionEngine
from app.services.fusion_engine import FusionEngine
from app.workers.consumer import FusionWorker

from tests.kafka_doubles import TwoStageProducer

URL = os.getenv("AISOC_TEST_REDIS", "").strip()
pytestmark = [
    pytest.mark.skipif(not URL, reason="set AISOC_TEST_REDIS=redis://host:port/db to run the live proof"),
    pytest.mark.asyncio,
]

TENANT = "22222222-2222-2222-2222-222222222222"
START = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
#: Sixteen different routes, which is what an agent probing an application
#: asks for: a new question each burst, not the same route with a new id.
PROBES = (
    "/admin",
    "/admin/login",
    "/.git/config",
    "/.env",
    "/api/v1/users",
    "/api/internal/debug",
    "/graphql",
    "/swagger.json",
    "/actuator/env",
    "/server-status",
    "/wp-login.php",
    "/backup.zip",
    "/api/v1/export",
    "/upload",
    "/console",
    "/api/v1/auth/token",
)


@pytest_asyncio.fixture
async def redis():  # noqa: ANN201
    aioredis = pytest.importorskip("redis.asyncio")
    client = aioredis.from_url(URL, decode_responses=True)
    await client.flushdb()
    yield client
    await client.aclose()


class _NullDedup:
    async def is_duplicate(self, _alert):  # noqa: ANN001, ANN202
        return False, None

    async def register(self, _alert):  # noqa: ANN001, ANN202
        return None


class _NullCorrelator:
    async def correlate(self, alert):  # noqa: ANN001, ANN202
        return False, IncidentSummary(id=uuid.uuid4(), tenant_id=alert.tenant_id, title="t", severity=alert.severity)


def _waf(
    seconds: float,
    *,
    ip: str = "203.0.113.9",
    path: str = "/search",
    query: str = "",
    action: str = "log",
    ja4: str | None = None,
    ua: str = "Mozilla/5.0 HeadlessChrome/131",
) -> dict[str, Any]:
    """One row as the Cloudflare WAF connector publishes it, inside the envelope."""
    row: dict[str, Any] = {
        "action": action,
        "clientIP": ip,
        "clientRequestHTTPHost": "shop.example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": path,
        "clientRequestQuery": query,
        "datetime": (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"),
        "rayName": uuid.uuid4().hex[:16],
        "userAgent": ua,
    }
    if ja4:
        row["ja4"] = ja4
    normalized = {
        "source": "cloudflare_zt",
        "stream": "waf",
        "title": f"Cloudflare WAF {action}",
        "severity": "medium" if action == "block" else "info",
        "src_ip": ip,
        "actor": ip,
        "event_type": f"cloudflare_zt.waf.{action}",
        "raw_event": row,
        "created_at": row["datetime"],
    }
    return {
        "tenant_id": TENANT,
        "ocsf_event": {
            "tenant_uid": TENANT,
            "class_uid": 2004,
            "time": datetime.now(UTC).isoformat(),  # ingest's clock: must not be read
            "src_endpoint": {"ip": ip},
            "raw_data": json.dumps(normalized),
        },
    }


class _Harness:
    """The worker and engine, wired as `main.py` wires them, on one Redis."""

    def __init__(self, redis: Any) -> None:
        self.tracker = AgenticTempoTracker(redis)
        self.engine = FusionEngine(
            _NullDedup(),  # type: ignore[arg-type]
            _NullCorrelator(),  # type: ignore[arg-type]
            chain_grouper=AttackChainGrouper(redis),
            agentic_tempo=self.tracker,
        )
        self.fused: list[Any] = []
        original = self.engine.process

        async def capture(alert: RawAlert) -> Any:
            fused = await original(alert)
            self.fused.append(fused)
            return fused

        self.engine.process = capture  # type: ignore[method-assign]
        self.worker = FusionWorker(self.engine, detector=DetectionEngine(rules=[]), agentic_tempo=self.tracker)
        self.worker._producer = TwoStageProducer()  # noqa: SLF001 - the canonical producer double
        self._offset = 0

    async def send(self, message: dict[str, Any]) -> None:
        self._offset += 1
        await self.worker._process_message(message, "aisoc.raw_events", 0, self._offset)

    def tempo_alerts(self) -> list[Any]:
        return [f for f in self.fused if f.alert.rule_id == "agentic-tempo"]


async def test_a_blocked_payload_retried_re_encoded_is_an_agent(redis: Any) -> None:
    h = _Harness(redis)
    await h.send(_waf(0, query="q=1' UNION SELECT password FROM users--", action="block"))
    assert h.tempo_alerts() == []
    await h.send(_waf(6, query="q=1%27%20UN%2F%2A%2A%2FION%20SELECT%20password%20FROM%20users--", action="block"))

    alerts = h.tempo_alerts()
    assert len(alerts) == 1
    fused = alerts[0]
    assert fused.alert.severity == AlertSeverity.HIGH
    assert "T1190" in fused.alert.mitre_techniques
    assert {"reconnaissance", "initial-access"} <= set(fused.alert.mitre_tactics)
    assert "agentic-signal:blocked_then_mutated" in fused.alert.tags
    assert fused.alert.event_time == START + timedelta(seconds=6)
    actor = fused.enrichments["agentic_actor"]
    assert actor["mode"] == "agentic"
    assert actor["mutations"] == 1
    assert actor["mutation_examples"][0]["blocked"].startswith("/search?q=1' UNION")

    # Once per actor per window, however long it keeps going.
    for n in range(10):
        await h.send(_waf(10 + n, query=f"q=1'+UNION+SELECT+password+FROM+users--{'%20' * n}", action="block"))
    assert len(h.tempo_alerts()) == 1


async def test_a_scanner_is_automated_and_never_agentic(redis: Any) -> None:
    h = _Harness(redis)
    for n in range(150):
        await h.send(_waf(n * 0.1, path=f"/dir{n}", ua="Fuzz/2.0 ffuf", action="block" if n % 3 == 0 else "log"))
    assert h.tempo_alerts() == []
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None
    assert state.mode == "automated"
    assert {s.kind for s in state.signals} >= {"machine_rate", "path_breadth"}


async def test_a_person_is_unknown(redis: Any) -> None:
    h = _Harness(redis)
    for seconds in (0, 14, 31, 33, 70, 95, 140, 151):
        await h.send(_waf(seconds, path="/products", ua="Mozilla/5.0 Firefox/133"))
    assert h.tempo_alerts() == []
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None and state.mode == "unknown"


async def test_a_person_loading_pages_with_their_assets_is_not_an_agent(redis: Any) -> None:
    """A browser fetches a page's stylesheets, scripts and images in a burst,
    then the person reads. That is burst-then-pause, and it is not an agent."""
    h = _Harness(redis)
    t = 0.0
    for page in ("/", "/products", "/products/1841", "/cart", "/checkout"):
        await h.send(_waf(t, path=page, ua="Mozilla/5.0 Firefox/133"))
        for n, asset in enumerate(("/static/app.css", "/static/app.js", "/img/logo.svg", f"/img/p/{int(t)}.jpg", "/fonts/inter.woff2")):
            await h.send(_waf(t + 0.1 + n * 0.05, path=asset, ua="Mozilla/5.0 Firefox/133"))
        t += 40
    assert h.tempo_alerts() == []
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None and state.mode == "unknown"
    assert state.distinct_paths == 5, "asset requests are not paths the person explored"


async def test_a_person_in_a_single_page_app_is_not_an_agent(redis: Any) -> None:
    """Each view fires the same few API routes with different ids."""
    h = _Harness(redis)
    t = 0.0
    for view in range(6):
        for n, path in enumerate(("/api/v2/session", f"/api/v2/items/{4100 + view}", "/api/v2/notifications", "/api/v2/cart")):
            await h.send(_waf(t + n * 0.1, path=path, ua="Mozilla/5.0 Firefox/133"))
        t += 30
    assert h.tempo_alerts() == []


async def test_a_busy_person_s_bunched_clicks_are_not_a_machine_rate(redis: Any) -> None:
    """Sixty-odd requests with a sub-second median gap, but in bursts minutes
    apart: the median is the bursts, not the rate."""
    h = _Harness(redis)
    t = 0.0
    for view in range(12):
        for n, path in enumerate(
            ("/api/v2/session", f"/api/v2/items/{view}", "/api/v2/notifications", "/api/v2/cart", "/api/v2/user/me", "/api/v2/feed")
        ):
            await h.send(_waf(t + n * 0.1, path=path, ua="Mozilla/5.0 Firefox/133"))
        t += 40
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None
    assert "machine_rate" not in {s.kind for s in state.signals}
    assert state.mode == "unknown"


async def test_burst_then_think_is_an_agent_without_any_block(redis: Any) -> None:
    h = _Harness(redis)
    for burst in range(4):
        for i in range(4):
            await h.send(_waf(burst * 9 + i * 0.3, path=PROBES[burst * 4 + i]))
    alerts = h.tempo_alerts()
    assert len(alerts) == 1
    assert alerts[0].alert.severity == AlertSeverity.MEDIUM
    assert "agentic-signal:burst_think_cycles" in alerts[0].alert.tags


async def test_a_batch_polled_out_of_order_measures_the_same(redis: Any) -> None:
    """The connector polls a minute at a time; arrival order is not request order."""
    h = _Harness(redis)
    messages = [_waf(burst * 9 + i * 0.3, path=PROBES[burst * 4 + i]) for burst in range(4) for i in range(4)]
    for message in reversed(messages):
        await h.send(message)
    assert len(h.tempo_alerts()) == 1


async def test_redelivery_counts_each_request_once(redis: Any) -> None:
    h = _Harness(redis)
    messages = [_waf(i * 0.3, path=f"/r/{i}") for i in range(4)]
    for message in messages + messages:
        await h.send(message)
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None and state.requests_in_window == 4


async def test_an_event_without_a_time_contributes_no_timing(redis: Any) -> None:
    h = _Harness(redis)
    message = _waf(0, query="q=1' OR 1=1--", action="block")
    normalized = json.loads(message["ocsf_event"]["raw_data"])
    del normalized["raw_event"]["datetime"]
    del normalized["created_at"]
    message["ocsf_event"]["raw_data"] = json.dumps(normalized)
    await h.send(message)
    await h.send(message)
    state = await h.tracker.actor_for_address(TENANT, "203.0.113.9")
    assert state is not None
    assert state.requests_in_window == 0 and state.mutations == 0
    assert h.tempo_alerts() == []


async def test_rotating_proxies_stay_one_actor(redis: Any) -> None:
    h = _Harness(redis)
    addresses = ["203.0.113.1", "198.51.100.7", "192.0.2.44"]
    for burst in range(4):
        for i in range(4):
            await h.send(_waf(burst * 9 + i * 0.3, ip=addresses[(burst + i) % 3], path=PROBES[burst * 4 + i], ja4=JA4))
    alerts = h.tempo_alerts()
    assert len(alerts) == 1
    assert "agentic-signal:rotating_addresses" in alerts[0].alert.tags
    # Rotating proxies is proxy use: both sub-techniques, and the C2 tactic.
    assert {"T1090.002", "T1090.003"} <= set(alerts[0].alert.mitre_techniques)
    assert "command-and-control" in alerts[0].alert.mitre_tactics
    keys = set()
    for address in addresses:
        state = await h.tracker.actor_for_address(TENANT, address)
        assert state is not None
        keys.add(state.actor_key)
        assert set(state.addresses) == set(addresses)
    assert len(keys) == 1
    # The fingerprint itself is kept, so an analyst can block the client at
    # the edge; the key is a hash of it and cannot be.
    last = await h.tracker.actor_for_address(TENANT, addresses[0])
    assert last is not None
    assert last.tls_kind == "ja4" and last.tls_fingerprint == JA4
    assert last.as_dict()["tls_fingerprint"] == JA4


async def test_every_alert_from_the_actor_carries_it_and_its_cadence(redis: Any) -> None:
    """A rule alert from an agent's address is stamped, and its story says automated."""
    h = _Harness(redis)
    await h.send(_waf(0, query="q=<script>alert(1)</script>", action="block"))
    await h.send(_waf(4, query="q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", action="block"))
    rule_alert = RawAlert(
        tenant_id=uuid.UUID(TENANT),
        source="detection:web-xss",
        title="Reflected XSS attempt",
        severity=AlertSeverity.MEDIUM,
        src_ip="203.0.113.9",
        mitre_tactics=["initial-access"],
        rule_id="web-xss",
        event_time=START + timedelta(seconds=5),
    )
    fused = await h.engine.process(rule_alert)
    assert fused.enrichments["agentic_actor"]["mode"] == "agentic"
    chain = fused.enrichments["attack_chain"]
    assert chain["actor_mode"] == "automated"
    assert chain["agentic"] is True
    assert chain["actor_key"] == "ip:203.0.113.9"

    unseen = rule_alert.model_copy(update={"id": uuid.uuid4(), "src_ip": "192.0.2.200"})
    other = await h.engine.process(unseen)
    assert "agentic_actor" not in other.enrichments
    assert other.enrichments["attack_chain"]["actor_mode"] == "unknown"


def _staged(tactic: str, seconds: float | None, *, host: str, rule: str) -> RawAlert:
    return RawAlert(
        tenant_id=uuid.UUID(TENANT),
        source=f"detection:{rule}",
        title=rule,
        severity=AlertSeverity.MEDIUM,
        hostname=host,
        mitre_tactics=[tactic],
        event_time=START + timedelta(seconds=seconds) if seconds is not None else None,
    )


async def test_a_story_crossing_three_stages_in_minutes_is_machine_speed(redis: Any) -> None:
    grouper = AttackChainGrouper(redis)
    for tactic, seconds in (("reconnaissance", 0), ("initial-access", 120), ("persistence", 300)):
        assignment = await grouper.assign(_staged(tactic, seconds, host="web-01", rule="r"))
    assert assignment is not None
    assert assignment.stage_span == 3
    assert assignment.stage_seconds == pytest.approx(300)
    assert assignment.machine_speed is True
    assert "faster than a person triages" in assignment.escalation_reason


async def test_a_story_over_a_day_is_not_machine_speed(redis: Any) -> None:
    grouper = AttackChainGrouper(redis, window_seconds=7 * 86400)
    for tactic, seconds in (("reconnaissance", 0), ("initial-access", 40000), ("persistence", 90000)):
        assignment = await grouper.assign(_staged(tactic, seconds, host="web-02", rule="r"))
    assert assignment is not None
    assert assignment.stage_span == 3 and assignment.machine_speed is False


async def test_velocity_is_not_measured_from_a_member_with_no_time(redis: Any) -> None:
    grouper = AttackChainGrouper(redis)
    for tactic, seconds in (("reconnaissance", 0), ("initial-access", None), ("persistence", 30)):
        assignment = await grouper.assign(_staged(tactic, seconds, host="web-03", rule="r"))
    assert assignment is not None
    assert assignment.stage_seconds is None and assignment.machine_speed is False


async def test_one_actor_running_several_stories_at_once(redis: Any) -> None:
    grouper = AttackChainGrouper(redis)
    actor = {"actor_key": "fp:abc", "mode": "agentic"}
    first = await grouper.assign(_staged("initial-access", 0, host="web-10", rule="a"), actor=actor)
    second = await grouper.assign(_staged("initial-access", 5, host="db-20", rule="b"), actor=actor)
    third = await grouper.assign(_staged("discovery", 9, host="db-20", rule="b"), actor=actor)
    assert first is not None and second is not None and third is not None
    assert first.parallel_chains == 1
    assert second.parallel_chains == 2
    assert third.chain_id == second.chain_id and third.parallel_chains == 2
    alone = await grouper.assign(_staged("initial-access", 0, host="web-99", rule="c"))
    assert alone is not None and alone.parallel_chains == 0 and alone.actor_key == ""
