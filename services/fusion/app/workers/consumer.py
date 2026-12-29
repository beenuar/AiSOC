"""
Kafka consumer worker: reads raw alerts (and, since Phase 3.1, ingest's
normalized OCSF events), runs them through the fusion engine, publishes fused
results back to Kafka, and persists non-duplicate alerts to Postgres.
"""

import asyncio
import contextlib
import json
import random
import time
from typing import Any
from uuid import UUID

import structlog
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.errors import (
    AuthenticationFailedError,
    ClusterAuthorizationFailedError,
    GroupAuthorizationFailedError,
    IllegalSaslStateError,
    TopicAuthorizationFailedError,
    UnsupportedSaslMechanismError,
    UnsupportedVersionError,
)

from app.core.config import settings
from app.core.kafka_security import kafka_client_kwargs
from app.models.alert import AlertSeverity, FusionDecision, RawAlert
from app.services.agentic_behaviours import build_alert as agentic_behaviour_alert
from app.services.agentic_tempo import build_alert as agentic_tempo_alert
from app.services.ai_asset_recorder import AiAssetRecorder
from app.services.alert_outbox import AlertNotificationOutbox, NotificationRelay
from app.services.alert_sink import AlertSink, PersistOutcome, PersistResult
from app.services.detection_engine import DetectionEngine
from app.services.dlq import DeadLetter, DeadLetterQueue, LoggingDLQ, safe_record
from app.services.event_schema import validate_event
from app.services.fusion_engine import FusionEngine
from app.services.lake_writer import LakeWriter
from app.services.promoter import promote_normalized_event
from app.services.scale_hint import compute as compute_scale_hint
from app.services.sessions import DERIVED_IDLE_SECONDS, SessionRef, SessionStore
from app.services.tenant_overlay import OverlayCache
from app.services.ueba_signal import UebaSignalCache
from app.services.weak_signals import build_alert as weak_signal_alert
from app.services.windowed_detection import WindowedDetectionEngine

logger = structlog.get_logger()

_METRICS = {
    "processed": 0,
    "duplicates": 0,
    "correlated": 0,
    "new_incidents": 0,
    "promoted": 0,
    "not_promoted": 0,
    "persisted": 0,
    "persist_unavailable": 0,
    "persist_failed": 0,
    "persist_retryable": 0,
    "laked": 0,
    # Events archival could not make durable. Non-zero means the spool is
    # full or unusable: with AISOC_LAKE_ARCHIVE_REQUIRED on these hold the
    # Kafka offset, and with it off each one is a gap in the lake.
    "lake_refused": 0,
    # Events recorded against a session (depth plan 2.4). Counted separately
    # from `laked` so a deployment can see that the session store is working
    # rather than inferring it from alerts that happen to carry an id.
    "sessions": 0,
    "detected": 0,
    "dead_lettered": 0,
    "errors": 0,
    "ai_assets_observed": 0,
    # Durability counters. `retried` counts message-level attempts after a
    # transient failure; `retry_exhausted` counts a message whose bounded
    # budget ran out; `recovery_holds` counts the catastrophic case where the
    # store *and* the DLQ are down and the message is deliberately held
    # uncommitted until one returns.
    "retried": 0,
    "retry_exhausted": 0,
    "recovery_holds": 0,
    "publish_failed": 0,
    # Notifications for an alert that is durable in Postgres but did not
    # reach the broker. `journalled` are recoverable (the relay will
    # publish them); `unrecoverable` could not even be recorded, and
    # `recovered` is how many the relay has since delivered.
    "notifications_journalled": 0,
    "notifications_unrecoverable": 0,
    "notifications_recovered": 0,
    # 1 when the configured DLQ is durable storage, 0 in the explicit
    # persistence-free mode (LoggingDLQ). A committed offset is evidence of
    # durable capture only in the first case.
    "durable_capture": 0,
    # Normalized events read from the raw-events topic, before any rule runs.
    # The denominator the pipeline-stalled alert needs: zero detections while
    # this climbs means rules stopped matching, while both flat means no
    # telemetry is arriving, which is a different page.
    "events": 0,
}


def shadow_ai_alert(notice: dict[str, Any]) -> RawAlert:
    """The triage alert for a newly seen, unreviewed AI asset.

    High from 75 up, medium below: the recorder only reports from 50, where a
    real risk factor is already present.
    """
    score = int(notice["risk_score"])
    reasons = "\n".join(f"- {r}" for r in notice.get("risk_reasons") or [])
    who = f", used by {notice['principal']}" if notice.get("principal") else ", with no person linked"
    return RawAlert(
        tenant_id=UUID(notice["tenant_id"]),
        source="ai_inventory",
        title=f"Unreviewed AI asset: {notice['display_name']} ({notice['kind'].replace('_', ' ')}, risk {score})",
        description=(
            f"A {notice['kind'].replace('_', ' ')} nobody has reviewed appeared in the AI inventory: "
            f"{notice['display_name']!r} (vendor {notice['vendor'] or 'unknown'}, id {notice['external_id']}{who}), "
            f"seen via {notice['discovery_source']}. Why it scores {score}:\n{reasons}\n\n"
            "Approve or refuse it in the AI estate. A refused asset that keeps running raises its own alert."
        ),
        severity=AlertSeverity.HIGH if score >= 75 else AlertSeverity.MEDIUM,
        raw_event={"ai_asset": dict(notice), "sanctioned": None},
    )


def describe_mcp_drift(findings: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """The severity and the lines of one MCP manifest drift alert.

    High when the drift is the attack itself: instruction-shaped text or
    hidden characters in a tool's description or input schema, or a tool
    name another of the tenant's servers already provides (a poisoned server
    taking calls meant for a trusted one). Medium for drift that is a
    question: a changed description, schema or annotation, or a new
    state-changing tool on a server somebody may have sanctioned.
    """
    kinds = {f.get("kind") for f in findings}
    level = "high" if kinds & {"instruction_shaped_description", "tool_name_shadowing"} else "medium"
    lines = []
    for f in findings[:10]:
        if f["kind"] == "instruction_shaped_description":
            where = " and ".join(
                "its input schema" if w == "input_schema" else "its description" for w in f.get("flagged_in") or ["description"]
            )
            lines.append(
                f'- tool {f["tool"]!r}: instruction-shaped text in {where} ({", ".join(f.get("patterns") or [])}): "{f.get("snippet", "")}"'
            )
        elif f["kind"] == "new_state_changing_tool":
            lines.append(f"- new state-changing tool appeared: {f['tool']!r}")
        elif f["kind"] == "tool_name_shadowing":
            lines.append(
                f"- tool {f['tool']!r} is also provided by {', '.join(f.get('other_servers') or [])}: "
                "calls meant for one can reach the other"
            )
        else:
            lines.append(f"- {f['kind'].replace('_', ' ')}: {f['tool']!r}")
    return level, lines


class _UnparseableRecord:
    """A Kafka value that is not UTF-8 JSON.

    The deserializer runs inside aiokafka's fetch, before the consume loop sees
    a record, so letting ``json.loads`` raise there ends the iterator and stops
    fusion: one malformed byte string becomes a remote kill switch. Carrying the
    text instead lets the normal dead-letter path capture it with its offset.
    """

    __slots__ = ("text",)

    def __init__(self, raw: bytes | None) -> None:
        self.text = (raw or b"").decode("utf-8", errors="replace")


def _decode_record_value(raw: bytes | None) -> Any:
    """Deserialize a Kafka value, or mark it for the DLQ instead of raising.

    aiokafka applies this while building the record. An exception here is not a
    per-message failure the loop can catch — it propagates out of the iterator
    and terminates consumption.
    """
    try:
        return json.loads((raw or b"").decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        # JSONDecodeError is a ValueError; RecursionError covers a deeply
        # nested body that would otherwise take the iterator down too.
        return _UnparseableRecord(raw)


class RetryableProcessingError(RuntimeError):
    """A transient failure: re-running the message could succeed.

    The consumer must not commit the Kafka offset for this message. The sink
    has already classified the failure (connection lost, timeout, pool
    exhausted); this type is how that classification crosses the service
    boundary without string matching in the loop.
    """


class PermanentProcessingError(RuntimeError):
    """A deterministic failure: a retry would fail the same way.

    Captured by the DLQ and only then committed. Examples: an unknown tenant
    (foreign-key violation) or a row the database rejects as invalid.
    """


#: How often the worker sweeps for derived sessions that have gone quiet.
#: A quarter of the idle window, so a session is closed within roughly
#: DERIVED_IDLE_SECONDS of its last event rather than up to twice that.
SESSION_SWEEP_SECONDS = DERIVED_IDLE_SECONDS / 4

#: Backoff bounds the supervised worker uses in production. Module constants
#: rather than defaults baked into the signature so a test can drive the real
#: entry point — ``start()`` — at test speed. A recovery test that calls
#: ``run_forever`` directly passes just as happily with ``start()`` left
#: unsupervised, which is the production path and therefore the only one
#: worth asserting on.
SUPERVISOR_INITIAL_BACKOFF_SECONDS = 1.0
SUPERVISOR_MAX_BACKOFF_SECONDS = 60.0

#: How long one uninterrupted Kafka failure may keep being called transient.
#: The same two minutes ``streamhealth.DefaultStuckAfter`` uses in
#: ``services/ingest``: longer than a broker restart, a leader election or a
#: Kubernetes service appearing behind its DNS record, and far shorter than
#: the "forever" a bare retry loop implies.
SUPERVISOR_STUCK_AFTER_SECONDS = 120.0

#: Kafka failures a retry can never clear, and what the operator must change.
#:
#: The permanent arm of the same three-class split
#: ``services/ingest/internal/streamhealth`` applies to the Go consumer. The
#: mapping is to an *action* rather than to a bare boolean because "check the
#: configuration" is not advice — the value of stopping the retry loop is
#: that the log line it stops on tells somebody what to do next.
#:
#: Everything absent from this table is treated as transient and retried.
#: That direction is deliberate: an unclassified fault retried is a service
#: that recovers on its own from something nobody anticipated, while an
#: unclassified fault treated as permanent is a service that stays down over
#: a blip. Adding an entry is a behaviour change and belongs in review.
_PERMANENT_FAILURES: tuple[tuple[type[BaseException], str], ...] = (
    (
        AuthenticationFailedError,
        "fix the Kafka credentials this service presents (AISOC_KAFKA_SASL_USERNAME / _PASSWORD)",
    ),
    (
        UnsupportedSaslMechanismError,
        "set AISOC_KAFKA_SASL_MECHANISM to a mechanism this broker offers",
    ),
    (
        IllegalSaslStateError,
        "check the SASL mechanism and security protocol agree with the broker's listener",
    ),
    (
        TopicAuthorizationFailedError,
        "grant this principal Read on the fusion input topics and Write on the fused-alert topic",
    ),
    (
        GroupAuthorizationFailedError,
        "grant this principal Read on consumer group AISOC_KAFKA_CONSUMER_GROUP",
    ),
    (
        ClusterAuthorizationFailedError,
        "grant this principal the cluster permissions the broker requires, or point it at a cluster it may use",
    ),
    (
        UnsupportedVersionError,
        "the broker is older than this client requires; upgrade the broker or pin an older aiokafka",
    ),
)


def permanent_failure_action(exc: BaseException) -> str | None:
    """What an operator must change, or ``None`` when a retry may still work.

    Returning ``None`` for an unrecognised error is what makes the supervisor
    default to retrying. A wrong "permanent" verdict keeps a recoverable
    service down; a wrong "transient" one costs a log line every 60 seconds,
    which the stuck-escalation in :meth:`FusionWorker.run_forever` then
    promotes to an error naming where to look.
    """
    for error_type, action in _PERMANENT_FAILURES:
        if isinstance(exc, error_type):
            return action
    return None


class FusionWorker:
    """Kafka consumer/producer pair that drives the fusion pipeline."""

    def __init__(
        self,
        engine: FusionEngine,
        sink: AlertSink | None = None,
        dlq: DeadLetterQueue | None = None,
        lake: LakeWriter | None = None,
        detector: DetectionEngine | None = None,
        windowed_detector: WindowedDetectionEngine | None = None,
        first_seen: Any | None = None,
        baselines: Any | None = None,
        long_horizon: Any | None = None,
        api_behaviour: Any | None = None,
        weak_signals: Any | None = None,
        agentic_tempo: Any | None = None,
        agentic_behaviours: Any | None = None,
        ueba_cache: UebaSignalCache | None = None,
        overlays: OverlayCache | None = None,
        sessions: SessionStore | None = None,
        ai_assets: AiAssetRecorder | None = None,
        outbox: AlertNotificationOutbox | None = None,
    ) -> None:
        self._engine = engine
        self._sink = sink
        #: Recovery record for an alert that is durable in Postgres but whose
        #: notification never reached the broker. Optional in the same sense
        #: the lake writer is: a deployment that passes nothing keeps the
        #: previous behaviour, which is that such an alert is lost once the
        #: retry budget runs out. See app/services/alert_outbox.py.
        self._outbox = outbox
        self._relay: NotificationRelay | None = None
        #: Set when a notification could neither be published nor journalled,
        #: so the dead-letter reason can say so instead of reading like an
        #: ordinary transient failure.
        self._notification_at_risk = False
        self._lake = lake
        self._detector = detector
        self._windowed = windowed_detector
        self._first_seen = first_seen
        #: Depth plan 3.4 behavioural baselines, computed in CORE.
        self._baselines = baselines
        #: Wave 2 item 2.2 — distinct source networks per account over weeks.
        #: A fourth store beside the three above because a day is the windowed
        #: engine's longest window, and an attack spread deliberately below an
        #: hourly threshold is invisible to every one of the others.
        self._long_horizon = long_horizon
        #: Wave 2 item 2.4 — access-log shape per endpoint. Off per tenant, so
        #: a deployment that ingests no access logs pays one membership test.
        self._api_behaviour = api_behaviour
        #: Wave 2 item 2.3 — several unalarming signals becoming one finding.
        #: Unlike the four above this does not publish derived fields; it
        #: returns findings the worker promotes, like the windowed engine.
        self._weak_signals = weak_signals
        #: The loop an AI attack agent runs: bursts, model-length pauses and
        #: blocked payloads retried in a new form, per actor. Like the weak
        #: signals it returns findings the worker promotes; unlike them it
        #: also keeps per-actor state the fusion engine stamps onto every
        #: alert from the same actor. See app/services/agentic_tempo.py.
        self._agentic_tempo = agentic_tempo
        #: What an agent does once it is in: a web shell's upgrade chain,
        #: rotating callback endpoints, a first call to a model API. See
        #: app/services/agentic_behaviours.py.
        self._agentic_behaviours = agentic_behaviours
        self._ueba_cache = ueba_cache
        #: Depth 6.1 — the observed AI estate. Optional in the same sense the
        #: lake writer is: a deployment that passes nothing behaves exactly
        #: as before, and `main.py` passes one on every profile.
        self._ai_assets = ai_assets
        #: Per-tenant detection tuning (parity 5.4). Optional, so a
        #: deployment that passes nothing behaves exactly as before.
        self._overlays = overlays
        #: Depth plan 2.4. Optional so a deployment without the migration
        #: behaves exactly as before: alerts carry no session context
        #: rather than carrying an invented one.
        self._sessions = sessions
        # A poison message must never vanish silently; default to a structured
        # logging DLQ so persistence-free deployments still get the signal.
        self._dlq: DeadLetterQueue = dlq or LoggingDLQ()
        #: Whether a successful DLQ capture is durable storage. The default
        #: `LoggingDLQ` is not: it emits a line and returns True. In that mode
        #: a committed offset means "processed", not "durably captured", and
        #: the service must say so rather than let the invariant be inferred
        #: from the retry machinery.
        self._durable_capture = bool(getattr(self._dlq, "durable", False))
        _METRICS["durable_capture"] = int(self._durable_capture)
        self._consumer: AIOKafkaConsumer | None = None
        self._producer: AIOKafkaProducer | None = None
        self._running = False
        self._attached = False
        #: How many times the consume loop has reached the point of iterating
        #: its subscription. The supervisor reads it to tell "this attempt
        #: never got the broker to answer" from "it was consuming and then
        #: fell over", which are the same exception and different streaks.
        self._attach_count = 0
        #: Whether the current attempt's resources have already been
        #: released. Guards :meth:`_teardown` against the two callers that
        #: legitimately race on a clean shutdown; see that method.
        self._torn_down = False
        self._flush_task: asyncio.Task | None = None
        #: Signalled by stop() so retry sleeps wake immediately instead of
        #: making shutdown wait out an exponential backoff.
        self._stop_event = asyncio.Event()
        #: Set while the consume loop is running, cleared when it exits. stop()
        #: waits on this so it never closes the Kafka clients underneath an
        #: in-flight message; an unfinished message is left uncommitted.
        self._loop_done = asyncio.Event()
        self._loop_done.set()
        self._inflight = 0

    @property
    def engine(self) -> FusionEngine:
        return self._engine

    @property
    def lake(self) -> LakeWriter | None:
        """The archival writer, so its backlog can be reported.

        Exposed because ``LakeWriter.metrics()`` had no caller anywhere in
        the service: the archive backlog, the capacity pressure and the
        quarantined rows were all computed on demand by a method nothing
        demanded.
        """
        return self._lake

    @property
    def attached(self) -> bool:
        """Whether the consume loop is currently iterating the subscription.

        ``_running`` is a request ("keep going"); this is an observation ("it
        is going"). Readiness needs the second one: the worker was started as
        a fire-and-forget task and ``/readyz`` latched to 200 next to it, so a
        loop that exited left the service reporting ready forever.
        """
        return self._attached

    async def broker_reachable(self) -> bool:
        """Ask the broker, instead of asking the loop whether it is still looping.

        :attr:`attached` answers "is the consume loop iterating", and under
        aiokafka it keeps answering yes while the broker is gone: the retry
        lives inside ``__anext__``, so the ``async for`` never exits and the
        flag never clears. The weekly chaos ``kafka`` leg measured exactly
        that -- fusion logged ``NodeNotReadyError`` and
        ``GroupCoordinatorNotAvailableError`` continuously for the whole
        outage while ``/readyz`` answered **200** with ``kafka: true``. That
        is the UEBA failure shape with the loop still alive: a consumer
        attached to nothing, indistinguishable from one on a quiet topic, and
        a load balancer with no reason to route away from it.

        So the ``kafka`` *dependency* is this, and the ``alerts+raw_events``
        *subscription* stays :attr:`attached`. They are different questions --
        "can I reach the broker" and "am I consuming" -- and a readiness body
        that answers only the second cannot describe an unreachable broker.

        ``fetch_all_metadata`` (which ``topics()`` drives) builds its own
        ``ClusterMetadata``, so a probe cancelled by the caller's deadline
        cannot corrupt the client's shared view of the cluster. The caller
        (``app/_health.py``) bounds this at 1.5 s and treats a raise as
        "not reachable", which is the honest reading: if asking whether the
        broker is there is itself unanswerable, the answer is not yes.
        """
        consumer = self._consumer
        if consumer is None:
            return False
        await consumer.topics()
        return True

    @property
    def durable_capture(self) -> bool:
        """Whether a committed offset implies a durable capture on failure.

        False in the explicitly persistence-free mode: the default
        `LoggingDLQ` writes a log line, and a deployment with
        ``AISOC_ALERT_SINK_ENABLED=false`` persists no alert rows either. The
        retry/hold machinery still runs, but it cannot make a log line durable.
        """
        return self._durable_capture

    async def start(self) -> None:
        """Run the worker under supervision until :meth:`stop` is called.

        Reporting a death and healing from it are different properties and
        this service only had the first. ``app/main.py`` registers
        :attr:`attached` as a readiness probe and attaches a done-callback,
        so a consume loop torn out by a broker fault already drops
        ``/readyz`` to 503 and logs why — but nothing ever started it again,
        so the only recovery was an operator noticing and restarting the
        container.

        Supervision closes that: a transient Kafka failure is retried with
        capped exponential backoff, and readiness recovers on its own when
        consumption resumes. The consume path itself is unchanged.
        """
        await self.run_forever(
            initial_backoff_seconds=SUPERVISOR_INITIAL_BACKOFF_SECONDS,
            max_backoff_seconds=SUPERVISOR_MAX_BACKOFF_SECONDS,
        )

    async def run_forever(
        self,
        initial_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 60.0,
        stuck_after_seconds: float = SUPERVISOR_STUCK_AFTER_SECONDS,
    ) -> None:
        """Retry :meth:`_attempt_start` for as long as retrying can help.

        "For as long as retrying can help" is the whole design. A loop that
        retries every failure forever turns a misconfiguration into churn an
        operator reads as ordinary noise, so a failure is classified before
        it is retried — the same three answers ``streamhealth`` gives the Go
        consumer in ``services/ingest``, and for the same reason:

        * **transient** — a broker restarting, a leader election, a DNS
          record that is not up yet. Back off and retry.
        * **permanent** — the broker refused this principal, or the client is
          configured in a way no retry can fix. Say so with the operator
          action and stop; pretending a retry is progress is what buries it.
        * **poison** — one unreadable message. Not handled here: the consume
          loop already dead-letters it and takes the next one, which is the
          right place for it because the subscription is fine.

        The fourth state is a duration rather than a class. ``no such host``
        on a broker name is a startup race for the first few seconds and a
        variable nobody set after two minutes, and guessing on the first
        occurrence is wrong either way — so it is retried as transient and
        escalated to an error naming the operator action once it has
        outlived any plausible transient explanation.
        """
        backoff = max(0.1, initial_backoff_seconds)
        failing_since: float | None = None
        self._stop_event.clear()
        while not self._stop_event.is_set():
            attached_before = self._attach_count
            try:
                await self._attempt_start()
                return  # consume loop ended on a clean stop request
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — classified below, not swallowed
                if self._stop_event.is_set():
                    return
                _METRICS["errors"] += 1

                action = permanent_failure_action(exc)
                if action is not None:
                    logger.error(
                        "fusion.worker_failed_permanently",
                        error=str(exc),
                        error_type=type(exc).__name__,
                        operator_action=action,
                        detail=(
                            "supervision stopped because no retry can clear this; "
                            "/readyz stays 503 until the cause is fixed and the service restarted"
                        ),
                        exc_info=True,
                    )
                    return

                # A streak is "this failure, uninterrupted". An attempt that
                # got as far as iterating the subscription means the broker
                # was reachable, so a later fault starts its own clock rather
                # than inheriting an hours-old one.
                now = time.monotonic()
                if self._attach_count > attached_before:
                    failing_since = None
                if failing_since is None:
                    failing_since = now
                failing_for = now - failing_since

                if failing_for >= stuck_after_seconds:
                    logger.error(
                        "fusion.worker_not_resolving",
                        error=str(exc),
                        error_type=type(exc).__name__,
                        failing_for_seconds=round(failing_for, 1),
                        backoff_seconds=backoff,
                        operator_action=(
                            "check that AISOC_KAFKA_BOOTSTRAP_SERVERS names a broker this "
                            "container can resolve and reach, and that the topics exist"
                        ),
                        detail="still retrying, but this has outlived any transient explanation",
                        exc_info=True,
                    )
                else:
                    logger.warning(
                        "fusion.worker_crashed_retrying",
                        error=str(exc),
                        error_type=type(exc).__name__,
                        failing_for_seconds=round(failing_for, 1),
                        backoff_seconds=backoff,
                        exc_info=True,
                    )

                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                    return  # stop() was requested during the backoff
                except TimeoutError:
                    pass
                backoff = min(backoff * 2, max_backoff_seconds)

    async def _attempt_start(self) -> None:
        """One supervised start/consume/stop cycle. Raises if it cannot start.

        The ``finally`` covers the bootstrap as well as the consume loop, not
        just the loop. A raise out of ``self._consumer.start()`` is the
        commonest retry there is — it is what "the broker is not up yet"
        looks like — and the next attempt reassigns ``_consumer`` and
        ``_producer``, so anything this attempt built and did not close is
        unreachable and never closed.
        """
        self._torn_down = False
        try:
            await self._bootstrap_and_consume()
        finally:
            await self._teardown()

    async def _bootstrap_and_consume(self) -> None:
        topics = [settings.kafka_topic_alerts_raw]
        # Subscribe to raw_events when EITHER promotion or lake archival needs
        # it — the lake must fill even if promotion is turned off.
        if settings.event_promotion_enabled or self._lake is not None or self._detector is not None or self._windowed is not None:
            topics.append(settings.kafka_topic_raw_events)
        # Phase A4 — also consume the UEBA behavioral-anomaly stream so the
        # per-entity signal cache stays warm for fuse-time boosting.
        if self._ueba_cache is not None:
            topics.append(settings.kafka_topic_ueba_anomalies)
        self._consumer = AIOKafkaConsumer(
            *topics,
            bootstrap_servers=settings.kafka_bootstrap_servers,
            group_id=settings.kafka_consumer_group,
            # A quiet partition can receive its first event while Fusion is
            # down. Resume valid checkpoints and read retained records from
            # the beginning only where Kafka has no usable offset.
            auto_offset_reset="earliest",
            # At-least-once: commit offsets only AFTER a message is fully
            # processed (see _consume_loop), not on a background timer that could
            # commit an in-flight message before processing finishes.
            enable_auto_commit=False,
            value_deserializer=_decode_record_value,
            **kafka_client_kwargs(),
        )
        self._producer = AIOKafkaProducer(
            bootstrap_servers=settings.kafka_bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            # Fused alerts are keyed by their canonical alert id so every
            # re-publication of one alert lands on the same partition and a
            # downstream consumer can collapse duplicates. Without a
            # serializer aiokafka requires the key to be bytes already.
            key_serializer=lambda k: None if k is None else str(k).encode("utf-8"),
            **kafka_client_kwargs(),
        )
        await self._consumer.start()
        await self._producer.start()
        if self._sink is not None:
            await self._sink.start()
        if self._lake is not None or self._sessions is not None:
            if self._lake is not None:
                await self._lake.start()
            # Low-traffic safety net: a single buffered event would otherwise
            # wait for the NEXT message before flush_if_stale runs. A background
            # ticker guarantees the lake batch flushes by age even when idle.
            #
            # The same ticker closes idle derived sessions. A derived session
            # ends when the activity stops, so nothing on the event path can
            # ever close one -- the closing condition is the *absence* of an
            # event. Without a ticker every derived session would stay open
            # forever and "what else did this sitting do" would accumulate
            # months of unrelated activity under one id.
            self._flush_task = asyncio.create_task(self._periodic_flush())
        # Started after the producer, because its first sweep publishes. A
        # relay that is not started is the same defect as a journal nothing
        # reads: the rows accumulate and the alerts stay undelivered.
        if self._outbox is not None:
            self._relay = NotificationRelay(
                self._outbox,
                self._publish_recovered,
                interval_seconds=settings.outbox_relay_interval_seconds,
                batch_size=settings.outbox_relay_batch_size,
                grace_seconds=settings.outbox_relay_grace_seconds,
            )
            self._relay.start()
        self._running = True
        if not self._durable_capture:
            logger.warning(
                "fusion.persistence_free_mode",
                dlq=type(self._dlq).__name__,
                alert_sink=self._sink is not None,
                detail=(
                    "no durable DLQ is configured; dead letters are log-only and a committed offset means processed, not durably captured"
                ),
            )
        logger.info(
            "Fusion worker started",
            consumer_group=settings.kafka_consumer_group,
            input_topics=topics,
            output_topic=settings.kafka_topic_alerts_fused,
            alert_sink=self._sink is not None,
            lake_writer=self._lake is not None,
        )
        await self._consume_loop()

    async def _periodic_flush(self) -> None:
        interval = max(0.5, settings.lake_batch_max_age_seconds)
        # Elapsed wall-clock rather than a tick count, because the two
        # cadences are set independently: a tick count derived from the
        # lake's flush interval silently changes the sweep period whenever
        # someone tunes the lake, which is a coupling nobody would expect
        # from either setting's name.
        last_sweep = time.monotonic()
        try:
            while self._running:
                await asyncio.sleep(interval)
                if self._lake is not None:
                    await self._lake.flush_if_stale()
                if self._ai_assets is not None:
                    await self._ai_assets.flush_if_stale()
                    await self._raise_refused_asset_alerts()
                    await self._raise_shadow_ai_alerts()
                    await self._raise_mcp_drift_alerts()
                if self._sessions is None:
                    continue
                now = time.monotonic()
                if now - last_sweep < SESSION_SWEEP_SECONDS:
                    continue
                last_sweep = now
                closed = await self._sessions.close_idle()
                if closed:
                    logger.info("Closed idle derived sessions", closed=closed)
        except asyncio.CancelledError:  # pragma: no cover — shutdown path
            pass

    async def stop(self) -> None:
        self._running = False
        # Wake any retry/backoff sleep. Without this a 30s backoff would make
        # every rolling restart look like a hang. Also ends supervision: a
        # retrying worker that ignores the stop request turns shutdown into a
        # crash-loop.
        self._stop_event.set()
        # Tear down from here as before. Closing the consumer is what wakes an
        # idle `async for` — an idle loop is blocked in the iterator and
        # cannot observe `_running` — so this is not an alternative to the
        # attempt's own teardown but the thing that lets the attempt finish at
        # all. Both then run; `_teardown` is idempotent so only the first does
        # the work.
        await self._teardown()

    async def _teardown(self) -> None:
        """Release everything one attempt built. Safe to call more than once.

        Two callers race on every clean shutdown: :meth:`stop` closes the
        consumer to wake the ``async for``, and the woken attempt then runs
        its own ``finally``. The Kafka handles survive that by being nulled,
        but the sink, the lake and the inventory buffer are not nulled, so
        without this guard a shutdown stopped the sink twice and flushed the
        buffer twice. Exactly-once per attempt is the property; the flag is
        cleared by :meth:`_attempt_start`, which is the only thing that
        builds a new set.
        """
        if self._torn_down:
            return
        self._torn_down = True
        if self._flush_task is not None:
            self._flush_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                _ = await self._flush_task  # await the cancellation to settle
            self._flush_task = None
        if self._relay is not None:
            # Stopped before the producer is closed. A sweep publishing
            # through a torn-down producer would mark nothing delivered and
            # bump every claimed row's attempt count for no reason.
            await self._relay.stop()
            self._relay = None

        # Let an in-flight message finish (and, if it succeeded, commit)
        # before tearing the clients down. Closing Kafka underneath the loop
        # was a race: the message could be half-processed while its offset
        # looked committed. On timeout we proceed with the offset uncommitted
        # so Kafka re-delivers it.
        #
        # Only wait when a message is actually in flight. An idle loop is
        # blocked in the consumer iterator and cannot observe `_running`; if
        # we waited on it here, every clean shutdown would burn the full grace
        # period for a message that does not exist. Closing the consumer below
        # wakes that iterator instead.
        if not self._loop_done.is_set() and self._inflight > 0:
            try:
                await asyncio.wait_for(self._loop_done.wait(), timeout=max(0.0, settings.shutdown_grace_seconds))
            except TimeoutError:
                logger.warning(
                    "fusion.shutdown_grace_expired",
                    grace_seconds=settings.shutdown_grace_seconds,
                    inflight=self._inflight,
                    detail="in-flight message left uncommitted; Kafka will re-deliver it",
                )

        if self._consumer:
            await self._consumer.stop()
            # Null them out: a supervised retry builds fresh clients, and an
            # aiokafka consumer cannot be restarted after stop(). Leaving a
            # stopped client attached would make the next attempt reuse it.
            self._consumer = None
        if self._producer:
            await self._producer.stop()
            self._producer = None
        if self._sink is not None:
            await self._sink.stop()
        if self._lake is not None:
            await self._lake.stop()
        # Flush the inventory buffer on the way out, so a clean shutdown does
        # not discard up to 30 seconds of sightings.
        if self._ai_assets is not None:
            await self._ai_assets.flush()
        logger.info("Fusion worker stopped", metrics=_METRICS, inflight=self._inflight)

    async def _consume_loop(self) -> None:
        # `_bootstrap_and_consume()` is the only caller and assigns `_consumer`
        # before getting here. Bound locally so that invariant is stated where it
        # is relied on: iterating or committing a None consumer would otherwise be
        # an AttributeError inside the message loop, reported as a processing
        # failure rather than as the startup bug it is.
        consumer = self._consumer
        if consumer is None:  # pragma: no cover — unreachable via _bootstrap_and_consume()
            raise RuntimeError("fusion consume loop started before the Kafka consumer")
        # Attached for as long as this loop is iterating; read by the
        # readiness probe app/main.py registers. Cleared in the ``finally`` so
        # every exit path reports the same way, including one that raises.
        self._attached = True
        self._attach_count += 1
        self._loop_done.clear()
        if settings.consumer_batch_max_records > 0 and hasattr(consumer, "getmany"):
            try:
                await self._consume_batches(consumer)
            finally:
                self._attached = False
                self._loop_done.set()
            return
        try:
            async for msg in consumer:
                if not self._running or self._stop_event.is_set():
                    break
                self._inflight += 1
                try:
                    handled = await self._handle_message(msg)

                    if not handled:
                        # The message could not be made durable and could not
                        # be captured. Do not commit: leaving the offset
                        # untouched is the only outcome that guarantees Kafka
                        # re-delivers it.
                        logger.error(
                            "fusion.message_not_durable",
                            topic=msg.topic,
                            partition=msg.partition,
                            offset=msg.offset,
                            detail="offset not committed; the message will be re-delivered",
                        )
                        break

                    # At-least-once: commit only after the message is handled
                    # (validated + laked + promoted, or dead-lettered). A crash
                    # before this line re-delivers the in-flight message on
                    # restart instead of losing it. Commit failure => reprocess
                    # on restart.
                    #
                    # Commit *this* partition's next offset, not every consumed
                    # position. ``commit()`` with no argument acknowledges all
                    # partitions up to the fetcher's position, which can include
                    # records from another partition that have been fetched but
                    # not handled yet. That is the same skip-ahead defect this
                    # loop exists to prevent, one partition over.
                    checkpoint = {TopicPartition(msg.topic, msg.partition): msg.offset + 1}
                    try:
                        await consumer.commit(checkpoint)
                    except Exception as commit_exc:  # noqa: BLE001
                        logger.warning("fusion.commit_failed", error=str(commit_exc))

                    # Flush any stale lake batch so archival isn't stranded
                    # during a low-traffic window (batch fills by size OR age).
                    #
                    # Guarded, because this await sat outside the per-message
                    # try/except: a ClickHouse outage raising here left the
                    # ``async for`` entirely and stopped fusion consuming, with
                    # the archive fault reported as nothing at all. Archival
                    # falling behind must not cost the alert path.
                    if self._lake is not None:
                        try:
                            await self._lake.flush_if_stale()
                        except Exception as flush_exc:  # noqa: BLE001 — the lake is not the alert path
                            _METRICS["errors"] += 1
                            logger.error("fusion.lake_flush_failed", error=str(flush_exc), exc_info=True)
                finally:
                    # Decremented only after commit and lake flush. ``stop()``
                    # uses this counter to decide whether it must wait: hitting
                    # zero while a commit is still in flight would let shutdown
                    # close the consumer underneath it.
                    self._inflight -= 1

                if not self._running or self._stop_event.is_set():
                    break
        finally:
            self._attached = False
            self._loop_done.set()

    async def _consume_batches(self, consumer: Any) -> None:
        """Fetch in batches; each partition in order, partitions concurrently.

        The one-record loop handled and committed a single record at a time
        across every partition, so throughput was one record's latency
        end to end. Here a batch is fetched with ``getmany``, each partition's
        records are handled **in order** (ingest keys records by entity, so
        an entity's events stay ordered), different partitions run
        concurrently, and each partition commits once, at the offset after
        the last record it handled.

        The durability rules are the one-record loop's, per partition: a
        record that could not be handled or captured stops that partition's
        batch where it is, is not committed past, and ends the loop so Kafka
        re-delivers it. Other partitions commit what they finished.
        """
        while self._running and not self._stop_event.is_set():
            batches = await consumer.getmany(
                timeout_ms=settings.consumer_batch_timeout_ms,
                max_records=settings.consumer_batch_max_records,
            )
            if not batches:
                await self._flush_lake_if_stale()
                continue
            pending = sum(len(records) for records in batches.values())
            self._inflight += pending
            try:
                results = await asyncio.gather(*(self._run_partition(tp, records) for tp, records in batches.items()))
                checkpoint = {tp: offset for tp, offset, _ in results if offset is not None}
                if checkpoint:
                    try:
                        await consumer.commit(checkpoint)
                    except Exception as commit_exc:  # noqa: BLE001
                        logger.warning("fusion.commit_failed", error=str(commit_exc))
                await self._flush_lake_if_stale()
            finally:
                self._inflight -= pending
            if not all(ok for _, _, ok in results):
                break

    async def _run_partition(self, tp: Any, records: list[Any]) -> tuple[Any, int | None, bool]:
        """Handle one partition's records in order. Returns (partition, next offset, all handled)."""
        next_offset: int | None = None
        for msg in records:
            if not self._running or self._stop_event.is_set():
                return tp, next_offset, True
            if not await self._handle_message(msg):
                logger.error(
                    "fusion.message_not_durable",
                    topic=msg.topic,
                    partition=msg.partition,
                    offset=msg.offset,
                    detail="offset not committed; the message will be re-delivered",
                )
                return tp, next_offset, False
            next_offset = msg.offset + 1
        return tp, next_offset, True

    async def _flush_lake_if_stale(self) -> None:
        if self._lake is None:
            return
        try:
            await self._lake.flush_if_stale()
        except Exception as flush_exc:  # noqa: BLE001 — the lake is not the alert path
            _METRICS["errors"] += 1
            logger.error("fusion.lake_flush_failed", error=str(flush_exc), exc_info=True)

    async def _handle_message(self, msg: Any) -> bool:
        """Process one Kafka record, returning whether its offset may commit.

        Transient failures are retried with exponential backoff + jitter. When
        the bounded budget is exhausted the message is captured by the DLQ; if
        the DLQ is also unreachable the message is held (and never committed)
        until either store returns, because the alternative — committing a
        message that exists nowhere durable — is the silent loss this loop
        exists to prevent.

        ``False`` means "do not commit"; the consume loop stops rather than
        racing ahead of an un-durable offset.
        """
        if isinstance(msg.value, _UnparseableRecord):
            # The deserializer could not parse this record, so it never became
            # a dict the pipeline could validate. Capture it like any other
            # poison message; a failed capture holds the offset.
            return await self._dead_letter_or_hold(
                topic=msg.topic,
                payload=msg.value.text,
                reason="kafka value is not valid JSON",
                partition=msg.partition,
                offset=msg.offset,
            )

        attempt = 0
        max_retries = max(0, settings.consumer_max_retries)
        # Per message, not per worker: the flag describes this record's
        # notifications, and leaving it set would mislabel the next one.
        self._notification_at_risk = False
        while True:
            if not self._running or self._stop_event.is_set():
                return False
            try:
                await self._process_message(
                    msg.value,
                    topic=msg.topic,
                    partition=msg.partition,
                    offset=msg.offset,
                )
                return True
            except asyncio.CancelledError:
                raise
            except RetryableProcessingError as exc:
                attempt += 1
                if attempt <= max_retries:
                    _METRICS["retried"] += 1
                    delay = self._retry_delay(attempt)
                    logger.warning(
                        "fusion.message_retry",
                        attempt=attempt,
                        max_retries=max_retries,
                        retry_in_seconds=round(delay, 2),
                        topic=msg.topic,
                        partition=msg.partition,
                        offset=msg.offset,
                        error=str(exc),
                    )
                    if not await self._sleep_with_shutdown(delay):
                        return False
                    continue

                _METRICS["retry_exhausted"] += 1
                logger.error(
                    "fusion.retry_exhausted",
                    attempts=attempt,
                    topic=msg.topic,
                    partition=msg.partition,
                    offset=msg.offset,
                    error=str(exc),
                )
                reason = f"transient processing failure after {attempt} attempts: {exc}"
                if self._notification_at_risk:
                    # Say which kind of loss this is. The alert row is
                    # durable; what is gone is the notification, and the
                    # dead-letter payload is now the only copy of the
                    # envelope. An operator reading "transient processing
                    # failure" alone would look for a missing alert and
                    # find one, and conclude the pipeline is fine.
                    reason += " (fused alert is durable but its notification was neither published nor journalled)"
                captured = await self._dead_letter_or_hold(
                    topic=msg.topic,
                    payload=msg.value,
                    reason=reason,
                    partition=msg.partition,
                    offset=msg.offset,
                )
                return captured
            except PermanentProcessingError as exc:
                # `persist_failed` is incremented by the sink path itself;
                # counting it here too would double-report one rejected row.
                _METRICS["errors"] += 1
                return await self._dead_letter_or_hold(
                    topic=msg.topic,
                    payload=msg.value,
                    reason=f"permanent processing failure: {exc}",
                    partition=msg.partition,
                    offset=msg.offset,
                )
            except Exception as exc:
                # An unexpected exception is not safe to commit past: the old
                # loop logged it and then committed the *next* message's
                # offset, skipping this one permanently. Capture it instead.
                _METRICS["errors"] += 1
                logger.error(
                    "fusion.unhandled_processing_error",
                    topic=msg.topic,
                    partition=msg.partition,
                    offset=msg.offset,
                    error=str(exc),
                    exc_info=True,
                )
                return await self._dead_letter_or_hold(
                    topic=msg.topic,
                    payload=msg.value,
                    reason=f"unhandled processing error: {exc}",
                    partition=msg.partition,
                    offset=msg.offset,
                )

    def _retry_delay(self, attempt: int) -> float:
        """Capped exponential backoff with jitter.

        ``attempt`` is 1-based. The upper half of the exponential window is
        used so retries do not all land on the same millisecond; the cap means
        a long outage settles into a steady probe rather than unbounded waits.
        """
        base = max(0.0, settings.consumer_retry_base_seconds)
        cap = max(base, settings.consumer_retry_max_seconds)
        window = min(cap, base * (2 ** min(attempt - 1, 16)))
        return window * (0.5 + random.random() * 0.5)

    async def _sleep_with_shutdown(self, seconds: float) -> bool:
        """Sleep, waking early on shutdown. False means shutdown was requested."""
        if seconds <= 0:
            await asyncio.sleep(0)
            return self._running and not self._stop_event.is_set()
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except TimeoutError:
            return self._running
        return False

    async def _dead_letter_or_hold(self, **kwargs: Any) -> bool:
        """Capture a message, or hold it uncommitted while the DLQ is down.

        Returns True only once the message is in a durable capture (or the
        logging DLQ, which is the configured sink and always succeeds). A
        failure to capture is *not* a licence to commit.
        """
        while self._running and not self._stop_event.is_set():
            if await self._dead_letter(**kwargs):
                return True
            _METRICS["recovery_holds"] += 1
            logger.critical(
                "fusion.recovery_hold",
                topic=kwargs.get("topic"),
                partition=kwargs.get("partition"),
                offset=kwargs.get("offset"),
                reason=kwargs.get("reason"),
                retry_in_seconds=settings.consumer_recovery_retry_seconds,
                detail="primary store and DLQ unavailable; message held uncommitted",
            )
            if not await self._sleep_with_shutdown(max(0.1, settings.consumer_recovery_retry_seconds)):
                return False
        return False

    async def _dead_letter(
        self,
        *,
        topic: str,
        payload,
        reason: str,
        schema_version: str = "v1",
        source_event_id: str | None = None,
        tenant_id: str | None = None,
        partition: int | None = None,
        offset: int | None = None,
    ) -> bool:
        """Route a poison message to the DLQ instead of dropping it silently.

        ``partition`` and ``offset`` are carried through because the excerpt
        stored alongside them is a triage record, not the event: replaying a
        refused message means re-reading it from Kafka, and these are the only
        way back to it (deferral 5b).

        Returns whether the capture succeeded. Callers deciding whether to
        commit must use the answer: a failed DLQ write is not a capture.
        """
        recorded = await safe_record(
            self._dlq,
            DeadLetter.build(
                topic=topic,
                reason=reason,
                schema_version=schema_version,
                payload=payload,
                source_event_id=source_event_id,
                tenant_id=tenant_id,
                partition=partition,
                offset=offset,
            ),
        )
        if recorded:
            _METRICS["dead_lettered"] += 1
        return recorded

    async def _process_message(
        self, payload: dict, topic: str | None = None, partition: int | None = None, offset: int | None = None
    ) -> None:
        resolved_topic = topic or settings.kafka_topic_alerts_raw

        # Phase A4 — UEBA anomaly stream: warm the per-entity signal cache and
        # return (these are behavioral signals, not alerts).
        if self._ueba_cache is not None and topic == settings.kafka_topic_ueba_anomalies:
            await self._ueba_cache.record(payload)
            return

        # Phase 5 — schema-validate the envelope BEFORE the promoter sees it.
        # A malformed / mis-versioned / mis-tenanted message is dead-lettered
        # (captured with its reason + lineage), never silently dropped.
        validation = validate_event(
            resolved_topic,
            payload,
            raw_events_topic=settings.kafka_topic_raw_events,
            alerts_raw_topic=settings.kafka_topic_alerts_raw,
        )
        if not validation.ok:
            if not await self._dead_letter(
                topic=resolved_topic,
                payload=payload,
                reason=validation.reason,
                schema_version=validation.schema_version,
                source_event_id=validation.source_event_id,
                tenant_id=validation.tenant_id,
                partition=partition,
                offset=offset,
            ):
                # A refused message whose capture failed is still unhandled.
                # Returning here would let the loop commit its offset.
                raise PermanentProcessingError(f"dead-letter capture failed for {validation.reason}")
            return

        # Declared ahead of the branch because the tail call below is shared.
        # A vendor-asserted finding on the alerts topic is not a normalized
        # event and has no session: None reaches the sink, which renders no
        # session context rather than attaching the previous event's.
        session: SessionRef | None = None

        if topic == settings.kafka_topic_raw_events:
            _METRICS["events"] += 1
            # Depth plan 2.4 — record the session this event belongs to before
            # anything else reads the event, so the lake row, the alert and the
            # graph node all carry the same session id. `session.go` derived
            # the key; this is the stateful half that counts the events and
            # walks the assumed-role chain. It returns None, not an error, for
            # an event whose source names no session — and that stays None all
            # the way to the console rather than becoming a session of one.
            if self._sessions is not None and validation.tenant_id:
                session = await self._sessions.record_event(str(validation.tenant_id), payload)
                if session is not None:
                    _METRICS["sessions"] += 1
                    # Stamped onto the event so the lake row carries the same
                    # id as the Postgres row and the graph node, which is what
                    # lets a hunt join the three without any of them having
                    # agreed on anything at write time.
                    payload["activity"]["session"]["id"] = str(session.id)

            # Phase A1 — archive EVERY normalized event into the ClickHouse lake
            # first, independent of the promotion decision below. A non-promoted
            # Medium event still has to be queryable via /lake/sql.
            #
            # The return value is now load-bearing rather than a counter
            # input. It used to mean "appended to a list", and this offset
            # committed regardless — so archival rode entirely on an
            # in-memory buffer that a kill erased. True now means the row is
            # on the archival spool and survives this process; False means it
            # is not recoverable, and committing the offset would be the
            # silent archive loss the spool exists to prevent.
            #
            # Only the spool refusing an event holds the offset. A ClickHouse
            # outage is absorbed by the spool and costs the alert path
            # nothing, which is the distinction between "the archive is
            # behind" and "the archive cannot accept anything".
            if self._lake is not None:
                if await self._lake.write_event(payload, topic=resolved_topic, partition=partition, offset=offset):
                    _METRICS["laked"] += 1
                else:
                    _METRICS["lake_refused"] += 1
                    if settings.lake_archive_required:
                        raise RetryableProcessingError(
                            "lake archival could not make this event durable; holding the offset rather than losing the archive"
                        )
                    logger.error(
                        "fusion.lake_gap",
                        topic=resolved_topic,
                        partition=partition,
                        offset=offset,
                        detail=(
                            "AISOC_LAKE_ARCHIVE_REQUIRED is off, so this event is not archived and the offset will commit; "
                            "the lake has a gap at this offset"
                        ),
                    )

            # Depth 6.1 — the observed AI estate is built here rather than by
            # a separate worker reading the lake, for one reason: this is the
            # branch every normalized event already travels on the default
            # profile. A reader of the lake would be a second service CORE
            # does not start, and the inventory page would be empty on the
            # deployment most likely to have an ungoverned AI estate.
            if self._ai_assets is not None:
                _METRICS["ai_assets_observed"] += await self._ai_assets.observe(payload)

            # Resolved once and shared by both engines. Parity 5.4: without
            # the overlay the stateless engine evaluated the shared corpus and
            # nothing else, so a tenant who disabled a noisy rule in the
            # console kept receiving its alerts while the console showed it
            # disabled. The windowed engine reads it for the same reason and
            # for its allowlist booleans.
            overlay = None
            if self._overlays is not None and validation.tenant_id and (self._detector is not None or self._windowed is not None):
                overlay = await self._overlays.get(str(validation.tenant_id))

            # Phase A2 — run the executable detection corpus against the live
            # event. Each firing rule becomes a RawAlert routed through fusion,
            # so telemetry that isn't a vendor-asserted finding still alerts.
            #
            # One event firing N rules produces N alert rows, deliberately
            # (issue #1244 reported one Sysmon event becoming five or six).
            # Each row names the rule that fired, carries that rule's severity
            # and category, and is dispositioned on its own: collapsing them
            # would mean picking one rule's verdict to stand for the others,
            # and an analyst who closes "suspicious PowerShell" has not
            # thereby closed "LSASS access". `Correlator.correlate` already
            # groups them into one incident on
            # {tenant}:{entity}:{tactic} for the console, which is where the
            # N-into-1 view belongs.
            if self._detector is not None:
                # Wave 2 items 2.2 and 2.4 join first-seen and baselines as
                # stores whose derived fields enter the namespace before the
                # corpus runs. Each is independent: a deployment passing none
                # of them evaluates exactly the corpus it did before.
                context = await self._detector.context_fields(
                    payload,
                    first_seen=self._first_seen,
                    baselines=self._baselines,
                    long_horizon=self._long_horizon,
                    api_behaviour=self._api_behaviour,
                )
                suppressed: dict[str, str] = {}
                tracked = overlay.tracking(suppressed) if overlay and overlay.overrides else overlay
                hits = self._detector.evaluate(payload, tracked, _extra_fields=context)
                if suppressed and self._overlays is not None and partition is not None and offset is not None:
                    await self._overlays.record_exceptions(str(validation.tenant_id), suppressed, resolved_topic, partition, offset)
                for hit in hits:
                    det_alert = self._detector.build_alert(payload, hit)
                    if det_alert is not None:
                        _METRICS["detected"] += 1
                        await self._fuse_and_persist(det_alert, source_event_id=validation.source_event_id, session=session)

                # Wave 2 item 2.3 — the signals that are each too weak to be a
                # rule. Fed the *same* namespace the corpus just saw, because
                # it reads the first-seen novelty booleans and the baseline
                # deviation scores computed directly above; recomputing them
                # here is how two readers of one event come to disagree.
                if self._weak_signals is not None:
                    await self._aggregate_weak_signals(
                        payload,
                        context,
                        source_event_id=validation.source_event_id,
                        session=session,
                    )

                # Agentic tempo reads the same namespace, for the same reason:
                # the vendor's own columns are only visible once `raw_event`
                # has been merged into it.
                if self._agentic_tempo is not None:
                    await self._observe_agentic_tempo(
                        payload,
                        context,
                        source_event_id=validation.source_event_id,
                        session=session,
                    )
                if self._agentic_behaviours is not None:
                    await self._observe_agentic_behaviours(
                        payload,
                        context,
                        source_event_id=validation.source_event_id,
                        session=session,
                    )

            # Wave 2 — stateful/windowed detections (brute force, spray, scans)
            # count this event into its sliding window and fire once on threshold.
            if self._windowed is not None:
                # The event identity is threaded in so an observation is
                # idempotent: this loop re-runs on every re-delivery, and
                # with a random member per call one event counted N times
                # crossed a threshold of N. Same preference order as the
                # lake writer -- ingest id, then Kafka coordinates.
                windowed_hits = await self._windowed.evaluate(
                    payload,
                    overlay,
                    event_id=validation.source_event_id,
                    topic=resolved_topic,
                    partition=partition,
                    offset=offset,
                )
                for hit in windowed_hits:
                    win_alert = self._windowed.build_alert(payload, hit)
                    if win_alert is None:
                        # Nothing will be persisted, so the claim has to go
                        # back or this window stays suppressed for a hit
                        # that never became an alert.
                        await self._windowed.release(hit)
                        continue
                    _METRICS["detected"] += 1
                    # A threshold hit is claimed, not fired, until its alert
                    # is durable. Confirming after persistence is what lets
                    # a re-delivery recover an alert the database refused;
                    # the claim itself (taken atomically inside `evaluate`)
                    # is what stops two workers firing the same window.
                    try:
                        await self._fuse_and_persist(win_alert, source_event_id=validation.source_event_id, session=session)
                    except BaseException:
                        # Best-effort: under cancellation this await may not
                        # complete, which is why the claim also carries a
                        # lease. A released claim re-fires on the next
                        # delivery; an unreleased one re-fires when the
                        # lease expires. Neither suppresses the window.
                        with contextlib.suppress(Exception):
                            await self._windowed.release(hit)
                        raise
                    await self._windowed.confirm(hit)

            # Ingest-normalized OCSF event — run the deterministic promotion
            # policy (see app/services/promoter.py). Non-promoted events are
            # dropped here by design; the detect stage (above) owns rule eval.
            alert = promote_normalized_event(payload)
            if alert is None:
                _METRICS["not_promoted"] += 1
                return
            _METRICS["promoted"] += 1
        else:
            try:
                alert = RawAlert.model_validate(payload)
            except Exception as exc:
                # Deep validation failure — dead-letter it (the schema layer
                # only caught gross shape); never silently drop.
                reason = f"RawAlert validation failed: {exc}"
                if not await self._dead_letter(
                    topic=resolved_topic,
                    payload=payload,
                    reason=reason,
                    schema_version=validation.schema_version,
                    source_event_id=validation.source_event_id,
                    tenant_id=validation.tenant_id,
                    partition=partition,
                    offset=offset,
                ):
                    raise PermanentProcessingError(f"dead-letter capture failed for {reason}") from exc
                return

        await self._fuse_and_persist(alert, source_event_id=validation.source_event_id, session=session)

    async def _aggregate_weak_signals(
        self,
        payload: dict[str, Any],
        context: dict[str, Any],
        *,
        source_event_id: str | None = None,
        session: SessionRef | None = None,
    ) -> None:
        """Accumulate item 2.3's weak signals and promote any finding.

        Advisory, like the AI-estate recorder: an aggregator that cannot
        reach Redis must not cost the event its detections, so a failure is
        logged and the event continues. The alternative -- letting it raise
        -- would make an optional enrichment able to stall the pipeline.
        """
        if self._detector is None or self._weak_signals is None:
            return
        tenant = str(payload.get("tenant_id") or (payload.get("ocsf_event") or {}).get("tenant_uid") or "")
        if not tenant:
            return
        fields = self._detector.namespace(payload, context)
        if not fields:
            return
        try:
            findings = await self._weak_signals.observe(tenant, fields)
        except Exception as exc:  # noqa: BLE001 - advisory enrichment, detections are not
            logger.warning("fusion.weak_signals_failed", error=str(exc)[:200])
            return
        for finding in findings:
            alert = weak_signal_alert(payload, fields, finding)
            if alert is None:
                continue
            _METRICS["detected"] += 1
            await self._fuse_and_persist(alert, source_event_id=source_event_id, session=session)

    async def _observe_agentic_tempo(
        self,
        payload: dict[str, Any],
        context: dict[str, Any],
        *,
        source_event_id: str | None = None,
        session: SessionRef | None = None,
    ) -> None:
        """Record this event against its actor and promote a first crossing.

        Advisory in the same way the weak-signal aggregator is: an
        unreachable Redis costs the tempo finding, never the event.
        """
        if self._detector is None or self._agentic_tempo is None:
            return
        tenant = str(payload.get("tenant_id") or (payload.get("ocsf_event") or {}).get("tenant_uid") or "")
        if not tenant:
            return
        fields = self._detector.namespace(payload, context)
        if not fields:
            return
        try:
            finding = await self._agentic_tempo.observe(tenant, fields)
        except Exception as exc:  # noqa: BLE001 - advisory enrichment, detections are not
            logger.warning("fusion.agentic_tempo_failed", error=str(exc)[:200])
            return
        if finding is None:
            return
        alert = agentic_tempo_alert(payload, fields, finding)
        if alert is None:
            return
        _METRICS["detected"] += 1
        await self._fuse_and_persist(alert, source_event_id=source_event_id, session=session)

    async def _observe_agentic_behaviours(
        self,
        payload: dict[str, Any],
        context: dict[str, Any],
        *,
        source_event_id: str | None = None,
        session: SessionRef | None = None,
    ) -> None:
        """Run the post-entry watches and promote what they find. Advisory."""
        if self._detector is None or self._agentic_behaviours is None:
            return
        tenant = str(payload.get("tenant_id") or (payload.get("ocsf_event") or {}).get("tenant_uid") or "")
        if not tenant:
            return
        fields = self._detector.namespace(payload, context)
        if not fields:
            return
        try:
            findings = await self._agentic_behaviours.observe(tenant, fields)
        except Exception as exc:  # noqa: BLE001 - advisory enrichment, detections are not
            logger.warning("fusion.agentic_behaviours_failed", error=str(exc)[:200])
            return
        for finding in findings:
            alert = agentic_behaviour_alert(payload, finding)
            if alert is None:
                continue
            _METRICS["detected"] += 1
            await self._fuse_and_persist(alert, source_event_id=source_event_id, session=session)

    async def _raise_shadow_ai_alerts(self) -> None:
        """A newly seen, unreviewed AI asset risky enough to matter becomes an alert.

        Shadow AI is news when it first appears: an assistant granted a whole
        mailbox, an agent started with its permission prompts off, an MCP
        server with tools that change the estate, none of them reviewed. The
        recorder reports each on the flush that inserted it
        (``drain_shadow``) and never again, so this is once per asset; below
        the recorder's threshold an asset waits in the inventory.
        """
        if self._ai_assets is None:
            return
        for notice in self._ai_assets.drain_shadow():
            try:
                alert = shadow_ai_alert(notice)
            except Exception as exc:  # noqa: BLE001 — a malformed notice must not stop the sweep
                logger.warning("shadow_ai_alert.build_failed", error=str(exc)[:200])
                continue
            try:
                await self._fuse_and_persist(
                    alert,
                    source_event_id=f"ai-shadow:{notice['tenant_id']}:{notice['kind']}:{notice['external_id']}",
                )
                _METRICS["shadow_ai_alerts"] = _METRICS.get("shadow_ai_alerts", 0) + 1
            except Exception as exc:  # noqa: BLE001 — the asset stays in the inventory; the failure is logged
                logger.warning("shadow_ai_alert.persist_failed", external_id=notice.get("external_id"), error=str(exc)[:200])

    async def _raise_refused_asset_alerts(self) -> None:
        """a refused AI asset observed again becomes a triage alert.

        The recorder's flush reports sightings that landed on a
        ``sanctioned = FALSE`` row (`drain_refused`). Before this, the only
        consequence of a refused agent continuing to run was an inventory
        score nobody is paged for; now each re-observation raises a
        high-severity alert through the ordinary fusion path, citing the
        sanction decision — and fusion's own dedup keeps a chatty agent
        from paging once per flush. Containment stays a governed, previewed
        playbook step; this is the doorbell, not the response.
        """
        if self._ai_assets is None:
            return
        for notice in self._ai_assets.drain_refused():
            try:
                alert = RawAlert(
                    tenant_id=UUID(notice["tenant_id"]),
                    source="ai_inventory",
                    title=f"Refused AI asset observed again: {notice['display_name']}",
                    description=(
                        f"The {notice['kind'].replace('_', ' ')} {notice['display_name']!r} "
                        f"(vendor {notice['vendor'] or 'unknown'}, id {notice['external_id']}) was "
                        "reviewed and REFUSED in the AI inventory, and has just been observed "
                        f"running again via {notice['discovery_source']}. The sanction decision is "
                        "recorded on the asset row (Settings → AI estate); containment is a "
                        "governed playbook step, not an automatic consequence of this alert."
                    ),
                    severity=AlertSeverity.HIGH,
                    raw_event={"ai_asset": dict(notice), "sanctioned": False},
                )
            except Exception as exc:  # noqa: BLE001 — a malformed notice must not stop the sweep
                logger.warning("refused_asset_alert.build_failed", error=str(exc)[:200])
                continue
            try:
                await self._fuse_and_persist(
                    alert,
                    source_event_id=f"ai-refused:{notice['tenant_id']}:{notice['external_id']}",
                )
                _METRICS["refused_asset_alerts"] = _METRICS.get("refused_asset_alerts", 0) + 1
            except Exception as exc:  # noqa: BLE001 — next sweep retries; the notice is logged
                logger.warning(
                    "refused_asset_alert.persist_failed",
                    external_id=notice.get("external_id"),
                    error=str(exc)[:200],
                )

    async def _raise_mcp_drift_alerts(self) -> None:
        """manifest drift becomes a triage alert naming what moved.

        Severity by what the drift IS: instruction-shaped text in a tool
        description is HIGH (that is the poisoning shape itself); a changed
        description or a new state-changing tool on a server somebody may
        have sanctioned is MEDIUM — drift is a question, instructions are an
        answer.
        """
        if self._ai_assets is None:
            return
        for notice in self._ai_assets.drain_mcp_drift():
            findings = notice.get("findings") or []
            level, lines = describe_mcp_drift(findings)
            severity = AlertSeverity.HIGH if level == "high" else AlertSeverity.MEDIUM
            try:
                alert = RawAlert(
                    tenant_id=UUID(notice["tenant_id"]),
                    source="ai_inventory",
                    title=f"MCP manifest drift: {notice['server_name']} (v{notice['version']})",
                    description=(
                        f"The MCP server {notice['server_name']!r} published a manifest that "
                        "differs from the stored version. Hashes and flagged snippets only — "
                        "tool description text never leaves the customer's process.\n" + "\n".join(lines)
                    ),
                    severity=severity,
                    raw_event={"mcp_manifest_drift": notice},
                )
                await self._fuse_and_persist(
                    alert,
                    source_event_id=(f"mcp-drift:{notice['tenant_id']}:{notice['server_name']}:{notice['version']}"),
                )
                _METRICS["mcp_drift_alerts"] = _METRICS.get("mcp_drift_alerts", 0) + 1
            except Exception as exc:  # noqa: BLE001 — next flush retries a fresh manifest
                logger.warning(
                    "mcp_drift_alert.failed",
                    server=notice.get("server_name"),
                    error=str(exc)[:200],
                )

    async def _fuse_and_persist(self, alert: RawAlert, *, source_event_id: str | None = None, session: SessionRef | None = None) -> None:
        """Run one RawAlert through fusion, persist it, then publish it.

        Issue #568: the canonical, replay-stable alert id and source-event
        provenance are stamped on the RawAlert *before* fusion, so ``FusedAlert.id``
        (derived from ``alert.id``) matches the persisted ``alerts.id`` row.
        Persist runs *before* publish so the published envelope carries the
        durable row id + a truthful persistence outcome downstream can trust.
        """
        # Stamp source-event provenance + canonical id (issue #568).
        if source_event_id and source_event_id not in alert.source_event_ids:
            alert.source_event_ids.append(source_event_id)
        alert.id = alert.deterministic_id()

        fused = await self._engine.process(alert)
        _METRICS["processed"] += 1

        # Depth plan 2.4. Attached after fusion rather than before, because
        # fusion builds the FusedAlert and anything set on the RawAlert first
        # would have to survive that construction — which is the kind of
        # assumption that holds until someone adds a field.
        if session is not None:
            fused.session_id = session.id
            fused.session_key_kind = session.key_kind
            fused.originating_human = session.originating_human

        if fused.fusion_decision == FusionDecision.DUPLICATE:
            _METRICS["duplicates"] += 1
        elif fused.fusion_decision == FusionDecision.CORRELATED:
            _METRICS["correlated"] += 1
        else:
            _METRICS["new_incidents"] += 1

        # Persist FIRST (Phase 3.1 sink). Fail-soft + idempotent — see
        # app/services/alert_sink.py. Duplicates are handled inside.
        result = PersistResult(PersistOutcome.UNAVAILABLE, str(fused.id))
        if self._sink is not None:
            result = await self._sink.persist(fused)
            if result.outcome is PersistOutcome.INSERTED:
                _METRICS["persisted"] += 1
            elif result.outcome is PersistOutcome.UNAVAILABLE:
                _METRICS["persist_unavailable"] += 1
                _METRICS["persist_retryable"] += 1
            elif result.outcome is PersistOutcome.FAILED:
                _METRICS["persist_failed"] += 1
                if result.retryable:
                    _METRICS["persist_retryable"] += 1

            if not result.durable:
                # The offset must not move until the row is known to exist.
                # A transient failure is retried (with the Kafka message still
                # uncommitted); a permanent one is dead-lettered by the loop.
                if result.retryable or result.outcome is PersistOutcome.UNAVAILABLE:
                    raise RetryableProcessingError(f"alert {fused.id} not durable: {result.outcome.value}")
                raise PermanentProcessingError(f"alert {fused.id} rejected by the alert store: {result.outcome.value}")

        # Publish fused alert (even duplicates, so downstream can track),
        # carrying the durable row id + persistence outcome (issue #568).
        # Publishing only after durability means a downstream consumer never
        # sees a row id that does not exist in Postgres.
        envelope = fused.model_dump(mode="json")
        envelope["alert_row_id"] = result.alert_id
        envelope["persist_outcome"] = result.outcome.value
        producer = self._producer
        if producer is None:  # pragma: no cover — assigned by start()
            raise RuntimeError("fusion produced a fused alert before the Kafka producer started")
        key = str(fused.id)
        try:
            await asyncio.wait_for(
                self._deliver(producer, envelope, key=key),
                timeout=max(0.1, settings.kafka_send_timeout_seconds),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # The row is durable but the notification is not. Retrying the
            # message republishes it; the sink's duplicate reconciliation
            # makes that a no-op at the database.
            #
            # Journal it before raising. The retry budget is finite: once it
            # runs out the message is dead-lettered and the offset *is*
            # committed, and from then on nothing re-delivers this record.
            # The journal is the only thing that can still publish the alert
            # after that point, so it has to be written now rather than at
            # the moment of giving up.
            _METRICS["publish_failed"] += 1
            await self._journal_notification(fused, envelope, key=key, error=str(exc))
            raise RetryableProcessingError(f"fused alert publish failed: {exc}") from exc

        if result.outcome is PersistOutcome.DUPLICATE:
            # DUPLICATE is the one outcome meaning "this alert already
            # existed", so it is the only path on which an earlier attempt
            # can have left a journal row pending. Clearing it here is what
            # stops the relay republishing an alert an inline retry already
            # delivered. An INSERTED alert is new and cannot have been
            # journalled, so the happy path pays nothing for this.
            await self._clear_journalled_notification(fused)

    async def _journal_notification(self, fused: Any, envelope: dict, *, key: str, error: str) -> None:
        """Record an undelivered notification, and say so loudly if we cannot.

        A failure here is not fatal to the message — the alert row is durable
        and the offset is still uncommitted — but it does mean that if the
        retry budget runs out, the dead-letter capture will be the only
        record of this alert's envelope. That is a real archive of the
        payload rather than silent loss, but it is not a delivery, so it gets
        its own counter and a critical log rather than being folded into the
        publish-failure count.
        """
        if self._outbox is None:
            return
        recorded = await self._outbox.record(
            tenant_id=str(fused.tenant_id),
            alert_id=str(fused.id),
            topic=settings.kafka_topic_alerts_fused,
            key=key,
            payload=envelope,
            error=error,
        )
        if recorded:
            _METRICS["notifications_journalled"] += 1
            return
        _METRICS["notifications_unrecoverable"] += 1
        self._notification_at_risk = True
        logger.critical(
            "fusion.notification_unrecoverable",
            alert_id=str(fused.id),
            tenant_id=str(fused.tenant_id),
            error=error,
            detail=(
                "the alert row is durable but its notification could not be published or journalled; "
                "if the retry budget runs out the dead-letter capture is the only record of the envelope"
            ),
        )

    async def _clear_journalled_notification(self, fused: Any) -> None:
        if self._outbox is None:
            return
        await self._outbox.clear(tenant_id=str(fused.tenant_id), alert_id=str(fused.id))

    async def _publish_recovered(self, envelope: dict, key: str) -> None:
        """Deliver a journalled envelope through the same awaited-ack path.

        Injected into the relay rather than giving it its own producer call,
        so there is exactly one definition of "delivered" in this service.
        """
        producer = self._producer
        if producer is None:
            raise RuntimeError("the notification relay ran before the Kafka producer started")
        await asyncio.wait_for(
            self._deliver(producer, envelope, key=key),
            timeout=max(0.1, settings.kafka_send_timeout_seconds),
        )
        # Counted here rather than at shutdown so the figure is live: a
        # recovery an operator cannot see until the process stops is not an
        # observable recovery.
        _METRICS["notifications_recovered"] += 1

    async def pending_notifications(self) -> tuple[int | None, float | None, dict[str, int]]:
        """``(undelivered notifications, age of the oldest, per-tenant counts)``.

        ``(None, None, {})`` when there is no journal configured or it cannot
        be read — never ``(0, None, {})``, because an unreadable backlog
        reported as an empty one is how a stuck relay looks healthy.
        """
        if self._outbox is None:
            return None, None, {}
        return await self._outbox.backlog()

    @staticmethod
    async def _deliver(producer: Any, envelope: dict, *, key: str) -> None:
        """Publish one envelope and wait for the broker to acknowledge it.

        ``AIOKafkaProducer.send`` is a coroutine that appends the record to
        the client's batch accumulator and returns a *future* resolving when
        the broker acks. Awaiting the call alone awaits the **enqueue**: the
        record is in this process's memory and nowhere else, and the delivery
        outcome -- including a refusal that arrives milliseconds later -- is
        in the future that was discarded. The consumer commits the input
        offset straight afterwards, so that window loses the notification
        while keeping the alert row and advancing past the source event.

        Written as the ``send`` + ``await future`` pair rather than
        ``send_and_wait`` to match ``dlq.KafkaDLQ.record``, which carries the
        same reasoning, and because it keeps the worker compatible with
        producers that expose only ``send``.

        The caller wraps this in one ``wait_for``, so the configured timeout
        is an end-to-end *delivery* deadline rather than a bound on the
        enqueue. A timeout cancels the wait, not the record: aiokafka may
        still deliver it, so a timed-out publish is reported as unconfirmed
        and re-published, never as lost.

        ``key`` puts every copy of one alert on a single partition and gives
        a downstream consumer something stable to collapse duplicates on.
        Re-publication is designed-for here -- an offset commit and a broker
        ack cannot be made atomic -- so the key is part of the contract, not
        a tuning detail.
        """
        future = await producer.send(settings.kafka_topic_alerts_fused, value=envelope, key=key)
        acknowledged = await future
        # Referenced rather than discarded for the reason `KafkaDLQ.record`
        # records: a bare `await <name>` reads to CodeQL as an ineffectual
        # statement. The ack's payload is not part of this contract -- the
        # absence of an exception is what makes the offset commit safe.
        logger.debug("fusion.publish_acknowledged", key=key, acknowledged=acknowledged is not None)

    def get_metrics(self) -> dict:
        metrics = dict(_METRICS)
        # Windowed rules skipped because Redis (or the rule) raised. The
        # engine counted these, but nothing exported the count, so a Redis
        # outage that silenced every threshold and sequence rule read on a
        # dashboard exactly like a quiet estate.
        windowed = getattr(self, "_windowed", None)
        if windowed is not None:
            metrics["windowed_rule_errors"] = int(windowed.rule_errors)
        return metrics

    async def consumer_lag(self) -> int | None:
        """Total backlog across the partitions this replica is assigned.

        ``None`` when it cannot be read — no consumer, no assignment yet,
        or a broker that did not answer. Deliberately not zero: an
        unreadable backlog reported as no backlog is how a stalled
        consumer looks healthy, which is the defect this service has
        shipped before.
        """
        consumer = self._consumer
        if consumer is None:
            return None
        try:
            assignment = consumer.assignment()
            if not assignment:
                return None
            total = 0
            for partition in assignment:
                end = await consumer.position(partition)
                highwater = consumer.highwater(partition)
                if end is None or highwater is None:
                    return None
                total += max(0, highwater - end)
            return total
        except Exception as exc:  # noqa: BLE001 — a lag read must never stop the consumer
            logger.warning("fusion.lag_unreadable", error=str(exc))
            return None

    async def scale_hint(self) -> dict:
        """The autoscaling signal, for an operator's HPA or KEDA scaler.

        AiSOC publishes this and does not act on it; ADR-0012 records
        why. The per-replica budget is derived from the published
        realistic-mix run rather than chosen, so the number relates to a
        measurement someone can go and check.
        """
        return compute_scale_hint(await self.consumer_lag()).as_dict()
