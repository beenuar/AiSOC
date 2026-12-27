"""Auto-triage every fused alert off the Kafka stream (Phase B1).

The reality audit's core autonomy gap: investigations were manual/API-only —
nothing consumed ``aisoc.alerts.fused`` to actually run the agent, so the
platform's headline claim (an agent that triages *every* alert, like a leading
AI-SOC) was not true out of the box. This worker closes that: it subscribes to
the fused-alert topic and runs auto-triage on each alert.

**Copilot / dry-run is the default.** Triage is *read-only*: the worker
classifies the alert (verdict + calibrated confidence), records the reasoning
to the Investigation Ledger, and stops. It NEVER executes a response action —
proposed actions carry ``requires_approval=True`` and are surfaced for a human
(or a tenant that has explicitly raised its L0-L4 autonomy tier — that wiring
is B2/C3). ``response_dispatched`` is therefore always ``False`` here.

Tier selection is cost- and determinism-aware, in this order (each degrades
safely to the deterministic tier, which needs no LLM key — the air-gapped /
no-key / CI default):

1. cost-governor ``DEDUPLICATED`` → reuse the cached verdict (a flood of
   identical alerts costs one triage, not N);
2. governor ``CIRCUIT_OPEN`` / ``AISOC_DETERMINISTIC`` / no LLM key →
   deterministic heuristic triage (``run_triage``);
3. otherwise → LLM auto-triage (``run_auto_triage``), falling back to
   deterministic triage if the LLM call fails.

Everything is fail-soft: a bad message is logged and skipped; a ledger/DB
outage degrades to "triage still runs, audit write is a no-op"; the Kafka loop
never dies on one poison alert.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog

try:
    # Declared dependency of this service (pyproject pins aiokafka); the
    # guard keeps the module importable in stripped environments, where the
    # worker then reports the missing client once instead of the module
    # failing to import. Module-level on purpose: the supervision tests
    # monkeypatch these names the way the fusion worker's do.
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
    from aiokafka.structs import OffsetAndMetadata
except ImportError:  # pragma: no cover — exercised only without the dep installed
    AIOKafkaConsumer = None  # type: ignore[assignment,misc]
    AIOKafkaProducer = None  # type: ignore[assignment,misc]
    TopicPartition = None  # type: ignore[assignment,misc]
    OffsetAndMetadata = None  # type: ignore[assignment,misc]
    AuthenticationFailedError = None  # type: ignore[assignment,misc]
    ClusterAuthorizationFailedError = None  # type: ignore[assignment,misc]
    GroupAuthorizationFailedError = None  # type: ignore[assignment,misc]
    IllegalSaslStateError = None  # type: ignore[assignment,misc]
    TopicAuthorizationFailedError = None  # type: ignore[assignment,misc]
    UnsupportedSaslMechanismError = None  # type: ignore[assignment,misc]
    UnsupportedVersionError = None  # type: ignore[assignment,misc]

from app.agents.auto_triage_agent import run_auto_triage
from app.agents.dispositions import AUTO_CLOSEABLE_DISPOSITIONS, NEEDS_REVIEW, normalize_disposition
from app.agents.triage_agent import run_triage
from app.confidence.groundedness import score_groundedness
from app.context import cloud_posture as cloud_posture_module
from app.context import dispositions as dispositions_module
from app.context import expected_activity as expected_activity_module
from app.context import identity as identity_module
from app.context import knowledge_base, vendor_evidence
from app.context import privilege as privilege_module
from app.context import triage_questions as triage_questions_module
from app.context.expected_activity_store import ExpectedActivityStore
from app.context.tenant_skills import select_skill
from app.context.triage_questions_store import TriageQuestionStore
from app.core.cost_governor import Decision, get_governor
from app.core.cost_telemetry import CostSummary, CostTracker
from app.core.kafka_security import kafka_client_kwargs
from app.graph.runner import default_budget, run_escalation
from app.investigator import ledger as ledger_module
from app.investigator.bundle_prompt import prefetch_context_bundle_dict
from app.llm.factory import llm_override
from app.memory import precedent
from app.memory.outcomes import AI, suppression_refusal
from app.models.state import AgentStatus, InvestigationState
from app.orchestrator import router as router_module
from app.playbook import alert_trigger
from app.routing.model_router import is_deterministic_mode
from app.security.llm_resolver import resolve_llm_config
from app.workers import retriage as retriage_module
from app.workers.business_context import BusinessContextApplier
from app.workers.entity_lane import EntityLanes, entity_of
from app.workers.reflex_observability import StageTimer, decision_contract, queue_delay_ms
from app.workers.shadow_mode import (
    LiveShadowModePolicy,
    ShadowDecision,
    ShadowModePolicy,
    ShadowModeTriageWriter,
    alert_class_of,
)
from app.workers.triage_persistence import (
    LiveTriageContextReader,
    LiveTriageWriter,
    TriageContextReader,
    TriageWriter,
)

logger = structlog.get_logger()

#: How long the commit window may stay open when the topic is quieter
#: than the concurrency bound. A policy choice: five seconds of replay
#: after a crash is cheap, and leaving finished work uncommitted
#: indefinitely is not.
_COMMIT_WINDOW_SECONDS = 5.0

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "tryaisoc.com/agents/auto-triage")

# Idempotency key component (issue #571): the deterministic run_id is derived
# from (canonical alert id, workflow version), so a replayed fused message
# reuses the same run_id and cannot duplicate ledger runs/outcomes. Bump this
# when the triage workflow changes in a way that should re-run past alerts.
WORKFLOW_VERSION = "auto-triage-v1"

# Bounded retries before dead-lettering a poison alert (issue #571).
_MAX_ATTEMPTS = int(os.getenv("AISOC_AGENT_MAX_ATTEMPTS", "3"))
_RETRY_BACKOFF_S = float(os.getenv("AISOC_AGENT_RETRY_BACKOFF_S", "0.5"))

#: Backoff bounds for the supervised worker (#1930). Module constants rather
#: than defaults baked into the signature so a test can drive the real entry
#: point — ``start()`` — at test speed. Mirrors
#: ``services/fusion/app/workers/consumer.py``, where this supervision
#: pattern shipped first and these tuning notes live.
SUPERVISOR_INITIAL_BACKOFF_SECONDS = 1.0
SUPERVISOR_MAX_BACKOFF_SECONDS = 60.0

#: How long one uninterrupted Kafka failure may keep being called transient
#: before the log escalates to an error naming the operator action. The same
#: two minutes fusion and ``services/ingest``'s streamhealth use: longer than
#: a broker restart or a leader election, far shorter than the "forever" a
#: bare retry loop implies.
SUPERVISOR_STUCK_AFTER_SECONDS = 120.0


def permanent_failure_action(exc: BaseException) -> str | None:
    """What an operator must change, or ``None`` when a retry may still work.

    The permanent arm of the same three-class split fusion and the Go
    consumer's streamhealth apply (#1930): transient faults are retried with
    backoff, permanent ones stop the loop with the operator action on the
    final log line, and poison messages never reach here because the consume
    loop dead-letters them. Returning ``None`` for an unrecognised error is
    what makes the supervisor default to retrying — an unclassified fault
    retried is a service that recovers from something nobody anticipated,
    while an unclassified fault treated as permanent is a service that stays
    down over a blip.
    """
    table: tuple[tuple[type[BaseException] | None, str], ...] = (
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
            "grant this principal Read on the fused-alert topic and Write on its DLQ",
        ),
        (
            GroupAuthorizationFailedError,
            "grant this principal Read on the triage consumer group",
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
    for error_type, action in table:
        if error_type is not None and isinstance(exc, error_type):
            return action
    return None


_METRICS = {
    "triaged": 0,
    "specialist_consulted": 0,
    "retriaged": 0,
    "deduplicated": 0,
    "fusion_duplicates_skipped": 0,
    "deterministic": 0,
    "llm": 0,
    "bc_suppressed": 0,
    "bc_mutated": 0,
    "needs_review_fallback": 0,
    "escalated": 0,
    "outcome_written": 0,
    "outcome_suppressed": 0,
    "ungrounded_demoted": 0,
    "llm_failed_held_for_review": 0,
    # Phase 4.4(a). Counted so a deployment can tell "nothing resembled this
    # alert" from "precedent never ran".
    "precedent_cited": 0,
    # Phase 4.5. Counted rather than inferred from the ledger, so a
    # deployment that turned the pre-fetch on can tell "no vendor answered"
    # from "the pre-fetch never ran".
    "vendor_reads_executed": 0,
    "persist_retries": 0,
    "dead_lettered": 0,
    "approvals_raised": 0,
    # Two-way SIEM loop. Kept as two counters, not one: "attempted" grows
    # on every dry run too, and an operator who sees attempts climbing
    # while executions stay at zero is looking at the default posture
    # rather than a broken integration.
    "writeback_attempted": 0,
    "writeback_executed": 0,
    # Phase 2.1. Two counters for the same reason as the writeback pair: a
    # shadow run whose decision row never lands measures nothing, and the
    # symptom of that is a scorecard that stays empty rather than an error.
    "shadow_triaged": 0,
    "shadow_decisions_recorded": 0,
    # Phase 6.1. An operator who authored, backtested and activated a skill
    # needs to see that it is reaching alerts; zero here with an active skill
    # is the difference between "my guidance is not helping" and "my guidance
    # was never read".
    "tenant_skill_applied": 0,
    # Phase 6.3. Same reasoning as the skill counter, plus the refusal beside
    # it: a library whose documents keep being withheld is a library somebody
    # needs to look at, and a silent drop would leave the operator wondering
    # why triage never cites the runbook they wrote.
    "runbooks_retrieved": 0,
    "runbooks_refused_for_injection": 0,
    "recent_dispositions_read": 0,
    "identity_context_read": 0,
    "cloud_posture_read": 0,
    "privilege_context_read": 0,
    "errors": 0,
}


def _escalation_enabled() -> bool:
    """Route non-auto-closed alerts through the full investigation graph
    (issue #569). On by default; set ``AISOC_AGENT_ESCALATE_TO_GRAPH=0`` to
    keep triage-only (e.g. in CI / low-resource deployments)."""
    return os.getenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1").strip().lower() not in {"0", "false", "no", "off"}


def _truthy(name: str, default: str = "1") -> bool:
    return os.getenv(name, default).strip().lower() not in {"0", "false", "no", "off"}


def _memory_suppression_enabled() -> bool:
    """Auto-suppress a repeat alert that matches a trusted prior benign/FP
    outcome (Wave 1). On by default; disable with AISOC_AGENT_MEMORY_SUPPRESSION=0."""
    return _truthy("AISOC_AGENT_MEMORY_SUPPRESSION")


def _memory_writeback_enabled() -> bool:
    """Write every durable triage outcome back as a per-signature prior (Wave 1)
    so autonomous closures compound. Disable with AISOC_AGENT_MEMORY_WRITEBACK=0."""
    return _truthy("AISOC_AGENT_MEMORY_WRITEBACK")


def _approvals_enabled() -> bool:
    """Queue approval-requiring proposed actions for human sign-off.

    On by default. Queueing an approval executes nothing — the worker stays
    copilot-default — so the risk of leaving it on is a longer approvals
    list, while the cost of leaving it off is the pre-v9.0 behaviour where
    the queue had no producer. Disable with AISOC_AGENT_RAISE_APPROVALS=0.
    """
    return _truthy("AISOC_AGENT_RAISE_APPROVALS")


def _specialist_enabled() -> bool:
    """Consult a domain specialist on uncertain autonomous verdicts. On by default."""
    return _truthy("AISOC_TRIAGE_SPECIALIST_ENABLED", "1")


#: Below this confidence an LLM verdict counts as unsure enough to consult the
#: domain specialist the alert names.
_SPECIALIST_CONFIDENCE_FLOOR = 0.7


def _retriage_enabled() -> bool:
    """Re-triage a story's open members when the story escalates. On by default.

    ``retriage.py`` decided *whether* and *under what identity* to run again
    and had no caller, so correlated evidence arriving never revisited an
    alert that had already been triaged. ``AISOC_RETRIAGE_ENABLED=0`` turns
    the sweep off; each run is still bounded by
    ``retriage.MAX_RETRIAGES_PER_ALERT`` and :data:`_RETRIAGE_MEMBERS_PER_STORY`.
    """
    return _truthy("AISOC_RETRIAGE_ENABLED", "1")


#: How many of a story's open members one escalation may re-triage. Each is a
#: model call on the hot path, and a busy story can hold fifty members.
_RETRIAGE_MEMBERS_PER_STORY = 5


def _json_value(value: Any, default: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value if value is not None else default


def retriage_message(row: dict[str, Any], *, trigger: retriage_module.RetriageTrigger, assignment: dict[str, Any]) -> dict[str, Any]:
    """A fused-alert envelope for an existing alert row, marked as a re-triage.

    The envelope is what :meth:`AutoTriageWorker.triage` already consumes, so
    a re-triage runs the same pipeline, gates and persistence as the first
    triage did. Only the run identity and the prior verdict differ, and both
    ride in ``_retriage``.
    """

    def first(value: Any) -> Any:
        return value[0] if isinstance(value, list) and value else None

    ips = _json_value(row.get("affected_ips"), [])
    hosts = _json_value(row.get("affected_hosts"), [])
    users = _json_value(row.get("affected_users"), [])
    alert_row_id = str(row["id"])
    run_id = retriage_module.retriage_run_id(_NAMESPACE, alert_row_id=alert_row_id, workflow_version=WORKFLOW_VERSION, trigger=trigger)
    context = (
        f"this alert is now a member of story {assignment.get('chain_id') or '?'} "
        f"({int(assignment.get('member_count') or 0)} alerts across {int(assignment.get('stage_span') or 0)} kill-chain stages, "
        f"story severity {assignment.get('story_severity') or 'unknown'}): {assignment.get('escalation_reason') or ''}"
    ).strip()
    return {
        "id": alert_row_id,
        "alert_row_id": alert_row_id,
        "tenant_id": row.get("tenant_id"),
        "alert": {
            "id": alert_row_id,
            "title": row.get("title"),
            "severity": row.get("severity"),
            "rule_id": row.get("rule_id"),
            "rule_name": row.get("rule_name"),
            "src_ip": first(ips),
            "hostname": first(hosts),
            "username": first(users),
            "mitre_techniques": _json_value(row.get("mitre_techniques"), []),
            "raw_event": _json_value(row.get("raw_event"), {}),
            "connector_id": str(row["connector_id"]) if row.get("connector_id") else None,
            "connector_type": row.get("connector_type"),
        },
        "_retriage": {
            "run_id": str(run_id),
            "trigger": trigger.kind,
            "trigger_fingerprint": trigger.fingerprint(),
            "evidence": trigger.evidence,
            "generation": int(row.get("generation") or 1),
            "previous_verdict": str(row.get("disposition") or ""),
            "previous_confidence": float(row.get("ai_score") or 0.0),
            "context": context,
        },
    }


def _groundedness_gate_enabled() -> bool:
    """Demote a verdict whose reasoning cites indicators the evidence lacks.

    On by default; disable with AISOC_AGENT_GROUNDEDNESS_GATE=0.
    """
    return _truthy("AISOC_AGENT_GROUNDEDNESS_GATE")


def _groundedness_floor() -> float:
    """Minimum grounded fraction for a verdict to be trusted to auto-close."""
    try:
        return float(os.getenv("AISOC_AGENT_GROUNDEDNESS_FLOOR", "0.75"))
    except ValueError:
        return 0.75


def _coerce_uuid(value: Any, *, fallback: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return uuid.uuid5(_NAMESPACE, str(value or fallback))


def _cost_payload(cost: CostSummary, tokens: int) -> dict[str, Any]:
    """The spend a triage summary reports, with the provenance of every figure.

    Added for Phase 1.2: replay has to record measured cost, tokens and the
    model per decision, and the only place that knows them is this worker.
    ``measured_usd`` stays ``None`` when no call reported a cost, because a
    replay report that printed 0.0 there would be claiming a measurement of
    free rather than the absence of one.
    """
    return {
        "measured_usd": cost.measured_usd,
        "measured_calls": cost.measured_calls,
        "estimated_usd": cost.estimated_usd,
        "estimated_calls": cost.estimated_calls,
        "unpriced_calls": cost.unpriced_calls,
        "resolved_models": list(cost.resolved_models),
        # Who vouched for each resolved model, as per-source call counts.
        # Travels beside the names because the names alone cannot say whether
        # the gateway spoke (verified) or the endpoint named itself
        # (self-reported) — see app/core/model_attribution.py.
        "attribution_sources": dict(cost.attribution_sources),
        "tokens": tokens,
    }


def _opt_text(value: Any) -> str | None:
    """A trimmed string, or ``None`` for absent and empty alike.

    The shadow decision row distinguishes the two: a null rule id means the
    alert carried none, and an empty string would become a segment key named
    after nothing in the per-rule breakdown.
    """
    text = str(value).strip() if value is not None else ""
    return text or None


def _rationale_of(state: InvestigationState) -> str:
    """Human-readable rationale for the verdict, for the ledger + alerts row."""
    if state.confidence_basis:
        return " · ".join(str(b) for b in state.confidence_basis)[:8000]
    if state.findings:
        return " · ".join(str(f) for f in state.findings)[:8000]
    return f"Auto-triage verdict={state.verdict} confidence={state.confidence:.2f}"


def build_state(message: dict[str, Any]) -> InvestigationState | None:
    """Map an ``aisoc.alerts.fused`` message to a seeded InvestigationState."""
    if not isinstance(message, dict):
        return None
    alert = message.get("alert")
    if not isinstance(alert, dict):
        return None
    tenant = _coerce_uuid(message.get("tenant_id") or alert.get("tenant_id"), fallback="default")
    incident = _coerce_uuid(message.get("incident_id") or message.get("id") or alert.get("id"), fallback=str(tenant))
    # Canonical alert row id (issue #568): the fused envelope now carries the
    # durable alerts.id as `alert_row_id`, falling back to the (also canonical)
    # message id. This is what the verdict is persisted against.
    alert_row_id = str(message.get("alert_row_id") or message.get("id") or alert.get("id") or "")
    summary = str(alert.get("title") or "").strip()
    if message.get("narrative"):
        summary = f"{summary} — {message['narrative']}"[:1000] if summary else str(message["narrative"])[:1000]
    raw_alert = {
        "id": alert_row_id,
        # Rule identity travels with the alert so the evidence fingerprint can
        # tell two different detections on the same host apart. Without it, a
        # benign prior for one detection would suppress an unrelated one.
        "title": alert.get("title"),
        "rule_id": alert.get("rule_id"),
        "rule_name": alert.get("rule_name"),
        "severity": alert.get("severity"),
        "src_ip": alert.get("src_ip"),
        "dst_ip": alert.get("dst_ip"),
        "hostname": alert.get("hostname"),
        "username": alert.get("username"),
        "file_hash": alert.get("file_hash"),
        "domain": alert.get("domain"),
        "url": alert.get("url"),
        "mitre_techniques": alert.get("mitre_techniques", []),
        "risk_score": alert.get("risk_score", 0.0),
        "raw_event": alert.get("raw_event", {}),
        "confidence": message.get("confidence_score"),
        "fusion_decision": message.get("fusion_decision"),
        # Connector provenance (issue #568) carried through the graph so the
        # investigation (e.g. the Splunk evidence tool, #570) can resolve the
        # originating connector instance.
        "connector_id": alert.get("connector_id"),
        "connector_type": alert.get("connector_type"),
        "source_event_ids": alert.get("source_event_ids", []),
    }
    # Deterministic, replay-stable run id (issue #571) — same alert + workflow
    # version ⇒ same run, so replays are idempotent in the ledger.
    run_id = uuid.uuid5(_NAMESPACE, f"{alert_row_id}:{WORKFLOW_VERSION}") if alert_row_id else uuid.uuid4()
    return InvestigationState(
        run_id=run_id,
        incident_id=incident,
        tenant_id=tenant,
        alert_summary=summary,
        raw_alert=raw_alert,
        status=AgentStatus.PENDING,
    )


# Severities a failed model call may not close. The deterministic scorer is a
# fallback for when the model is unreachable, and on a laptop CPU or a gateway
# with the wrong base URL that is every call. Observed: a critical
# "ransomware canary files encrypted" alert, vssadmin deleting shadow copies,
# came back `likely_benign` from the fallback after the LLM timed out.
_FAIL_CLOSED_SEVERITIES = frozenset({"critical", "high"})


def _hold_severe_for_review_after_llm_failure(state: InvestigationState) -> InvestigationState:
    """Fail closed: an LLM error is never the reason a severe alert closes.

    Only auto-closeable verdicts on high or critical alerts change, and only on
    the path where the model was asked and failed. A deployment that runs
    deterministic triage on purpose keeps today's behaviour.
    """
    severity = str((state.raw_alert or {}).get("severity") or "").strip().lower()
    if severity not in _FAIL_CLOSED_SEVERITIES:
        return state
    verdict = state.verdict
    if normalize_disposition(str(verdict or ""), default=NEEDS_REVIEW) not in AUTO_CLOSEABLE_DISPOSITIONS:
        return state
    state.add_finding(
        f"LLM triage failed, so the deterministic verdict '{verdict}' on a {severity}-severity "
        "alert is held for review instead of closing it."
    )
    state.verdict = NEEDS_REVIEW
    _METRICS["llm_failed_held_for_review"] += 1
    return state


def _is_terminal_request_error(exc: BaseException) -> bool:
    """True for deterministic 400-class provider rejections.

    A request rejected as *invalid* (bad schema, oversized/context-exceeded
    prompt, prefill-memory guard, content policy) is rejected because of the
    request bytes themselves. Replaying identical bytes cannot change the
    outcome, so retrying only spends queue slots and keeps the inference
    machine pinned for every *other* alert. The right answer is to
    dead-letter immediately and keep the stream moving.
    """
    err: BaseException | None = exc
    seen = 0
    while err is not None and seen < 10:
        status = getattr(err, "status_code", None) or getattr(getattr(err, "response", None), "status_code", None)
        if status == 400:
            return True
        if type(err).__name__ in {
            "BadRequestError",
            "InvalidRequestError",
            "ContentPolicyViolationError",
            "ContextOverflowError",
        }:
            return True
        text = str(err).lower()
        if "prefill memory guard" in text or "context_length_exceeded" in text:
            return True
        err = err.__cause__ or err.__context__
        seen += 1
    return False


class FusedAlertTriageWorker:
    """Consumes ``aisoc.alerts.fused`` and auto-triages each alert (copilot)."""

    #: Production sinks, declared on the class rather than only assigned in
    #: ``__init__``. Several tests build this worker with ``__new__`` to drive
    #: one method without a broker, and a sink that existed only as an instance
    #: attribute would leave those objects with no persistence at all —
    #: silently, since every write here is fail-soft. A class-level default
    #: makes "the default is production" true however the object was made.
    #: Both implementations are stateless (``__slots__ = ()``), so one shared
    #: instance carries nothing between workers.
    _writer: TriageWriter = LiveTriageWriter()
    _reader: TriageContextReader = LiveTriageContextReader()
    #: Phase 2.1. Not a sink: it decides *which* sink each alert gets. Stated
    #: at class level for the same reason as the two above, so a worker built
    #: with ``__new__`` still resolves a policy rather than raising.
    _shadow_policy: ShadowModePolicy = LiveShadowModePolicy()

    def __init__(
        self,
        *,
        bootstrap_servers: str,
        topic: str = "aisoc.alerts.fused",
        group_id: str = "aisoc-agents-triage",
        dlq_topic: str | None = None,
        max_attempts: int = _MAX_ATTEMPTS,
        business_context: BusinessContextApplier | None = None,
        writer: TriageWriter | None = None,
        context_reader: TriageContextReader | None = None,
        shadow_policy: ShadowModePolicy | None = None,
        entity_concurrency: int | None = None,
    ) -> None:
        self._bootstrap = bootstrap_servers
        self._topic = topic
        self._group_id = group_id
        # Phase 1.2 — persistence is injected so replay evaluation can run this
        # exact path writing nothing. The defaults are what the worker did
        # inline before, so a production deployment that passes neither is
        # byte-for-byte the same behaviour.
        self._writer: TriageWriter = writer or LiveTriageWriter()
        self._reader: TriageContextReader = context_reader or LiveTriageContextReader()
        self._shadow_policy: ShadowModePolicy = shadow_policy or LiveShadowModePolicy()
        self._dlq_topic = dlq_topic or os.getenv("KAFKA_TOPIC_ALERTS_FUSED_DLQ", f"{topic}.dlq")
        self._max_attempts = max(1, max_attempts)
        self._consumer: Any | None = None
        self._producer: Any | None = None  # lazily created for the DLQ
        self._running = False
        self._attached = False
        #: Counts successful attaches so the supervisor can tell "this
        #: failure, uninterrupted" from a new fault after a healthy stretch —
        #: the stuck-escalation clock resets when an attempt got as far as
        #: consuming (#1930).
        self._attach_count = 0
        #: Signalled by stop() so supervision's backoff sleeps wake
        #: immediately instead of making shutdown wait out an exponential
        #: backoff (#1930).
        self._stop_event = asyncio.Event()
        # Phase B4 — environment-specific noise reduction applied post-fusion →
        # pre-triage. None = disabled (no rules file / flag off).
        self._business_context = business_context
        # Phase 4.3. One store for the worker's lifetime so the per-tenant
        # cache survives between alerts; with one per alert it would read
        # Postgres on every message and the cache would buy nothing.
        self._triage_questions = TriageQuestionStore()
        self._expected_activity = ExpectedActivityStore()
        # Parity 6.9. Concurrency across entities, order within one.
        # Declared here rather than created in `start` so a test that
        # builds this worker without a broker still has lanes — the same
        # reason the sinks above are class-level defaults.
        self._lanes = EntityLanes(entity_concurrency)

    async def start(self) -> None:
        """Run the worker under supervision until :meth:`stop` is called.

        Reporting a death and healing from it are different properties, and
        this worker only had the first (#1930): ``app/main.py`` attaches a
        done-callback and registers :attr:`attached` as a readiness probe, so
        a consume loop torn out by a broker fault logged
        ``auto_triage_worker.died`` — once — and nothing ever started it
        again. A broker that was down for eighteen seconds at boot cost six
        days of untriaged alerts on the reporting deployment, because
        aiokafka's own reconnect only applies *after* a successful
        bootstrap, and the single ``consumer.start()`` was the bootstrap.

        Supervision closes that: a transient Kafka failure is retried with
        capped exponential backoff, readiness recovers on its own when
        consumption resumes, and a failure no retry can clear stops the loop
        with the operator action on the final log line. The consume path
        itself is unchanged. Same design as
        ``services/fusion/app/workers/consumer.py``.
        """
        backoff = SUPERVISOR_INITIAL_BACKOFF_SECONDS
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
                        "auto_triage_worker.failed_permanently",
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
                # got as far as consuming means the broker was reachable, so
                # a later fault starts its own clock.
                now = time.monotonic()
                if self._attach_count > attached_before:
                    failing_since = None
                if failing_since is None:
                    failing_since = now
                failing_for = now - failing_since

                if failing_for >= SUPERVISOR_STUCK_AFTER_SECONDS:
                    logger.error(
                        "auto_triage_worker.not_resolving",
                        error=str(exc),
                        error_type=type(exc).__name__,
                        failing_for_seconds=round(failing_for, 1),
                        backoff_seconds=backoff,
                        operator_action=(
                            "check that KAFKA_BOOTSTRAP_SERVERS names a broker this "
                            "container can resolve and reach, and that the topic exists"
                        ),
                        detail="still retrying, but this has outlived any transient explanation",
                        exc_info=True,
                    )
                else:
                    logger.warning(
                        "auto_triage_worker.crashed_retrying",
                        error=str(exc),
                        error_type=type(exc).__name__,
                        failing_for_seconds=round(failing_for, 1),
                        backoff_seconds=backoff,
                    )

                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                    return  # stop() was requested during the backoff
                except TimeoutError:
                    pass
                backoff = min(backoff * 2, SUPERVISOR_MAX_BACKOFF_SECONDS)

    async def _attempt_start(self) -> None:
        """One bootstrap/consume/teardown cycle. Raises if it cannot start.

        The ``finally`` covers the bootstrap as well as the consume loop: a
        raise out of ``consumer.start()`` is the commonest retry there is —
        it is what "the broker is not up yet" looks like — and the next
        attempt reassigns ``self._consumer``, so anything this attempt built
        and did not close would be unreachable and never closed.
        """
        if AIOKafkaConsumer is None:
            raise RuntimeError("aiokafka is not installed; the triage worker cannot consume")
        self._consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._bootstrap,
            group_id=self._group_id,
            auto_offset_reset="latest",
            # At-least-once: commit only after an alert is triaged, so a crash
            # mid-triage re-delivers the alert instead of dropping it.
            enable_auto_commit=False,
            value_deserializer=lambda m: json.loads(m.decode("utf-8")),
            **kafka_client_kwargs(),
        )
        _commit_task: asyncio.Task | None = None
        try:
            await self._consumer.start()
            self._running = True
            self._attached = True
            self._attach_count += 1
            logger.info(
                "auto_triage_worker.started",
                topic=self._topic,
                group=self._group_id,
                entity_concurrency=self._lanes.limit,
            )
            # (partition, offset) per in-flight lane task; the highest offset
            # seen per partition; the watermark committed per partition.
            _inflight: set[tuple[int, int]] = set()
            _highest: dict[int, int] = {}
            _committed: dict[int, int] = {}

            async def _commit_watermarks() -> None:
                # Commits run on a timer, NOT on message arrival. The previous
                # shape evaluated the window only when a new message arrived,
                # so a topic that went quiet after a burst never committed the
                # work that had finished (observed in the field: 104 triages
                # completed, nothing committed, the offset frozen until the
                # next message arrived). An offset becomes committable only
                # once every lower offset in this assignment completed — a
                # bare commit() commits the fetch position instead, ahead of
                # in-flight work, and a restart then loses alerts that were
                # never triaged.
                while True:
                    await asyncio.sleep(_COMMIT_WINDOW_SECONDS)
                    offsets: dict = {}
                    parts = set(_highest) | {p for (p, _) in _inflight}
                    for part in parts:
                        pend = [o for (pp, o) in _inflight if pp == part]
                        wm = min(pend) if pend else _highest[part] + 1
                        if wm > _committed.get(part, -1):
                            _committed[part] = wm
                            offsets[TopicPartition(self._topic, part)] = OffsetAndMetadata(wm, "")
                    if not offsets:
                        continue
                    consumer = self._consumer
                    if consumer is None:  # stop() tore the client down mid-window
                        return
                    try:
                        await consumer.commit(offsets)
                    except Exception as commit_exc:  # noqa: BLE001 — reprocess on restart
                        logger.warning("auto_triage_worker.commit_failed", error=str(commit_exc))

            _commit_task = asyncio.create_task(_commit_watermarks())
            async for msg in self._consumer:
                if not self._running:
                    break
                # Commit ONLY after a durable outcome (verdict + ledger written)
                # or after the poison alert is dead-lettered — so a crash between
                # inference and persistence replays the alert instead of losing
                # it, and offsets advance only on durable completion (issue #571).
                #
                # ``_process_with_retry`` catches and dead-letters rather than
                # raising, which is the reason this loop survives a poison
                # alert. The guard is here as well because that is a property
                # of another method: the loop must not depend on a callee
                # staying total, which is exactly how the ueba consumer came
                # to have no ``except`` on its only handler.
                # Parity 6.9. Triage is an LLM call, so this stage spends
                # almost all of its time waiting; it used to wait one alert
                # at a time. Alerts about *different* entities now run
                # concurrently up to a bound, and alerts about one entity
                # still run in arrival order — they are the ones most
                # likely to be one incident, and triage reads institutional
                # memory that earlier triages of the same entity wrote, so
                # racing them turns a deterministic verdict into a coin
                # toss.
                payload = msg.value if isinstance(msg.value, dict) else {}
                partition = getattr(msg, "partition", None)
                offset = getattr(msg, "offset", None)

                async def _handle(value=msg.value, partition=partition, offset=offset) -> None:
                    try:
                        await self._process_with_retry(value)
                    except Exception as exc:  # noqa: BLE001 — one alert must not end the subscription
                        _METRICS["errors"] += 1
                        logger.error(
                            "auto_triage_worker.handler_escaped",
                            error=str(exc),
                            error_type=type(exc).__name__,
                            partition=partition,
                            offset=offset,
                            exc_info=True,
                        )

                if offset is not None and partition is not None:
                    # Track in-flight offsets so the timer can commit the
                    # watermark; submit stays non-blocking so distinct
                    # entities actually overlap.
                    key = (partition, offset)
                    _inflight.add(key)
                    _highest[partition] = max(_highest.get(partition, offset), offset)

                    async def _handle_tracked(_key=key, _h=_handle) -> None:
                        try:
                            await _h()
                        finally:
                            _inflight.discard(_key)

                    await self._lanes.submit(entity_of(payload), _handle_tracked)
                else:
                    await self._lanes.submit(entity_of(payload), _handle)
        finally:
            if _commit_task is not None:
                _commit_task.cancel()
            # Cleared before the teardown await, which can itself raise on a
            # broker that has gone away — and suppressed, because a teardown
            # raise inside this finally would replace the exception the
            # supervisor needs to classify (#1930).
            self._attached = False
            with contextlib.suppress(Exception):
                await self._consumer.stop()

    async def _process_with_retry(self, message: Any) -> bool:
        """Triage one alert with bounded retries; dead-letter on exhaustion.

        Returns True on durable success, False if the message was dead-lettered.
        Either way the caller commits (a poison alert must not wedge the loop).
        """
        last_error: str = ""
        stage = "triage"
        for attempt in range(1, self._max_attempts + 1):
            try:
                await self.triage(message)
                return True
            except ledger_module.LedgerPersistError as exc:
                stage = "persist"
                last_error = str(exc)
                _METRICS["persist_retries"] += 1
                logger.warning("auto_triage_worker.persist_retry", attempt=attempt, error=last_error)
            except Exception as exc:  # noqa: BLE001 — retry, then dead-letter
                stage = "triage"
                last_error = str(exc)
                if _is_terminal_request_error(exc):
                    logger.error(
                        "auto_triage_worker.triage_terminal_reject",
                        attempt=attempt,
                        error_type=type(exc).__name__,
                        error=last_error[:500],
                    )
                    _METRICS["errors"] += 1
                    await self._send_to_dlq(message, attempts=attempt, stage="triage-terminal", error=last_error)
                    return False
                logger.warning("auto_triage_worker.triage_retry", attempt=attempt, error=last_error)
            if attempt < self._max_attempts:
                await asyncio.sleep(self._retry_backoff(attempt))
        _METRICS["errors"] += 1
        await self._send_to_dlq(message, attempts=self._max_attempts, stage=stage, error=last_error)
        return False

    def _retry_backoff(self, attempt: int) -> float:
        return _RETRY_BACKOFF_S * attempt

    async def _ensure_producer(self) -> Any | None:
        if self._producer is not None:
            return self._producer
        try:
            if AIOKafkaProducer is None:
                raise RuntimeError("aiokafka is not installed; the DLQ producer cannot start")
            self._producer = AIOKafkaProducer(
                bootstrap_servers=self._bootstrap,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                **kafka_client_kwargs(),
            )
            await self._producer.start()
            return self._producer
        except Exception as exc:  # noqa: BLE001 — DLQ is best-effort
            logger.error("auto_triage_worker.dlq_producer_failed", error=str(exc))
            self._producer = None
            return None

    async def _send_to_dlq(self, message: Any, *, attempts: int, stage: str, error: str) -> None:
        """Publish a poison alert to the DLQ with alert id, attempts, and stage."""
        alert_id = ""
        if isinstance(message, dict):
            alert = message.get("alert") if isinstance(message.get("alert"), dict) else {}
            alert_id = str(message.get("alert_row_id") or message.get("id") or alert.get("id") or "")
        record = {
            "alert_id": alert_id,
            "attempts": attempts,
            "failure_stage": stage,
            "error": (error or "")[:2000],
            "dead_lettered_at": datetime.now(UTC).isoformat(),
            "original": message if isinstance(message, dict) else {"raw": str(message)[:2000]},
        }
        producer = await self._ensure_producer()
        if producer is None:
            logger.error("auto_triage_worker.dlq_unavailable", alert_id=alert_id, stage=stage)
            return
        try:
            await producer.send(self._dlq_topic, value=record)
            _METRICS["dead_lettered"] += 1
            logger.error("auto_triage_worker.dead_lettered", alert_id=alert_id, stage=stage, attempts=attempts)
        except Exception as exc:  # noqa: BLE001 — never wedge the loop on a DLQ failure
            logger.error("auto_triage_worker.dlq_send_failed", alert_id=alert_id, error=str(exc))

    @property
    def topic(self) -> str:
        """The topic this worker subscribes to (names its readiness probe)."""
        return self._topic

    @property
    def attached(self) -> bool:
        """Whether the consume loop is currently iterating the subscription."""
        return self._attached

    async def broker_reachable(self) -> bool:
        """Ask the broker, instead of asking the loop whether it is still looping.

        :attr:`attached` answers "am I consuming"; this answers "can I reach
        the broker". They are different facts and only the second can describe
        an outage. Under aiokafka the reconnect lives inside ``__anext__``, so
        a stopped broker never ends the ``async for`` and the flag never
        clears: a live pass measured this service answering **200** with
        ``{"status": "ready"}`` at 35 s and again at 105 s into a Kafka outage
        while its own log carried ``KafkaConnectionError: Connection at
        kafka:29092 closed``, and fusion, ingest and realtime all answered 503
        with a reason in the same window.

        This service hosts ``FusedAlertTriageWorker``, so a replica reporting
        ready while nothing can reach it is the worst case available: a load
        balancer has no reason to route away from it and no fused alert gets
        triaged.

        Copied from ``FusionWorker.broker_reachable`` deliberately, down to
        the metadata call — two services answering the same question two ways
        makes a fleet-wide readiness answer unreadable.
        ``fetch_all_metadata`` (which ``topics()`` drives) builds its own
        ``ClusterMetadata``, so a probe cancelled by the caller's deadline
        cannot corrupt the client's shared view of the cluster. The caller
        (``app/_health.py``) bounds this at 1.5 s and treats a raise as "not
        reachable", which is the honest reading: if asking whether the broker
        is there is itself unanswerable, the answer is not yes.
        """
        consumer = self._consumer
        if consumer is None:
            return False
        await consumer.topics()
        return True

    async def stop(self) -> None:
        # First, so supervision's backoff sleep wakes immediately and a retry
        # loop in flight returns instead of rebuilding a client (#1930).
        self._stop_event.set()
        self._running = False
        self._attached = False
        if self._consumer is not None:
            with contextlib.suppress(Exception):
                await self._consumer.stop()
            self._consumer = None
        if self._producer is not None:
            with contextlib.suppress(Exception):
                await self._producer.stop()
            self._producer = None
        logger.info("auto_triage_worker.stopped", metrics=dict(_METRICS))

    async def triage(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Auto-triage one fused alert. Read-only (copilot): never dispatches a
        response. Returns a verdict summary dict, or None if unprocessable."""
        # Reflex observability: named stage spans plus the queue delay, so
        # "triage is slow" splits into the queue, the context fetch, the
        # model, the verification gates and the persistence that actually
        # spent the time. Reported on the summary and the completion log
        # line, joined to the outcome by the run id that already exists.
        timer = StageTimer()
        queued_ms = queue_delay_ms(message)
        # Fusion publishes duplicates so downstream consumers can count them;
        # it is not asking for a second verdict. The original carries the
        # verdict and, if it escalated, the investigation, under the same
        # deterministic run id. Re-triaging every repeat spent a full
        # investigation budget per copy and queued real alerts behind them.
        # Only a duplicate that names its original is skipped: without the
        # back-reference nothing ties this alert to a verdict.
        if isinstance(message, dict) and str(message.get("fusion_decision") or "").lower() == "duplicate" and message.get("duplicate_of"):
            _METRICS["fusion_duplicates_skipped"] += 1
            logger.debug(
                "auto_triage_worker.fusion_duplicate_skipped",
                alert_id=str(message.get("id") or ""),
                duplicate_of=str(message.get("duplicate_of")),
            )
            return {
                "incident_id": str(message.get("incident_id") or message.get("id") or ""),
                "duplicate_of": str(message.get("duplicate_of")),
                "suppressed": True,
                "cost": _cost_payload(CostSummary(), 0),
                "response_dispatched": False,
                "queue_delay_ms": queued_ms,
                "stage_timings_ms": timer.as_millis(),
            }
        # Phase B4 — apply business-context rules on the post-fusion alert BEFORE
        # any triage work. A suppress rule drops the alert (no triage spend); a
        # severity/route/tag rule mutates the alert the agent reasons over.
        bc_matched: list[str] = []
        if self._business_context is not None and isinstance(message, dict) and isinstance(message.get("alert"), dict):
            # Per tenant, not one global rule set. The console writes
            # business-context rules per tenant and this worker only ever read
            # a YAML file whose path nothing sets, so authored rules applied to
            # no triage decision.
            with timer.measure("business_context"):
                bc = await self._business_context.apply_for_tenant(
                    message.get("tenant_id") or message["alert"].get("tenant_id"),
                    message["alert"],
                )
            bc_matched = bc.matched_rule_ids
            if bc.suppressed:
                _METRICS["bc_suppressed"] += 1
                logger.info("auto_triage_worker.bc_suppressed", matched=bc_matched)
                return {
                    "incident_id": str(message.get("incident_id") or message.get("id") or ""),
                    "suppressed": True,
                    "cost": _cost_payload(CostSummary(), 0),
                    "business_context_rules": bc_matched,
                    "response_dispatched": False,
                    "queue_delay_ms": queued_ms,
                    "stage_timings_ms": timer.as_millis(),
                }
            if bc.changed:
                _METRICS["bc_mutated"] += 1
                message = {**message, "alert": bc.alert}

        state = build_state(message)
        if state is None:
            logger.warning("auto_triage_worker.unprocessable", keys=sorted(message.keys()) if isinstance(message, dict) else None)
            return None
        retriage = message.get("_retriage") if isinstance(message, dict) else None
        if not isinstance(retriage, dict):
            retriage = None
        if retriage is not None:
            # Its own deterministic identity: without it the run collides
            # with the first triage on (run_id, seq) and writes nothing while
            # reporting success. The marker on raw_alert is what the ledger
            # counts to enforce the per-alert ceiling.
            state.run_id = uuid.UUID(str(retriage["run_id"]))
            state.raw_alert = {
                **(state.raw_alert or {}),
                "retriage": {k: retriage.get(k) for k in ("trigger", "trigger_fingerprint", "evidence", "generation")},
            }
            if retriage.get("context"):
                state.alert_summary = f"{state.alert_summary} — Correlated evidence: {retriage['context']}"[:2000]

        if bc_matched:
            # Carried on the state so (a) the prompt can say a tenant rule
            # mutated what the model is reasoning over — a silent set_severity
            # is a provenance hole — and (b) the ledger persists which rules
            # fired, which until now travelled only in logs and in-process
            # counters, invisible to the analyst reading the verdict.
            state.business_context = {
                "matched_rule_ids": list(bc_matched),
                "severity_before": bc.severity_before,
                "severity_after": bc.severity_after,
            }

        # Phase 4.3 — the tenant's standing questions, answered from the
        # evidence already collected. Deterministic: the model is never asked
        # anything here, and the free-text label decides nothing. After the
        # business-context block above, because a rule may have changed the
        # alert the questions are asked of.
        # Expected activity (#2558): computed before the prompt, without the
        # model, and recorded once with the verdict. A store that cannot read
        # its table answers ``LookupFailed``, which the assessment names
        # rather than treating as "nothing configured".
        with timer.measure("expected_activity"):
            try:
                duties = await self._expected_activity.for_tenant(str(state.tenant_id) if state.tenant_id else None)
                assessment = expected_activity_module.assess(state.raw_alert or {}, duties)
                state.expected_activity = {
                    "snapshot": assessment.to_snapshot(),
                    "block": assessment.render_for_prompt(nonce=uuid.uuid4().hex),
                }
            except Exception as exc:  # noqa: BLE001 - never break triage
                logger.warning("expected_activity.assess_failed", error=str(exc))

        with timer.measure("triage_questions"):
            answers, skipped = await self._answer_triage_questions(state)
        if answers or skipped:
            block = triage_questions_module.render_for_prompt(answers, skipped)
            if block:
                state.triage_questions = {
                    "block": block,
                    "answered": sum(1 for a in answers if not a.unanswerable),
                    # Counted separately because "we looked and the answer is
                    # no" and "we had no evidence" are different facts, and an
                    # operator deciding whether their questions are earning
                    # their keep needs the second number.
                    "unanswerable": sum(1 for a in answers if a.unanswerable),
                    "skipped": list(skipped),
                }

        governor = get_governor()
        fingerprint = governor.evidence_fingerprint(str(state.tenant_id), state.raw_alert)

        # Phase 2.1 — which sink this alert's writes go to is a per-alert
        # question, because shadow mode is per tenant *and* per alert class.
        # The constructor sinks stay untouched: `writer` is the tenant's live
        # sink or a shadow wrapper around it, chosen here and passed down
        # explicitly rather than swapped onto `self`, which would leak across
        # concurrently triaged alerts.
        writer = await self._sink_for(state, fingerprint)

        # Wave 1 — forward auto-suppression: if this signature has a trusted
        # prior benign/FP outcome, auto-resolve the repeat WITHOUT re-triage
        # (this is what makes alert volume actually shrink over time). Gated on
        # trust (human prior, or corroborated high-confidence AI prior).
        # A re-triage exists because new evidence arrived: a prior verdict for
        # the same signature is exactly what it must not be answered from.
        if _memory_suppression_enabled() and retriage is None:
            with timer.measure("memory_suppression"):
                suppressed = await self._maybe_suppress_from_memory(state, fingerprint, bc_matched, writer=writer)
            if suppressed is not None:
                suppressed["queue_delay_ms"] = queued_ms
                suppressed["stage_timings_ms"] = timer.as_millis()
                suppressed["decision_contract"] = decision_contract(
                    state,
                    verdict=suppressed.get("verdict"),
                    confidence=float(suppressed.get("confidence") or 0.0),
                    tier="memory",
                    auto_closed=False,
                    suppressed_by_memory=True,
                )
                return suppressed

        decision = governor.check(str(state.tenant_id), fingerprint)

        tier: str
        verdict: str | None
        # None, not 0.0: a cached or deterministic verdict placed no LLM call,
        # and "no call was made" is a different fact from "the call was free".
        cost: CostSummary = CostSummary()
        tokens = 0
        # `writer.uses_dedup_cache` because a replay must not be graded on a
        # verdict production already produced: that measures the cache rather
        # than the agent, and the figure describes something that already
        # happened.
        if retriage is None and decision.decision is Decision.DEDUPLICATED and decision.cached_verdict and writer.uses_dedup_cache:
            _METRICS["deduplicated"] += 1
            verdict = normalize_disposition(decision.cached_verdict.get("verdict"), default=NEEDS_REVIEW)
            confidence = max(0.0, min(1.0, float(decision.cached_verdict.get("confidence") or 0.0)))
            # Persistence and source writeback read the state, not these locals.
            # A cached verdict never carries authorization to close this alert.
            state.verdict = verdict
            state.confidence = confidence
            state.status = AgentStatus.RUNNING
            state.confidence_basis = [
                f"Cached prior assessment: {verdict}; confidence={confidence:.2f}. "
                "The evidence fingerprint matched a previous assessment; no new model call was made. "
                "This is not evidence of remediation or authorization to close the alert."
            ]
            tier = "cached"
        else:
            cfg = await self._resolve_tenant_llm(state.tenant_id)
            use_llm = decision.use_llm and not is_deterministic_mode() and cfg is not None
            if use_llm:
                # Evidence preparation, timed as one stage: five context
                # reads whose combined latency sits between the queue and
                # the model and was previously indistinguishable from both.
                with timer.measure("context_fetch"):
                    # What analysts have repeatedly taught this tenant's platform,
                    # read once here rather than inside the agent so the round trip
                    # is on the worker's timeline and is skipped entirely when no
                    # LLM call is going to happen. Never raises; an empty list just
                    # means the prompt is what it was before.
                    state.organisation_memory = await self._reader.fetch_statements(str(state.tenant_id))
                    # Phase 6.1: the tenant's own skill for this shape of alert.
                    # Read through the same port for the same reason: it is durable
                    # state a verdict depends on, so the replay freeze has to be
                    # able to reach it. Selection is per alert and cheap; the fetch
                    # behind it is cached.
                    await self._attach_tenant_skill(state)
                    # Phase 6.3: the tenant's own runbooks for this shape of alert.
                    # Same port again, and for a source the freeze holds still by
                    # a server-side cutoff rather than by capture, which is why
                    # the worker passes a query and never a point in time.
                    await self._attach_runbooks(state)
                    # Phase 6.3: what this tenant's analysts decided the last few
                    # times, and who is behind the account. Both are cutoff-frozen
                    # sources like runbooks, so neither takes a point in time from
                    # here.
                    await self._attach_recent_dispositions(state)
                    await self._attach_identity_context(state)
                    # Depth-2 8.1: and what a CNAPP already knows is wrong
                    # with the resource. Same cutoff-frozen shape as the two
                    # above, so it takes no point in time from here either.
                    await self._attach_cloud_posture(state)
                    await self._attach_precedent(state, fingerprint)
                    await self._attach_vendor_evidence(state)
                    # Depth 2 wave 2, 1.1. Unlike the three above, this one
                    # *does* take a point in time, and it is the alert's own:
                    # the posture store is versioned precisely so "what could
                    # this identity do when it acted" is answerable, and
                    # passing no time would silently ask the other question.
                    await self._attach_privilege_context(state)
            # Bind a CostTracker so every LLM call on this path records its
            # token/cost (safe_ainvoke -> record_llm_call) — previously the
            # highest-volume LLM spend was recorded as $0 and invisible.
            async with CostTracker(
                run_id=str(state.run_id),
                tenant_id=str(state.tenant_id),
                persist=writer.persists_cost,
            ) as tracker:
                if use_llm and cfg is not None:
                    # Route the LLM call through the tenant's BYOK key/model so
                    # auto-triage actually honours per-tenant credentials.
                    #
                    # Only the fields the *tenant* set are overrides. The
                    # resolver also carries an env baseline, and passing that
                    # through here replaced the `triage` role's gateway alias
                    # with whatever `OPENAI_MODEL` held — `gpt-4-turbo-preview`
                    # in the shipped .env.example, which the gateway 400s. An
                    # env default is not a per-tenant override.
                    # A tenant-selected endpoint must keep the resolver's paired
                    # key, including an intentionally unauthenticated route. A
                    # non-secret placeholder keeps the SDK from substituting
                    # OPENAI_API_KEY. With no tenant endpoint/key override, let
                    # the factory resolve credentials for its task-role route.
                    with (
                        timer.measure("decide"),
                        llm_override(
                            api_key=(cfg.api_key or "aisoc-no-auth")
                            if getattr(cfg, "base_url_from_tenant", False) or getattr(cfg, "api_key_from_tenant", False)
                            else None,
                            base_url=cfg.base_url if getattr(cfg, "base_url_from_tenant", False) else None,
                            model=cfg.model if getattr(cfg, "model_from_tenant", False) else None,
                            daybreak_blue=getattr(cfg, "daybreak_blue", False),
                            data_region=getattr(cfg, "data_region", None) if getattr(cfg, "base_url_from_tenant", False) else None,
                        ),
                    ):
                        state, tier = await self._llm_triage(state)
                        if tier == "llm":
                            with timer.measure("specialist"):
                                state = await self._consult_specialist(state)
                else:
                    with timer.measure("decide"):
                        state = await run_triage(state)
                    tier = "deterministic"
                    _METRICS["deterministic"] += 1
                cost = CostSummary.from_tracker(tracker)
                tokens = tracker.total_tokens
                # From the call that answered, not from the pin. The shadow
                # writer stamps a decision with `state.model_used`, and the
                # field did not exist, so every shadow decision recorded a
                # null model and per-model agreement was empty on every
                # deployment. `resolved_models` is what the tracker observed,
                # so the deterministic path correctly leaves this `None`.
                if cost.resolved_models:
                    state.model_used = ", ".join(sorted({str(m) for m in cost.resolved_models}))

            # Parity 5.1. `find_matching()` had no production caller, so no
            # playbook ever ran from an alert. Three switches must agree
            # before one acts (deployment, tenant, playbook) and anything
            # short of all three runs in **preview**, with its plan and
            # simulated steps attached to the alert.
            #
            # After triage, because a playbook's conditions read the
            # verdict and the confidence, and before them it would be
            # matching on an alert nobody has assessed.
            try:
                # `writer.fires_playbooks` because this was unconditional, so a
                # replay of last month's alerts would have fired this month's
                # playbooks -- real notifications, real tickets -- against rows a
                # grader was only meant to score.
                with timer.measure("playbooks"):
                    playbook_outcome = (
                        await alert_trigger.run_for_alert(state)
                        if writer.fires_playbooks
                        else alert_trigger.TriggerOutcome(skipped_reason="replay: playbooks are not fired")
                    )
                if playbook_outcome.matched:
                    state.add_finding(
                        f"Playbooks matched: {', '.join(playbook_outcome.matched)}"
                        + (f" ({len(playbook_outcome.executed)} ran, {len(playbook_outcome.previewed)} previewed)")
                    )
            except Exception as exc:  # noqa: BLE001
                # A playbook failure must not lose the triage result it was
                # attached to.
                logger.warning("auto_triage_worker.playbook_trigger_failed", error=str(exc))

            verdict = state.verdict
            confidence = state.confidence
            # Never complete with a null/empty verdict (issue #571): if both the
            # LLM and deterministic paths somehow left it unset, fail safe to
            # needs_review so the alert is escalated to a human, not auto-closed.
            if not verdict:
                verdict = state.verdict = NEEDS_REVIEW
                if state.status is AgentStatus.COMPLETED:
                    state.status = AgentStatus.RUNNING
                _METRICS["needs_review_fallback"] += 1
                state.add_finding("Triage produced no verdict — defaulting to needs_review (escalated).")
            # Close the cost-governor loop: cache the verdict (so an alert flood
            # dedups instead of re-paying) and account the spend (so per-tenant
            # budgets + the circuit breaker actually fire). Best-effort.
            try:
                # The budget circuit breaker gets measured spend only. Fed the
                # old alias-priced guess it would eventually trip
                # AISOC_BUDGET_HARD_USD on a local deployment and degrade a
                # working install to deterministic-only over money nobody
                # spent. An unmeasured call contributes no dollars — it still
                # contributes tokens, which is the cap that can be enforced
                # honestly without a price.
                writer.cache_verdict(
                    governor,
                    str(state.tenant_id),
                    fingerprint,
                    {"verdict": verdict, "confidence": confidence},
                    usd=cost.measured_usd or 0.0,
                    tokens=tokens,
                )
            except Exception as exc:  # noqa: BLE001 — governance accounting is best-effort
                logger.debug("auto_triage_worker.governor_record_failed", error=str(exc))

        # Groundedness gate: does the verdict's reasoning cite indicators the
        # evidence actually contained? `score_groundedness` existed as an eval
        # axis with no caller in the service, so a confident verdict citing an
        # IP or hash that appeared nowhere in the alert was persisted, acted on
        # and auto-closed with no signal that it was invented.
        with timer.measure("verification"):
            verdict, confidence = self._apply_groundedness_gate(state, verdict, confidence)

        _METRICS["triaged"] += 1
        verdict_diff: retriage_module.VerdictDiff | None = None
        if retriage is not None:
            verdict_diff = retriage_module.VerdictDiff(
                previous_verdict=str(retriage.get("previous_verdict") or ""),
                previous_confidence=float(retriage.get("previous_confidence") or 0.0),
                new_verdict=str(verdict or NEEDS_REVIEW),
                new_confidence=float(confidence or 0.0),
                trigger_kind=str(retriage.get("trigger") or ""),
                trigger_fingerprint=str(retriage.get("trigger_fingerprint") or ""),
                generation=int(retriage.get("generation") or 1),
            )
            # Recorded on the run, so "why did this verdict change" is
            # answerable from the ledger alone.
            state.findings.append(verdict_diff.summary())
            state.raw_alert["retriage"]["verdict_diff"] = verdict_diff.as_payload()
            _METRICS["retriaged"] += 1
        with timer.measure("persist"):
            await self._record(state, tier=tier, verdict=verdict, confidence=confidence, tokens=tokens, cost=cost, writer=writer)

        # Wave 1 — write the durable outcome back as a per-signature prior so
        # autonomous closures compound (a later identical alert can suppress).
        if _memory_writeback_enabled() and verdict:
            with contextlib.suppress(Exception):
                await writer.record_outcome(
                    str(state.tenant_id),
                    fingerprint,
                    disposition=str(verdict),
                    confidence=float(confidence or 0.0),
                    author=AI,
                    alert_id=(state.raw_alert or {}).get("id"),
                    # The guard already ran over this alert's runbook
                    # retrieval; carrying its verdict onto the prior is what
                    # stops a disposition derived from attacker-reachable
                    # text from auto-closing the next one.
                    injection_suspected=bool(getattr(state, "injection_suspected", False)),
                    alert=state.raw_alert,
                )
                _METRICS["outcome_written"] += 1

        # Issue #569: route escalations (anything NOT auto-closed — TP,
        # low-confidence, needs_review) through the full investigation graph.
        # High-confidence FP/BTP already terminated (status COMPLETED) and
        # skip enrichment. Best-effort: the verdict is already durable, so an
        # enrichment/investigation failure never fails the triage outcome.
        escalated = state.status is not AgentStatus.COMPLETED
        if escalated:
            # A cached verdict or a circuit-open decision permits review, not
            # a new paid graph. In particular a cached needs_review must not
            # re-enter the investigation on every occurrence of the alert.
            if decision.decision is Decision.ALLOW:
                with timer.measure("escalate"):
                    await self._maybe_escalate(state, writer=writer)
            else:
                logger.info(
                    "auto_triage_worker.escalation_governor_blocked",
                    run_id=str(state.run_id),
                    reason=decision.decision.value,
                )

        # Queue every action that needs sign-off so a human can actually give
        # it. Until v9.0 proposed actions were persisted as JSON and stopped
        # there, so "requires_approval" described an approval nobody could
        # grant — the responder app's queue had no producer at all.
        with timer.measure("approvals"):
            approvals = await self._raise_approvals(state, writer=writer)

        # Close the loop with the SIEM that raised this alert. Runs last and
        # fails soft: the verdict is already durable, and an unreachable
        # Splunk must not re-drive the retry path and dead-letter an alert
        # that was triaged correctly.
        with timer.measure("writeback"):
            source_writeback = await self._write_back_to_source(state, verdict, confidence, rationale=_rationale_of(state), writer=writer)

        shadow = isinstance(writer, ShadowModeTriageWriter)
        if isinstance(writer, ShadowModeTriageWriter) and writer.recorded:
            _METRICS["shadow_decisions_recorded"] += 1

        retriaged: list[dict[str, Any]] = []
        if retriage is None and not shadow:
            with timer.measure("retriage"):
                retriaged = await self._retriage_story(message)

        stage_timings = timer.as_millis()
        contract = decision_contract(
            state,
            verdict=verdict,
            confidence=float(confidence or 0.0),
            tier=tier,
            auto_closed=state.status is AgentStatus.COMPLETED,
            escalated=escalated,
        )
        logger.info(
            "auto_triage_worker.reflex_timings",
            run_id=str(state.run_id),
            alert_id=(state.raw_alert or {}).get("id"),
            tier=tier,
            disposition=contract["operational_disposition"],
            queue_delay_ms=queued_ms,
            **{f"stage_{name}_ms": value for name, value in stage_timings.items()},
        )

        return {
            # Phase 2.1. Stated on the summary rather than inferred from the
            # empty writeback and approval lists, because "shadow mode" and
            # "nothing needed doing" produce the same empty lists and lead an
            # operator to opposite conclusions.
            "shadow": shadow,
            "run_id": str(state.run_id),
            "incident_id": str(state.incident_id),
            "tenant_id": str(state.tenant_id),
            "verdict": verdict,
            "confidence": confidence,
            "tier": tier,
            "cost": _cost_payload(cost, tokens),
            "findings": list(state.findings),
            "confidence_basis": list(state.confidence_basis),
            "business_context_rules": bc_matched,
            # Copilot default: triage is read-only, response requires approval.
            "response_dispatched": False,
            "approvals_raised": approvals,
            # None when nothing was attempted. When present, `executed` is the
            # only field that means a vendor was actually written to — a dry
            # run reports the same shape with `executed: False`.
            "source_writeback": source_writeback,
            "proposed_actions": [{"action_type": a.action_type, "requires_approval": a.requires_approval} for a in state.proposed_actions],
            # Reflex observability: where the time went and what shape the
            # decision takes for a reviewer. `queue_delay_ms` is None when the
            # envelope carries no parseable `fused_at` — a replayed historical
            # finding legitimately has none, and inventing a delay would put a
            # plausible number on a measurement nobody took.
            "queue_delay_ms": queued_ms,
            "stage_timings_ms": stage_timings,
            "decision_contract": contract,
            # None on a first triage; the diff on a re-triage, so a reader
            # can tell "the new evidence moved the verdict" from "it did not".
            "verdict_diff": verdict_diff.as_payload() if verdict_diff is not None else None,
            # The story members this alert's arrival re-triaged, each with
            # its own outcome or the reason it was declined.
            "retriaged": retriaged,
        }

    async def _consult_specialist(self, state: InvestigationState) -> InvestigationState:
        """Ask the one specialist the alert's domain names, when triage is unsure.

        The phishing, identity, cloud and insider agents ran only on the
        analyst-requested ``/investigate`` path; autonomous triage never
        consulted them. Now an uncertain LLM verdict (needs review, or below
        :data:`_SPECIALIST_CONFIDENCE_FLOOR`) on an alert whose own fields or
        wording name a domain gets that one specialist, merged by the
        router's join. One extra model call, and only on alerts a human would
        otherwise pick up cold. The join never auto-closes: it leaves
        ``state.status`` as triage set it, so the closure gate still decides.
        """
        if not _specialist_enabled() or state.status is AgentStatus.COMPLETED:
            return state
        verdict = str(state.verdict or "").lower()
        if verdict not in {"", NEEDS_REVIEW, "suspicious", "unknown"} and float(state.confidence or 0.0) >= _SPECIALIST_CONFIDENCE_FLOOR:
            return state
        capabilities = router_module.matched_capabilities(state)
        if not capabilities:
            return state
        name = capabilities[0]
        status = state.status
        try:
            branch = await router_module._resolve_runner(name)(state.model_copy(deep=True))
        except Exception as exc:  # noqa: BLE001 — a specialist failure keeps the triage verdict
            logger.warning("auto_triage_worker.specialist_failed", capability=name, error=str(exc))
            state.findings.append(f"{name} specialist failed: {type(exc).__name__}")
            return state
        joined = router_module._join_states(state, [branch])
        joined.status = status
        joined.findings.append(
            f"consulted the {name} specialist: {branch.verdict or 'no verdict'} at {float(branch.confidence or 0.0):.2f}"
        )
        _METRICS["specialist_consulted"] += 1
        return joined

    async def _retriage_story(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        """Re-triage the open members of a story this alert just escalated.

        Fusion's chain grouper raises a story's severity above its highest
        member once the sequence spans three kill-chain stages, and records
        why. A member triaged as benign on its own may not be benign inside
        that story, which is the case ``retriage.py`` was written for and
        that nothing called. Best-effort: the alert that triggered this is
        already durable, so a failure here is logged and reported, never
        raised into the retry path.
        """
        if not _retriage_enabled() or not isinstance(message, dict):
            return []
        enrichments = message.get("enrichments") if isinstance(message.get("enrichments"), dict) else {}
        assignment = enrichments.get("attack_chain") if isinstance(enrichments, dict) else None
        trigger = retriage_module.chain_escalation_trigger(assignment if isinstance(assignment, dict) else None)
        if trigger is None or not isinstance(assignment, dict):
            return []
        member_ids = [str(i) for i in (assignment.get("prior_alert_ids") or []) if i]
        if not member_ids:
            return []
        tenant_ref = str(message.get("tenant_id") or (message.get("alert") or {}).get("tenant_id") or "")
        try:
            rows = await ledger_module.load_retriage_candidates(
                tenant_ref=tenant_ref, alert_ids=member_ids, limit=_RETRIAGE_MEMBERS_PER_STORY
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("auto_triage_worker.retriage_load_failed", error=str(exc))
            return []
        outcomes: list[dict[str, Any]] = []
        for row in rows:
            ok, reason = retriage_module.should_retriage(
                previous_verdict=str(row.get("disposition") or ""),
                generation=int(row.get("generation") or 1),
                trigger=trigger,
            )
            if not ok:
                outcomes.append({"alert_id": row["id"], "retriaged": False, "reason": reason})
                continue
            try:
                summary = await self.triage(retriage_message(row, trigger=trigger, assignment=assignment))
            except Exception as exc:  # noqa: BLE001 — one member must not stop the rest
                logger.warning("auto_triage_worker.retriage_failed", alert_id=row["id"], error=str(exc))
                outcomes.append({"alert_id": row["id"], "retriaged": False, "reason": f"failed: {exc}"})
                continue
            outcomes.append(
                {
                    "alert_id": row["id"],
                    "retriaged": summary is not None,
                    "reason": reason,
                    "verdict_diff": (summary or {}).get("verdict_diff"),
                }
            )
        if outcomes:
            logger.info("auto_triage_worker.story_retriage", chain_id=str(assignment.get("chain_id") or ""), outcomes=outcomes)
        return outcomes

    async def _answer_triage_questions(self, state: InvestigationState) -> tuple[list[triage_questions_module.QuestionAnswer], list[str]]:
        """Answer this tenant's standing questions from the collected evidence.

        Never raises. A question channel that cannot answer must not stop an
        alert being triaged: the cost of failing soft is an analyst missing an
        answer, and the cost of failing hard is an untriaged alert.

        The evidence bundle is the alert the agent is about to reason over,
        *after* business-context rules have had their turn — a question about
        a severity should see the severity triage will.
        """
        try:
            questions = await self._triage_questions.for_tenant(str(state.tenant_id) if state.tenant_id else None)
            if not questions:
                return [], []
            return triage_questions_module.answer_all(
                questions,
                state.raw_alert,
                alert_type=(state.raw_alert or {}).get("alert_type") or (state.raw_alert or {}).get("rule_id"),
            )
        except Exception as exc:  # noqa: BLE001 — never break triage
            logger.warning("triage_questions.answer_failed", error=str(exc))
            return [], []

    async def _sink_for(self, state: InvestigationState, fingerprint: str) -> TriageWriter:
        """The sink this alert's writes go to: the tenant's live one, or a shadow wrapper.

        Resolved per alert because shadow mode is per tenant *and* per alert
        class, and the class is not known until the alert is in hand. The
        wrapper delegates to whatever sink the worker was constructed with, so
        a replay passing its own sink keeps it and a production worker wraps
        the live one.

        A policy read that fails is treated as shadow by
        :class:`~app.workers.shadow_mode.LiveShadowModePolicy`, which is the
        conservative direction: the cost of being wrong is a few seconds of
        suppressed writeback, against acting on an alert a tenant asked us
        only to observe.
        """
        raw = state.raw_alert or {}
        alert_class = alert_class_of(raw)
        if not await self._shadow_policy.is_shadow(str(state.tenant_id), alert_class):
            return self._writer

        _METRICS["shadow_triaged"] += 1
        return ShadowModeTriageWriter(
            self._writer,
            ShadowDecision(
                tenant_ref=str(state.tenant_id),
                alert_class=alert_class,
                alert_id=raw.get("id"),
                external_id=_opt_text(raw.get("external_id")),
                rule_id=_opt_text(raw.get("rule_id")),
                source=_opt_text(raw.get("connector_type") or raw.get("source")),
                model=_opt_text(getattr(state, "model_used", None)),
                evidence_signature=fingerprint,
            ),
        )

    async def _write_back_to_source(
        self,
        state: InvestigationState,
        verdict: Any,
        confidence: float,
        *,
        rationale: str,
        writer: TriageWriter,
    ) -> dict[str, Any] | None:
        """Ask the API to project this verdict onto the source finding.

        The worker decides nothing about *what* may be written — that policy
        lives in the actions service, so it cannot drift between two copies.
        All that happens here is the call, and the metrics that let an
        operator see whether the loop is closing.
        """
        alert_id = str((state.raw_alert or {}).get("id") or "")
        if not alert_id or not verdict:
            return None
        try:
            report = await writer.write_back_disposition(
                tenant_id=str(state.tenant_id),
                alert_id=alert_id,
                disposition=str(verdict),
                confidence=float(confidence or 0.0),
                rationale=rationale,
            )
        except Exception as exc:  # noqa: BLE001 — a durable verdict outranks its writeback
            logger.warning("auto_triage_worker.source_writeback_failed", alert_id=alert_id, error=str(exc)[:300])
            return None
        if report is None:
            return None
        _METRICS["writeback_attempted"] += 1
        if report.get("executed"):
            _METRICS["writeback_executed"] += 1
        return report

    async def _raise_approvals(self, state: InvestigationState, *, writer: TriageWriter) -> list[str]:
        """Queue each approval-requiring proposed action; return the ids.

        Only actions the agent itself marked ``requires_approval`` are
        queued. The ones it did not are still not executed — the worker is
        copilot-default and dispatches nothing — so this does not widen what
        the agent can do. It makes the subset that was always meant to reach a
        human reach one.
        """
        if not _approvals_enabled():
            return []
        raised: list[str] = []
        for action in state.proposed_actions:
            if not action.requires_approval:
                continue
            risk = action.risk_level.value if hasattr(action.risk_level, "value") else str(action.risk_level)
            approval_id = await writer.raise_approval(
                tenant_ref=str(state.tenant_id),
                run_id=state.run_id,
                alert_id=(state.raw_alert or {}).get("id"),
                title=action.description[:200] or f"Approve {action.action_type}",
                summary=(action.rationale or action.description or "").strip()
                or f"The agent proposes {action.action_type} against {action.target}.",
                risk_level=risk,
                action={
                    "action_type": action.action_type,
                    "target": action.target,
                    "parameters": dict(action.parameters or {}),
                    "risk_level": risk,
                },
            )
            if approval_id is not None:
                raised.append(str(approval_id))
                _METRICS["approvals_raised"] += 1
        return raised

    async def _attach_tenant_skill(self, state: InvestigationState) -> None:
        """Resolve the tenant skill matching this alert and record it on the state.

        Best-effort in exactly one direction: a lookup that fails leaves the
        state without a skill and triage proceeds as it did before. The
        opposite failure, a skill that matched and was not recorded, is the one
        that matters, because the verdict would then carry guidance with no
        provenance. So the selection and the record happen together.
        """
        try:
            rows = await self._reader.fetch_skills(str(state.tenant_id))
        except Exception as exc:  # noqa: BLE001 - guidance is advisory, triage is not
            logger.warning("auto_triage_worker.skill_lookup_failed", error=str(exc)[:200])
            return
        if not rows:
            return

        raw = state.raw_alert or {}
        skill = select_skill(
            rows,
            summary=state.alert_summary or "",
            techniques=list(state.mitre_mappings or []),
            rule_id=str(raw.get("rule_id") or "") or None,
            source=str(raw.get("connector_type") or raw.get("source") or "") or None,
        )
        if skill is None:
            return

        state.tenant_skill = skill.as_provenance()
        guidance = skill.triage_guidance()
        if guidance:
            state.tenant_skill["triage_guidance"] = guidance
        _METRICS["tenant_skill_applied"] += 1

    async def _attach_runbooks(self, state: InvestigationState) -> None:
        """Retrieve the tenant's runbooks for this alert and record them on the state.

        Best-effort in one direction only, the same shape
        :meth:`_attach_tenant_skill` uses: a retrieval that fails leaves the
        state without runbooks and triage proceeds as it did before. The
        failure that matters is the other one, a chunk that reached the prompt
        with nothing recording which document it came from, so the retrieval
        and the citation record happen together.
        """
        query = knowledge_base.query_for(state.alert_summary or "", state.raw_alert)
        if not query:
            return
        try:
            retrieval = await self._reader.retrieve_runbooks(str(state.tenant_id), query=query)
        except Exception as exc:  # noqa: BLE001 - guidance is advisory, triage is not
            logger.warning("auto_triage_worker.runbook_lookup_failed", error=str(exc)[:200])
            return
        if not retrieval.runbooks and not retrieval.dropped_for_injection:
            return

        state.knowledge_base = retrieval.as_state()
        if retrieval.runbooks:
            _METRICS["runbooks_retrieved"] += len(retrieval.runbooks)
        if retrieval.dropped_for_injection:
            _METRICS["runbooks_refused_for_injection"] += retrieval.dropped_for_injection
            # Recorded on the state so it reaches the outcome prior. Without
            # this the flag threaded into `record_outcome` would read a field
            # nobody sets and the whole injection rule would be dead code
            # that looks like a control.
            state.injection_suspected = True

    async def _attach_recent_dispositions(self, state: InvestigationState) -> None:
        """Record what this tenant's analysts decided the last few times.

        Best-effort in one direction, like the two above: a lookup that fails
        leaves the state without decisions and triage proceeds as it did.
        """
        raw = state.raw_alert or {}
        rule_id = str(raw.get("rule_id") or "").strip()
        entities = dispositions_module.entities_for(raw)
        if not rule_id and not entities:
            return
        try:
            found = await self._reader.recent_dispositions(str(state.tenant_id), rule_id=rule_id, entities=entities)
        except Exception as exc:  # noqa: BLE001 - past decisions are advisory, triage is not
            logger.warning("auto_triage_worker.disposition_lookup_failed", error=str(exc)[:200])
            return
        if not found.decisions:
            return
        state.recent_dispositions = found.as_state()
        _METRICS["recent_dispositions_read"] += len(found.decisions)

    async def _attach_precedent(self, state: InvestigationState, signature: str) -> None:
        """Decisions this organisation made on alerts *like* this one (4.4a).

        Distinct from `_maybe_suppress_from_memory`, which has already run
        and matched on identity. This is similarity, it produces **context
        only**, and it closes nothing: a similar alert is not the same
        alert, and closing one on a neighbour's verdict is the false
        negative `canonical_evidence` calls "much worse" than a missed
        repeat.

        The exact-match prior is excluded, or it would appear as precedent
        for itself.
        """
        try:
            found = await precedent.find_similar(
                str(state.tenant_id),
                state.raw_alert,
                exclude_signature=signature,
            )
        except Exception as exc:  # noqa: BLE001 — precedent is advisory
            logger.debug("auto_triage_worker.precedent_failed", error=str(exc)[:200])
            return
        if not found:
            return
        state.precedent = [p.as_dict() for p in found]
        state.confidence_basis.extend(precedent.basis(found))
        _METRICS["precedent_cited"] += len(found)

    async def _attach_vendor_evidence(self, state: InvestigationState) -> None:
        """Ask the vendors that raised this alert what they know (Phase 4.5).

        Off unless `AISOC_TRIAGE_VENDOR_EVIDENCE` is set: this reaches the
        customer's vendor API on every fused alert, which is the condition
        the plan reserves for opt-in, and auto-triage is the hot path.

        In the context stage rather than inside `run_auto_triage` so it sits
        with the other context fetches and shares their failure posture —
        additive, never the verdict. A vendor that is down must cost the
        alert nothing, and the renderer says COULD NOT CHECK rather than
        letting an absent answer read as a clean one.
        """
        if not vendor_evidence.enabled():
            return
        try:
            state.vendor_evidence = await vendor_evidence.collect(
                state.raw_alert,
                tenant_id=str(state.tenant_id or ""),
            )
            _METRICS["vendor_reads_executed"] += len(state.vendor_evidence.executed_capabilities)
        except Exception as exc:  # noqa: BLE001 — context is additive
            logger.warning("auto_triage_worker.vendor_evidence_failed", error=str(exc)[:200])

    async def _attach_identity_context(self, state: InvestigationState) -> None:
        """Record who is behind the accounts this alert names, if anyone knows.

        A tenant with no directory connector gets nothing here and nothing in
        the prompt, which is the correct outcome: an empty block is silence,
        and a block saying the principal is unidentified is a claim.
        """
        accounts = identity_module.accounts_for(state.raw_alert)
        if not accounts:
            return
        try:
            found = await self._reader.fetch_identity_context(str(state.tenant_id), accounts=accounts)
        except Exception as exc:  # noqa: BLE001 - directory context is advisory, triage is not
            logger.warning("auto_triage_worker.identity_lookup_failed", error=str(exc)[:200])
            return
        if not found.identities:
            return
        state.identity_context = found.as_state()
        _METRICS["identity_context_read"] += len(found.identities)

    async def _attach_cloud_posture(self, state: InvestigationState) -> None:
        """Record what is already known to be wrong with this alert's resources.

        A tenant with no CNAPP connected gets nothing here and nothing in the
        prompt. That is the correct outcome and it is not the same as a clean
        estate: an empty block is silence, while a block saying the resource
        has no findings is a claim, and an exculpatory one.
        """
        resources = cloud_posture_module.resources_for(state.raw_alert)
        if not resources:
            return
        try:
            found = await self._reader.fetch_cloud_posture_context(str(state.tenant_id), resources=resources)
        except Exception as exc:  # noqa: BLE001 - posture context is advisory, triage is not
            logger.warning("auto_triage_worker.cloud_posture_lookup_failed", error=str(exc)[:200])
            return
        if not found.findings:
            return
        state.cloud_posture_context = found.as_state()
        _METRICS["cloud_posture_read"] += len(found.findings)

    @staticmethod
    def _event_time_of(state: InvestigationState) -> datetime | None:
        """The alert's own event time, or ``None`` to mean "do not guess".

        ``None`` propagates to a lookup at *now*, which is the honest
        fallback for an alert that carries no timestamp: the alternative is
        inventing one, and a fabricated point in time selects a posture
        version with the same confidence as a real one.
        """
        raw = state.raw_alert or {}
        for key in ("event_time", "timestamp", "first_seen", "@timestamp"):
            value = raw.get(key)
            if isinstance(value, datetime):
                return value if value.tzinfo else value.replace(tzinfo=UTC)
            if isinstance(value, str) and value.strip():
                try:
                    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
                except ValueError:
                    continue
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        return None

    async def _attach_privilege_context(self, state: InvestigationState) -> None:
        """What those accounts could do when they acted (depth 2 wave 2, 1.1).

        Separate from ``_attach_identity_context`` and not gated on it, which
        is the part worth stating: a cloud principal that no directory import
        knows about still has effective permissions, and making privilege
        conditional on a directory hit would lose exactly the service
        accounts and assumed roles the tag set is most useful for.

        The event's own timestamp is passed, never ``now()``: a role revoked
        after the event is still what explains the event.
        """
        accounts = identity_module.accounts_for(state.raw_alert)
        if not accounts:
            return
        try:
            found = await privilege_module.fetch_privilege_context(
                str(state.tenant_id),
                principals=accounts,
                at=self._event_time_of(state),
            )
        except Exception as exc:  # noqa: BLE001 - privilege context is advisory, triage is not
            logger.warning("auto_triage_worker.privilege_lookup_failed", error=str(exc)[:200])
            return
        if not found:
            return
        state.privilege_context = found.as_state()
        _METRICS["privilege_context_read"] += len(found.principals)

    async def _maybe_suppress_from_memory(
        self,
        state: InvestigationState,
        signature: str,
        bc_matched: list[str],
        *,
        writer: TriageWriter,
    ) -> dict[str, Any] | None:
        """Auto-resolve a repeat alert from a trusted prior outcome (Wave 1).

        Returns a summary dict (and short-circuits triage) when suppressed, else
        None. Best-effort: any lookup failure falls through to normal triage.

        Under a shadow sink this still runs and still reaches a verdict, and
        still resolves nothing: suppression is what production would have done
        with this alert, so it is exactly the decision worth measuring. The
        sink declines the outcome and suppression writes, and the shadow flag
        keeps the alert row open, so the analyst closes it themselves and the
        agreement is real.
        """
        try:
            prior = await self._reader.lookup_prior(str(state.tenant_id), signature)
        except Exception as exc:  # noqa: BLE001 — memory read is advisory
            logger.debug("auto_triage_worker.memory_lookup_failed", error=str(exc))
            return None
        refusal = suppression_refusal(prior)
        if refusal is not None:
            # Logged with the reason. "Suppression declined" alone makes a
            # control that has silently stopped working look identical to one
            # that is working, and these rules decline far more often now
            # than the old corroboration threshold did.
            logger.debug(
                "auto_triage_worker.suppression_declined",
                signature=signature,
                reason=refusal,
            )
            return None

        assert prior is not None  # narrowed by suppression_refusal
        disposition = normalize_disposition(prior.get("disposition"), default=NEEDS_REVIEW)
        confidence = float(prior.get("confidence", 0.9))
        count = int(prior.get("count", 1))
        author = str(prior.get("author", AI))

        state.verdict = disposition
        state.confidence = confidence
        state.status = AgentStatus.COMPLETED
        state.confidence_basis = [f"outcome_memory: prior {disposition} seen {count}x (author={author})"]
        state.add_finding(
            f"Auto-resolved from prior outcome memory: matches a prior {disposition} disposition "
            f"(seen {count}x, author={author}) — repeat suppressed without re-triage."
        )

        _METRICS["outcome_suppressed"] += 1
        _METRICS["triaged"] += 1
        await self._record(state, tier="memory", verdict=disposition, confidence=confidence, writer=writer)
        with contextlib.suppress(Exception):
            await writer.record_outcome(
                str(state.tenant_id),
                signature,
                disposition=disposition,
                confidence=confidence,
                author=author,
                alert_id=(state.raw_alert or {}).get("id"),
                alert=state.raw_alert,
            )
        with contextlib.suppress(Exception):
            await writer.record_suppression(
                tenant_ref=str(state.tenant_id),
                signature=signature,
                alert_id=(state.raw_alert or {}).get("id"),
                disposition=disposition,
                prior_author=author,
            )
        logger.info(
            "auto_triage_worker.memory_suppressed",
            run_id=str(state.run_id),
            disposition=disposition,
            prior_count=count,
            author=author,
        )
        return {
            "run_id": str(state.run_id),
            "incident_id": str(state.incident_id),
            "tenant_id": str(state.tenant_id),
            "verdict": disposition,
            "confidence": confidence,
            "tier": "memory",
            # No model call was placed, so every figure here is a zero that was
            # counted rather than a measurement that is missing.
            "cost": _cost_payload(CostSummary(), 0),
            "findings": list(state.findings),
            "confidence_basis": list(state.confidence_basis),
            "suppressed_by_memory": True,
            "business_context_rules": bc_matched,
            "response_dispatched": False,
            "proposed_actions": [],
        }

    async def _maybe_escalate(self, state: InvestigationState, *, writer: TriageWriter) -> None:
        """Run the full investigation graph for an escalated alert (issue #569).

        Shares the same graph runner as the manual investigations API. Every
        node is recorded to the ledger under the deterministic run_id, so a
        ledger replay is idempotent, but inference is not. Claim the run
        before doing any graph work. A failed or interrupted attempt remains
        for analyst review rather than automatically spending again.
        """
        # Two independent switches. The env flag is the operator's; the
        # writer's is the caller's, and a shadow run declines because every
        # graph node records itself to the ledger.
        if not _escalation_enabled() or not writer.escalation_allowed:
            return
        governor = get_governor()
        tenant_id = str(state.tenant_id)

        def budget_exhausted() -> bool:
            if not governor.state(tenant_id)["hard_breached"]:
                return False
            logger.info("auto_triage_worker.escalation_budget_exhausted", run_id=str(state.run_id))
            return True

        # Triage itself may have exhausted the tenant's rolling budget.
        if budget_exhausted():
            return
        claimed_at = await ledger_module.claim_auto_escalation(run_id=state.run_id, tenant_ref=tenant_id)
        if not claimed_at:
            logger.info("auto_triage_worker.escalation_not_claimed", run_id=str(state.run_id))
            return
        tracker = CostTracker(run_id=str(state.run_id), tenant_id=tenant_id, persist=writer.persists_cost)
        entered_graph = False
        try:
            # Other requests can exhaust the budget while we wait for the
            # ledger or fetch the same context as a manual investigation.
            if budget_exhausted():
                return
            state.context_bundle = await prefetch_context_bundle_dict(
                case_id=str(state.incident_id),
                tenant_id=tenant_id,
                alert_summary=state.alert_summary or "",
                raw_alert=state.raw_alert or {},
            )
            async with tracker:
                if budget_exhausted():
                    return
                budget = default_budget()
                entered_graph = True
                await run_escalation(state, budget=budget, seq_start=1)
            _METRICS["escalated"] += 1
        except Exception as exc:  # noqa: BLE001 — escalation is best-effort over a durable verdict
            logger.warning("auto_triage_worker.escalation_failed", run_id=str(state.run_id), error=str(exc))
        finally:
            # Never release an attempted graph: a failed/cancelled call can
            # incur real cost even if we did not receive a usage record.
            if not entered_graph:
                await ledger_module.release_unused_auto_escalation(run_id=state.run_id, tenant_ref=tenant_id, claimed_at=claimed_at)
            elif writer.persists_cost and tracker.calls_made:
                governor.record_spend(tenant_id, tracker.measured_cost_usd or 0.0, tracker.total_tokens)

    async def _resolve_tenant_llm(self, tenant_id: uuid.UUID) -> Any:
        """Resolve the tenant's LLM config, or None to force deterministic triage."""
        try:
            cfg = await resolve_llm_config(str(tenant_id))
        except Exception as exc:  # noqa: BLE001 — resolver failure => deterministic
            logger.debug("auto_triage_worker.llm_resolve_failed", error=str(exc))
            return None
        # The resolver's env baseline now resolves the bearer that pairs with
        # the route it chose, so a deployment doing exactly what the compose
        # file sets up — gateway URL and master key, provider key held by the
        # gateway — reports a usable key here instead of "none configured".
        return cfg if cfg.allowed else None

    async def _llm_triage(self, state: InvestigationState) -> tuple[InvestigationState, str]:
        try:
            state = await run_auto_triage(state)
            _METRICS["llm"] += 1
            return state, "llm"
        except Exception as exc:  # noqa: BLE001 — fall back to deterministic triage
            logger.warning("auto_triage_worker.llm_failed_fallback", error=str(exc))
            state = await run_triage(state)
            _METRICS["deterministic"] += 1
            return _hold_severe_for_review_after_llm_failure(state), "deterministic"

    def _apply_groundedness_gate(
        self,
        state: InvestigationState,
        verdict: Any,
        confidence: float,
    ) -> tuple[Any, float]:
        """Refuse to auto-close on reasoning the evidence does not support.

        `score_groundedness` measures what fraction of the concrete indicators
        an output asserts — IPs, hashes, CVEs, MITRE techniques, domains —
        actually appear in the evidence the agent was given. It shipped as an
        eval axis and had no caller in the service, so a confident verdict
        citing an IP that appeared nowhere in the alert was persisted, acted on
        and auto-closed with nothing recording that it was invented.

        Only auto-closing verdicts are gated. Demoting an escalation because
        its prose mentioned an extra indicator would add review load without
        reducing risk, and a verdict that already routes to a human is not
        making an unsupervised decision.
        """
        if not _groundedness_gate_enabled() or not verdict:
            return verdict, confidence
        if normalize_disposition(str(verdict), default=NEEDS_REVIEW) not in AUTO_CLOSEABLE_DISPOSITIONS:
            return verdict, confidence

        reasoning = " ".join(str(part) for part in [*(state.findings or []), *(state.confidence_basis or [])])
        if not reasoning.strip():
            return verdict, confidence

        try:
            evidence = json.dumps(state.raw_alert or {}, default=str)
            result = score_groundedness(reasoning, f"{evidence}\n{state.alert_summary or ''}")
        except Exception as exc:  # noqa: BLE001 — a scoring failure must not change the verdict
            logger.debug("auto_triage_worker.groundedness_failed", error=str(exc))
            return verdict, confidence

        state.groundedness = result.score
        if result.score >= _groundedness_floor():
            return verdict, confidence

        _METRICS["ungrounded_demoted"] += 1
        logger.warning(
            "auto_triage_worker.ungrounded_verdict_demoted",
            run_id=str(state.run_id),
            original_verdict=str(verdict),
            groundedness=result.score,
            hallucinated=result.hallucinated[:10],
        )
        state.add_finding(
            f"Verdict demoted to needs_review: only {result.score:.0%} of the indicators cited in "
            f"the reasoning appear in the evidence (unsupported: {', '.join(result.hallucinated[:5])})."
        )
        if state.status is AgentStatus.COMPLETED:
            state.status = AgentStatus.RUNNING
        state.verdict = NEEDS_REVIEW
        # Confidence describes the demoted verdict now, not the discarded one.
        return NEEDS_REVIEW, min(float(confidence or 0.0), result.score)

    async def _record(
        self,
        state: InvestigationState,
        *,
        tier: str,
        verdict: Any,
        confidence: float,
        tokens: int = 0,
        cost: CostSummary | None = None,
        writer: TriageWriter,
    ) -> None:
        """Durably persist the triage outcome (issue #571).

        Writes the verdict/confidence/rationale/recommendations to BOTH the
        ledger and the ``alerts`` row in one transaction. No DB configured =>
        no-op (returns without raising). A real DB error raises
        :class:`LedgerPersistError` so the caller retries / dead-letters — the
        Kafka offset is not committed until this succeeds.
        """
        rationale = _rationale_of(state)
        recommendations = [
            {
                "action_type": a.action_type,
                "description": a.description,
                "risk_level": a.risk_level.value if hasattr(a.risk_level, "value") else str(a.risk_level),
                "requires_approval": a.requires_approval,
                "target": a.target,
            }
            for a in state.proposed_actions
        ]
        await writer.persist_auto_triage(
            run_id=state.run_id,
            alert_id=(state.raw_alert or {}).get("id"),
            tenant_ref=str(state.tenant_id),
            alert_summary=state.alert_summary or "",
            raw_alert=state.raw_alert or {},
            tier=tier,
            verdict=str(verdict) if verdict else NEEDS_REVIEW,
            confidence=float(confidence or 0.0),
            rationale=rationale,
            findings=list(state.findings),
            proposed_actions=recommendations,
            business_context=state.business_context,
            business_impact=state.business_impact,
            expected_activity=(state.expected_activity or {}).get("snapshot"),
            # Phase 4.5. The reads that happened, as ledger rows, in the same
            # transaction as the verdict they informed. `None` when the
            # pre-fetch is off, which writes no rows and restores the
            # previous shape exactly.
            vendor_reads=(state.vendor_evidence.as_state()["reads"] if getattr(state, "vendor_evidence", None) is not None else None),
            auto_closed=state.status is AgentStatus.COMPLETED,
            iterations=state.iteration_count,
            tokens=tokens,
            cost_usd=(cost or CostSummary()).measured_usd,
            measured_call_count=(cost or CostSummary()).measured_calls,
            estimated_cost_usd=(cost or CostSummary()).estimated_usd,
            estimated_call_count=(cost or CostSummary()).estimated_calls,
            unpriced_call_count=(cost or CostSummary()).unpriced_calls,
            # Persisted so an ungrounded auto-closure is auditable after the
            # fact and aggregatable on /metrics/funnel, rather than surviving
            # only inside a findings string.
            groundedness=state.groundedness,
            ungrounded=(state.groundedness is not None and state.groundedness < _groundedness_floor()),
            # The prompt and response behind the verdict (issue #1276).
            # Empty on the deterministic path, which is the honest value
            # there — no model was asked, so there is nothing to replay.
            llm_exchanges=list(state.llm_exchanges),
        )

    @staticmethod
    def get_metrics() -> dict[str, int]:
        return dict(_METRICS)


def worker_enabled() -> bool:
    """Off unless a Kafka broker is configured and it's not explicitly disabled."""
    if os.getenv("AISOC_AGENT_KAFKA_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"}:
        return False
    return bool(os.getenv("KAFKA_BOOTSTRAP_SERVERS", "").strip())
