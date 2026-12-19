from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, Metric
from pydantic import BaseModel, Field

from app.models.alert import AnalystFeedback, FusedAlert, FusionDecision, RawAlert
from app.security.tenant_scope import (
    TenantPrincipal,
    require_console_or_service_auth,
    scoped_tenant_or_403,
)
from app.services.dlq_replay import MAX_REPLAY_MESSAGES, ReplayRefused, replay_from_offset
from app.workers.consumer import FusionWorker

#: The console reaches this service *directly* through a Next rewrite when
#: `FUSION_URL` is set, so these routes are internet-reachable and must
#: establish the tenant from the caller's credential rather than from a query
#: parameter. See app/security/tenant_scope.py.
ScopedPrincipal = Annotated[TenantPrincipal, Depends(require_console_or_service_auth)]

#: Roles that may write alert state through this service, mirroring the
#: holders of ``alerts:write`` in ``ROLE_PERMISSIONS``
#: (services/api/app/core/security.py). A mirror rather than an import for
#: the reason every vendored module here is: this service is built from its
#: own Docker context and cannot import the API's package.
#: ``tests/test_process_tenant_scope.py::test_the_role_mirror_matches_the_api``
#: parses that file and fails if the two drift — a second permission model
#: that can silently disagree with the first is what this repository refuses.
_MAY_WRITE_ALERTS: frozenset[str] = frozenset({"admin", "platform_admin", "tenant_admin", "soc_lead", "soc_analyst"})


def _require_role(
    principal: TenantPrincipal,
    allowed: frozenset[str],
    *,
    verb: str,
    permission: str,
) -> None:
    """Refuse a console caller whose role does not carry ``permission``.

    A **service** principal passes. It authenticated with a shared secret,
    declared its tenant on ``X-AiSOC-Tenant-ID`` and carries no human role,
    so there is no role to check — refusing it would break the agents
    service's own synchronous fusion calls while protecting nothing.

    Same shape as the agents service's playbook router (GHSA-8cpf-mchw-jpf2,
    F15): the vendored principal carries the ``role`` claim precisely so a
    service without the API's permission engine can still tell a viewer from
    an analyst.
    """
    if principal.delegated:
        return
    if principal.role in allowed:
        return
    raise HTTPException(
        status_code=403,
        detail=(f"{verb} requires '{permission}'. Your role ({principal.role or 'unknown'}) does not carry it."),
    )


router = APIRouter()

_worker_ref: FusionWorker | None = None


def set_worker(worker: FusionWorker) -> None:
    global _worker_ref
    _worker_ref = worker


@router.get("/health")
async def health():
    return {"status": "healthy", "service": "aisoc-fusion"}


@router.get("/metrics")
async def metrics():
    """Consumer counters, plus the two durability backlogs.

    ``LakeWriter.metrics()`` existed and nothing read it, so the archive
    backlog, the capacity pressure and the quarantined rows were computed on
    every call to a method with no caller. A gap nobody can see is the same
    as a gap nobody reported, which is the shape this service has shipped
    before.

    ``None`` in either section means "could not be read", never zero: an
    unreadable backlog rendered as an empty one is how a stuck relay and a
    stalled archive both look healthy.
    """
    if _worker_ref is None:
        return {"status": "worker not started"}
    body: dict = {"status": "ok", "metrics": _worker_ref.get_metrics()}

    lake = _worker_ref.lake
    body["lake"] = lake.metrics() | {"degraded": lake.archive_degraded} if lake is not None else None

    pending, oldest_seconds, by_tenant = await _worker_ref.pending_notifications()
    body["notifications"] = {"pending": pending, "oldest_seconds": oldest_seconds, "by_tenant": by_tenant}
    return body


#: Request metrics live for the life of the process, unlike the per-scrape
#: snapshot below, so they sit in a registry of their own that every scrape
#: renders alongside it. `app.main` instruments the app into this registry.
HTTP_REGISTRY = CollectorRegistry()


class _ScrapeSnapshot:
    """One scrape's worth of samples, collected before registration.

    Prometheus collectors are synchronous, and two of this service's sources
    (`consumer_lag`, `pending_notifications`) are async — so the route below
    awaits everything first and this object only renders what it was handed.
    A fresh instance per scrape also means an unreadable source simply has
    **no sample this scrape**: the honest-absence rule (`None` is "could not
    be read", never zero) survives the format change, because a gauge that
    lingered in a shared registry would keep reporting its last value
    through an outage.
    """

    def __init__(
        self,
        counters: dict[str, int],
        lag: int | None,
        pending: int | None,
        oldest_seconds: float | None,
        by_tenant: dict[str, int],
        lake: dict[str, int] | None,
        lake_degraded: bool | None,
    ) -> None:
        self._counters = counters
        self._lag = lag
        self._pending = pending
        self._oldest_seconds = oldest_seconds
        self._by_tenant = by_tenant
        self._lake = lake
        self._lake_degraded = lake_degraded

    def collect(self) -> Iterable[Metric]:
        for name, value in sorted(self._counters.items()):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            yield CounterMetricFamily(
                f"aisoc_fusion_consumer_{name}",
                f"Cumulative consumer count `{name}` since process start.",
                value=float(value),
            )
        if self._lag is not None:
            yield GaugeMetricFamily(
                "aisoc_fusion_consumer_lag",
                "Backlog across this replica's assigned partitions. Absent when unreadable.",
                value=float(self._lag),
            )
        if self._pending is not None:
            yield GaugeMetricFamily(
                "aisoc_fusion_notifications_pending",
                "Undelivered alert notifications in the journal. Absent when the journal cannot be read.",
                value=float(self._pending),
            )
        if self._oldest_seconds is not None:
            yield GaugeMetricFamily(
                "aisoc_fusion_notifications_oldest_seconds",
                "Age of the oldest undelivered notification.",
                value=float(self._oldest_seconds),
            )
        if self._by_tenant:
            per_tenant = GaugeMetricFamily(
                "aisoc_fusion_notifications_pending_by_tenant",
                "Undelivered notifications per tenant.",
                labels=["tenant_id"],
            )
            for tenant_id, count in sorted(self._by_tenant.items()):
                per_tenant.add_metric([str(tenant_id)], float(count))
            yield per_tenant
        if self._lake is not None:
            for name, value in sorted(self._lake.items()):
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    continue
                # Spool/backlog figures are levels, not cumulative counts.
                family = GaugeMetricFamily if name in ("buffered", "spool_rows", "spool_bytes", "quarantined_rows") else CounterMetricFamily
                yield family(
                    f"aisoc_fusion_lake_{name}",
                    f"Lake writer `{name}`.",
                    value=float(value),
                )
        if self._lake_degraded is not None:
            yield GaugeMetricFamily(
                "aisoc_fusion_lake_degraded",
                "1 when the archive leg is degraded, 0 when healthy.",
                value=1.0 if self._lake_degraded else 0.0,
            )


@router.get("/metrics/prometheus")
async def metrics_prometheus() -> Response:
    """The same figures as `/metrics`, in Prometheus exposition format.

    The JSON `/metrics` predates the bundled Prometheus and answers a shape
    its scrape job could never parse, so the `aisoc-fusion` job had never
    recorded a sample (#1881). Both endpoints read the same sources, so they
    cannot drift; this one renders text format. Worker not started, or a
    source unreadable, means the corresponding samples are **absent** —
    never zero — which is the JSON endpoint's `None` rule carried over.
    Unauthenticated for the same reason `/metrics` is: a scaler scrapes.
    """
    registry = CollectorRegistry()
    worker = _worker_ref
    if worker is not None:
        lake = worker.lake
        pending, oldest_seconds, by_tenant = await worker.pending_notifications()
        registry.register(
            _ScrapeSnapshot(
                counters=worker.get_metrics(),
                lag=await worker.consumer_lag(),
                pending=pending,
                oldest_seconds=oldest_seconds,
                by_tenant=by_tenant,
                lake=lake.metrics() if lake is not None else None,
                lake_degraded=lake.archive_degraded if lake is not None else None,
            )
        )
    body = generate_latest(registry) + generate_latest(HTTP_REGISTRY)
    return Response(content=body, media_type=CONTENT_TYPE_LATEST)


@router.get("/scale-hint")
async def scale_hint():
    """Lag-based autoscaling signal (parity 6.9 / depth 4.4).

    AiSOC publishes this and does not act on it. An autoscaler belongs to
    the cluster, not to the application; ADR-0012 records why, and
    `apps/docs/docs/operations/performance.md` shows the KEDA
    `ScaledObject` that consumes it.

    Unauthenticated for the same reason `/metrics` is: a scaler scrapes
    it on the cluster network and it carries no tenant data — a lag count
    and a replica suggestion.
    """
    if _worker_ref is None:
        # Not a zero. A hint of "one replica, no backlog" from a service
        # whose worker never started is a scaler being told everything is
        # fine by a process that is not consuming anything.
        return {"status": "worker not started", "lag_measured": False}
    hint = await _worker_ref.scale_hint()
    return {"status": "ok", **hint}


@router.get("/ml/status")
async def ml_status(principal: ScopedPrincipal):
    """Return current ML model training status."""
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    tenant = scoped_tenant_or_403(principal, None)
    return _worker_ref.engine.ml_scorer.status(tenant)


@router.post("/ml/feedback")
async def submit_feedback(feedback: AnalystFeedback, principal: ScopedPrincipal):
    """Submit analyst feedback to improve ML ranker.

    Same contract as ``/process`` (GHSA-qfvv-rf5p-6h69): the body's
    ``tenant_id`` is validated against the credential, because feedback
    retrains the ranker — accepting another tenant's id would let any
    authenticated user poison that tenant's priority model. And it is a
    write, so ``viewer`` is refused.
    """
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    _require_role(
        principal,
        _MAY_WRITE_ALERTS,
        verb="submitting analyst feedback",
        permission="alerts:write",
    )
    feedback.tenant_id = scoped_tenant_or_403(principal, feedback.tenant_id)
    outcome = await _worker_ref.engine.ml_scorer.record_feedback(feedback)
    # `paired` False means this replica never scored that alert (or has
    # forgotten it), so the label was counted and not trained on.
    return {"status": "accepted", "alert_id": str(feedback.alert_id), "paired": outcome["paired"]}


@router.post("/ml/retrain")
async def trigger_retrain(principal: ScopedPrincipal):
    """Manually trigger ML model retraining.

    Gated on the ``alerts:write`` role set: retraining is an ML-ops action
    on the models that rank every tenant's queue, and the engine already
    retrains itself on a sample threshold (``_maybe_retrain``), so the
    manual trigger is an operator convenience — not something a ``viewer``
    session should be able to invoke in a loop.
    """
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    _require_role(
        principal,
        _MAY_WRITE_ALERTS,
        verb="triggering ML retraining",
        permission="alerts:write",
    )
    return await _worker_ref.engine.ml_scorer.retrain(scoped_tenant_or_403(principal, None))


# ─────────────────────────────────────────────────────────────────────────────
# Synchronous fusion entrypoint (Issue #190)
# ─────────────────────────────────────────────────────────────────────────────


@router.post("/process", response_model=FusedAlert)
async def process_alert(alert: RawAlert, principal: ScopedPrincipal) -> FusedAlert:
    """Run a single ``RawAlert`` through the full fusion pipeline.

    The Kafka consumer path (``FusionWorker``) is still the production
    ingest route; this synchronous HTTP entrypoint exists so other
    services — notably the agents service's ``DetectAgent`` — can drive
    the fusion pipeline directly without standing up a Kafka producer,
    and so the contract is testable from a regular HTTP client.

    Behaviour matches the Kafka path exactly: the same ``FusionEngine``
    instance is reused (``_worker_ref.engine``), so deduplication,
    correlation, ML scoring, confidence labelling, RBA rollups, and
    narrative generation all run with the same state as the live
    consumer. A duplicate alert returns a ``FusionDecision.DUPLICATE``
    envelope; a new alert returns a fully scored ``FusedAlert``.

    The body's ``tenant_id`` is a *claim*, not a selector
    (GHSA-qfvv-rf5p-6h69). This engine instance is shared with the Kafka
    consumer, so a write lands in the named tenant's live dedup,
    correlation and RBA state — and the engine attributes the resulting
    ``FusedAlert`` to that tenant. The route used to accept any
    authenticated caller's body verbatim, which let a viewer in tenant A
    inject alerts into tenant B and register dedup fingerprints there,
    suppressing B's real alerts. The tenant must therefore come from the
    credential (console claim, or the service token's declared
    ``X-AiSOC-Tenant-ID``), and the caller must hold a role that carries
    ``alerts:write`` — submitting an alert is a write, and ``viewer``
    may not do it even inside its own tenant.
    """
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    _require_role(
        principal,
        _MAY_WRITE_ALERTS,
        verb="submitting an alert to the fusion pipeline",
        permission="alerts:write",
    )
    # `tenant_id` is required on `RawAlert`, so this either proves the body
    # names a tenant the credential covers or refuses with 403. The
    # assignment is belt-and-braces: the value that reaches the engine is
    # the resolved one, never the raw body field.
    alert.tenant_id = scoped_tenant_or_403(principal, alert.tenant_id)
    return await _worker_ref.engine.process(alert)


# ─────────────────────────────────────────────────────────────────────────────
# Risk-Based Alerting (entity rollup)
# ─────────────────────────────────────────────────────────────────────────────


def _require_entity_risk():
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    eng = _worker_ref.engine.entity_risk
    if eng is None:
        raise HTTPException(status_code=503, detail="Entity risk engine not configured")
    if not eng.enabled:
        raise HTTPException(status_code=404, detail="Entity risk engine is disabled")
    return eng


@router.get("/entity-risk/queue")
async def entity_risk_queue(
    principal: ScopedPrincipal,
    tenant_id: UUID | None = None,
    limit: int = Query(default=25, ge=1, le=200),
    promoted_only: bool = False,
):
    """Return the top entities by current decayed risk score for a tenant.

    The entity-centric queue replaces the per-alert queue when RBA is
    enabled — analysts work the highest-risk entities and the contributing
    alerts are surfaced as evidence. Closes the 2026 KPI bar of
    ``alert-to-incident ratio ≥ 50:1``.

    ``tenant_id`` is an optional *filter*, not a selector: it is intersected
    with the credential's scope, so naming a tenant the caller does not hold
    returns 403 rather than that tenant's queue. Omitting it reads the
    caller's own tenant.
    """
    scoped = scoped_tenant_or_403(principal, tenant_id)
    eng = _require_entity_risk()
    records = await eng.top_entities(scoped, limit=limit, promoted_only=promoted_only)
    return {
        "tenant_id": str(scoped),
        "threshold": eng.threshold,
        "entities": [r.to_dict() for r in records],
    }


@router.get("/entity-risk/stats")
async def entity_risk_stats(principal: ScopedPrincipal, tenant_id: UUID | None = None):
    """Tenant-scoped queue stats for dashboards (banding, totals, threshold)."""
    scoped = scoped_tenant_or_403(principal, tenant_id)
    eng = _require_entity_risk()
    return {"tenant_id": str(scoped), **(await eng.stats(scoped))}


@router.get("/entity-risk/{entity_type}/{entity_value}")
async def entity_risk_detail(
    entity_type: str,
    entity_value: str,
    principal: ScopedPrincipal,
    tenant_id: UUID | None = None,
):
    """Return the full risk record (contributing alerts + severity histogram)
    for a single entity, used by the alert-detail drawer."""
    scoped = scoped_tenant_or_403(principal, tenant_id)
    if entity_type == "ip":
        entity_type = "src_ip"
    eng = _require_entity_risk()
    record = await eng.get(scoped, entity_type, entity_value)
    if record is None:
        raise HTTPException(status_code=404, detail="entity_not_found")
    # The threshold rides along so a consumer of the *detail* route can
    # answer "is this promoted?" without a second call — the queue envelope
    # already carries it, and the API gateway's console adapter needs it on
    # both routes (#1931).
    return {**record.to_dict(), "threshold": eng.threshold}


# ─────────────────────────────────────────────────────────────────────────────
# Detection confidence + explainability (Wave 1)
# ─────────────────────────────────────────────────────────────────────────────


@router.post("/confidence/score")
async def score_confidence(alert: RawAlert, principal: ScopedPrincipal):
    """Run an alert through the confidence + explainability scorer in
    isolation and return the rationale chain.

    This is the same ``ConfidenceScorer`` that the live fusion pipeline
    uses, exposed here so the UI / detection lab can preview a confidence
    score without round-tripping through Kafka. The scorer is pure and
    stateless — no side effects on dedup / correlation / RBA state.

    Returns the projection of the alert as a ``FusedAlert``-shaped object
    where ``confidence_label`` / ``confidence_score`` /
    ``confidence_rationale`` are populated and other downstream fields
    are left at their defaults.
    """
    if _worker_ref is None or _worker_ref.engine is None:
        raise HTTPException(status_code=503, detail="Fusion worker not ready")
    # The scorer is pure and writes nothing, so no role gate — but the
    # tenant named in the body must still be one the credential covers
    # (GHSA-qfvv-rf5p-6h69): the projection is attributed to that tenant,
    # and an unchecked id here is the same class of defect as /process even
    # when today's scorer happens not to read tenant state.
    alert.tenant_id = scoped_tenant_or_403(principal, alert.tenant_id)
    scorer = _worker_ref.engine.confidence_scorer

    fused = FusedAlert(
        id=alert.id,
        tenant_id=alert.tenant_id,
        incident_id=None,
        fusion_decision=FusionDecision.NEW_INCIDENT,
        duplicate_of=None,
        alert=alert,
    )
    scored = scorer.score(fused)
    return {
        "alert_id": str(scored.id),
        "confidence_label": scored.confidence_label.value,
        "confidence_score": scored.confidence_score,
        "rationale": [f.model_dump() for f in scored.confidence_rationale],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Dead-letter replay (deferral 5b)
# ─────────────────────────────────────────────────────────────────────────────


class DlqReplayRequest(BaseModel):
    """A bounded, explicit range to re-read and re-validate.

    Every field is required except ``execute``, which defaults to a dry run.
    There is no "replay the backlog" shape: a range somebody typed is a range
    somebody is accountable for, and an inferred one is a mis-click away from
    re-injecting a week of traffic.
    """

    topic: str
    partition: int = Field(ge=0)
    start_offset: int = Field(ge=0)
    max_messages: int = Field(default=100, ge=1, le=MAX_REPLAY_MESSAGES)
    #: Off by default at every layer. A replay nobody previewed is a replay
    #: nobody has checked the cause of.
    execute: bool = False


@router.post("/dlq/replay")
async def replay_dead_letters(request: DlqReplayRequest, principal: ScopedPrincipal) -> dict:
    """Re-read a range of refused messages and produce only what now passes.

    This service owns the execution because it owns the three things a safe
    replay needs in one place: the topic, the producer, and the validator
    that refused the messages in the first place. The operator door is
    ``POST /api/v1/health/dead-letters/replay`` on the API, which holds the
    permission, the tenant session and the audit row — the same split as
    ``siem_writeback`` and the playbook action bridge, and for the same
    reason.

    A message that still fails validation is refused a second time rather
    than produced. That is the property that stops a replay reproducing the
    outage that filled the queue.
    """
    if not principal.delegated:
        # The docstring above is the contract: the operator door is the API,
        # which holds the permission check, the tenant session and the audit
        # row. This route accepted any console session too (any role, any
        # tenant), which let a viewer execute a replay while bypassing all
        # three. A replay is deployment-scoped (a topic range, not a tenant's
        # rows), so the only honest console path is the audited one.
        raise HTTPException(
            status_code=403,
            detail=(
                "dead-letter replay is dispatched by the platform API "
                "(POST /api/v1/health/dead-letters/replay), which holds the "
                "permission check and the audit row; a console session cannot "
                "call the fusion service directly"
            ),
        )
    try:
        outcome = await replay_from_offset(
            topic=request.topic,
            partition=request.partition,
            start_offset=request.start_offset,
            max_messages=request.max_messages,
            execute=request.execute,
        )
    except ReplayRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — a broker fault is a 502, not a 500
        raise HTTPException(status_code=502, detail=f"replay could not run: {type(exc).__name__}: {exc}") from exc
    return outcome.as_dict()
