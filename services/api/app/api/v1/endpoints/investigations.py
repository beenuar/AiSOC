"""Investigation Ledger API.

The agents service writes runs/events/artifacts directly to Postgres
(see ``services/agents/app/investigator/ledger.py`` and migration
``008_investigation_ledger.sql``). This module exposes the read side over
the tenant-scoped REST API so the web console and external auditors can
replay every agent decision.

Endpoints:

* ``GET /v1/investigations``                              - list runs for this tenant
* ``GET /v1/investigations/{run_id}``                     - run summary + counts
* ``GET /v1/investigations/{run_id}/events``              - paginated event timeline
* ``GET /v1/investigations/{run_id}/replay``              - full ordered event list
* ``GET /v1/investigations/{run_id}/timeline``            - scrubbable timeline with
                                                             decision-provenance annotations
                                                             and cross-attempt diffs
* ``GET /v1/investigations/{run_id}/explain``             - per-step deep-dive: prompt,
                                                             response, evidence, downstream
                                                             effects for a single ``seq``
* ``POST /v1/investigations/{run_id}/close``              - close run + generate summary artifact
* ``GET  /v1/investigations/{run_id}/summary.pdf``        - PDF export of investigation summary
* ``GET /v1/investigations/{run_id}/artifacts/{artifact_id}`` - blob payload

All endpoints respect tenant RLS via ``TenantDBSession``.
"""

from __future__ import annotations

import hashlib
import io
import textwrap
import uuid
from datetime import UTC, datetime
from html import escape
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, select, text
from sqlalchemy.engine import RowMapping

from app.api.v1.deps import AuthUser, require_permission
from app.core.config import settings
from app.db.rls import TenantDBSession
from app.models.investigation import (
    InvestigationArtifact,
    InvestigationEvent,
    InvestigationRun,
)
from app.services import case_resolution, case_root_cause
from app.services.audit import emit_audit
from app.services.branding.resolver import DEFAULT_BRANDING, Branding, resolve_branding
from app.services.evidence_bundle import build_bundle, bundle_filename, serialize_bundle
from app.services.evidence_signer import HttpEvidenceSigner, SignerError, countersign, signer_pin

router = APIRouter(prefix="/investigations", tags=["investigations"])


# ---------------------------------------------------------------------------
# Output schemas
# ---------------------------------------------------------------------------


class RunSummary(BaseModel):
    """Compact view of a run for list endpoints."""

    id: uuid.UUID
    case_id: str
    status: str
    model_used: str | None
    iterations: int
    total_tokens: int
    #: Measured (gateway-reported) spend. Trustworthy only when
    #: ``measured_call_count > 0``; zero means *not measured*, which is what
    #: every run recorded before migration 063 was, and what a deep
    #: investigation was until this release passed the figure through at all.
    total_cost_usd: float
    measured_call_count: int = 0
    #: List-price estimate for the calls the gateway did not price. Presented
    #: as an estimate, never added to ``total_cost_usd``.
    estimated_cost_usd: float = 0.0
    estimated_call_count: int = 0
    unpriced_call_count: int = 0
    started_at: datetime
    completed_at: datetime | None
    error: str | None


class ModelCostBreakdown(BaseModel):
    """Per-model cost telemetry for a single run.

    Sourced from ``aisoc_run_costs`` (populated by ``CostTracker`` in the
    agents service). Lets operators audit which model drove spend on a
    given investigation.
    """

    model: str
    #: What the gateway resolved ``model`` to. ``model`` is usually a logical
    #: alias, which is a request label rather than the thing billed.
    resolved_model: str | None = None
    served_models_mixed: bool | None = None
    total_prompt_tokens: int
    total_completion_tokens: int
    #: Cache tokens are included in total_prompt_tokens. Counts qualify
    #: observed zero, missing metadata and partially covered runs separately.
    total_cache_read_tokens: int = 0
    total_cache_creation_tokens: int = 0
    cache_read_token_call_count: int = 0
    cache_creation_token_call_count: int = 0
    #: Gateway-reported components, already included in total_cost_usd.
    cache_read_cost_usd: float = 0.0
    cache_creation_cost_usd: float = 0.0
    cache_read_cost_call_count: int = 0
    cache_creation_cost_call_count: int = 0
    total_cost_usd: float
    measured_call_count: int = 0
    estimated_cost_usd: float = 0.0
    estimated_call_count: int = 0
    unpriced_call_count: int = 0
    total_latency_ms: int
    call_count: int


class RunDetail(RunSummary):
    """Full run view including counts of attached children."""

    alert_summary: str | None
    event_count: int
    artifact_count: int
    model_costs: list[ModelCostBreakdown]


class CostAggregateRow(BaseModel):
    """Aggregate spend grouped by model across runs."""

    model: str
    runs: int
    calls: int
    total_prompt_tokens: int
    total_completion_tokens: int
    total_cache_read_tokens: int = 0
    total_cache_creation_tokens: int = 0
    cache_read_token_call_count: int = 0
    cache_creation_token_call_count: int = 0
    #: Gateway-reported components, already included in total_cost_usd.
    cache_read_cost_usd: float = 0.0
    cache_creation_cost_usd: float = 0.0
    cache_read_cost_call_count: int = 0
    cache_creation_cost_call_count: int = 0
    total_cost_usd: float
    measured_call_count: int = 0
    estimated_cost_usd: float = 0.0
    estimated_call_count: int = 0
    unpriced_call_count: int = 0
    total_latency_ms: int
    #: A mean of an unmeasured zero is not a cost per run, it is the absence
    #: of one. Read it with ``measured_call_count``: zero there means this is
    #: not a mean of anything and the console must not render it as a cost.
    #: Kept non-nullable on the MTTR precedent — making it optional breaks
    #: every generated SDK client for a fact the count already carries.
    avg_cost_per_run: float
    avg_latency_per_call_ms: float


class CostAggregateResponse(BaseModel):
    window_days: int
    by_model: list[CostAggregateRow]
    totals: CostAggregateRow | None


class EventOut(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    seq: int
    ts: datetime
    kind: str
    agent: str
    summary: str
    payload: dict | None
    input_hash: str | None
    output_hash: str | None
    duration_ms: int


class EventListResponse(BaseModel):
    items: list[EventOut]
    total: int
    since: int | None
    next_seq: int | None


class ArtifactSummary(BaseModel):
    id: uuid.UUID
    kind: str
    sha256: str
    size_bytes: int
    event_id: uuid.UUID | None
    created_at: datetime


class ArtifactDetail(ArtifactSummary):
    content: str | None
    blob_ref: str | None


class ExplainResponse(BaseModel):
    """Why-did-the-agent-do-this view for a single step.

    Includes the focal event plus the immediately preceding event (the
    decision that led into this step) and the immediately following event
    (the decision the agent made afterwards). Artifacts attached to the
    focal event are inlined so the auditor sees the literal LLM transcript.
    """

    run: RunSummary
    previous: EventOut | None
    focus: EventOut
    next: EventOut | None
    artifacts: list[ArtifactDetail]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _export_cost_cell(run: InvestigationRun) -> str:
    """The cost row of an exported summary, or why there is not one.

    The row was headed "Estimated cost (USD)" and printed
    ``${run.total_cost_usd:.4f}`` unconditionally, so an exported PDF that
    reached a customer asserted a dollar figure for every run — including
    deep investigations, which never wrote the column at all and therefore
    all reported ``$0.0000``. Measured spend is now printed as spend, an
    estimate is printed as an estimate, and an unmeasured run says so.
    """
    measured_calls = int(getattr(run, "measured_call_count", 0) or 0)
    if measured_calls:
        plural = "s" if measured_calls != 1 else ""
        return f"${float(run.total_cost_usd):.4f} (measured over {measured_calls} call{plural})"
    estimated_calls = int(getattr(run, "estimated_call_count", 0) or 0)
    if estimated_calls:
        plural = "s" if estimated_calls != 1 else ""
        return f"~${float(run.estimated_cost_usd):.4f} (list-price estimate, {estimated_calls} call{plural}, not billed)"
    return "not measured"


def _run_to_summary(run: InvestigationRun) -> RunSummary:
    return RunSummary(
        id=run.id,
        case_id=run.case_id,
        status=run.status,
        model_used=run.model_used,
        iterations=run.iterations,
        total_tokens=run.total_tokens,
        total_cost_usd=float(run.total_cost_usd),
        measured_call_count=int(run.measured_call_count or 0),
        estimated_cost_usd=float(run.estimated_cost_usd or 0),
        estimated_call_count=int(run.estimated_call_count or 0),
        unpriced_call_count=int(run.unpriced_call_count or 0),
        started_at=run.started_at,
        completed_at=run.completed_at,
        error=run.error,
    )


def _event_to_out(event: InvestigationEvent) -> EventOut:
    return EventOut(
        id=event.id,
        run_id=event.run_id,
        seq=event.seq,
        ts=event.ts,
        kind=event.kind,
        agent=event.agent,
        summary=event.summary,
        payload=event.payload,
        input_hash=event.input_hash,
        output_hash=event.output_hash,
        duration_ms=event.duration_ms,
    )


async def _fetch_run(
    db: TenantDBSession,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    for_update: bool = False,
) -> InvestigationRun:
    query = select(InvestigationRun).where(
        InvestigationRun.id == run_id,
        InvestigationRun.tenant_id == tenant_id,
    )
    if for_update:
        query = query.with_for_update()
    result = await db.execute(query)
    run = result.scalar_one_or_none()
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation run not found",
        )
    return run


def _aggregate_row(row: RowMapping) -> CostAggregateRow:
    """Convert a single ``aisoc_run_costs`` aggregate row into the API model.

    Centralises the SUM-COALESCE-cast dance and the divide-by-zero guards
    for the two derived averages so the per-model and totals branches stay
    consistent.
    """
    runs = int(row["runs"] or 0)
    calls = int(row["calls"] or 0)
    cost = float(row["measured_cost_usd"] or 0.0)
    measured_calls = int(row["measured_call_count"] or 0)
    latency = int(row["total_latency_ms"] or 0)
    return CostAggregateRow(
        model=row["model"],
        runs=runs,
        calls=calls,
        total_prompt_tokens=int(row["total_prompt_tokens"] or 0),
        total_completion_tokens=int(row["total_completion_tokens"] or 0),
        total_cache_read_tokens=int(row["total_cache_read_tokens"] or 0),
        total_cache_creation_tokens=int(row["total_cache_creation_tokens"] or 0),
        cache_read_token_call_count=int(row["cache_read_token_call_count"] or 0),
        cache_creation_token_call_count=int(row["cache_creation_token_call_count"] or 0),
        cache_read_cost_usd=float(row["cache_read_cost_usd"] or 0.0),
        cache_creation_cost_usd=float(row["cache_creation_cost_usd"] or 0.0),
        cache_read_cost_call_count=int(row["cache_read_cost_call_count"] or 0),
        cache_creation_cost_call_count=int(row["cache_creation_cost_call_count"] or 0),
        total_cost_usd=cost,
        measured_call_count=measured_calls,
        estimated_cost_usd=float(row["estimated_cost_usd"] or 0.0),
        estimated_call_count=int(row["estimated_call_count"] or 0),
        unpriced_call_count=int(row["unpriced_call_count"] or 0),
        total_latency_ms=latency,
        # 0.0 when nothing was measured, qualified by measured_call_count
        # above — the console must not render it as a cost per run.
        avg_cost_per_run=((cost / runs) if runs else 0.0) if measured_calls else 0.0,
        avg_latency_per_call_ms=(latency / calls) if calls else 0.0,
    )


async def _fetch_model_costs(
    db: TenantDBSession,
    run_id: uuid.UUID,
) -> list[ModelCostBreakdown]:
    """Fetch per-model cost rows from ``aisoc_run_costs`` for one run.

    The agents service's ``CostTracker`` writes ``run_id`` as TEXT, so we
    cast at the query boundary. Tenant scoping is already enforced by the
    caller's prior ``_fetch_run`` check (``run_id`` is unique and tenant-
    bound in ``investigation_runs``). Returns an empty list when no
    telemetry rows exist — runs that predate the cost-tracker rollout
    still load cleanly.
    """
    result = await db.execute(
        text(
            """
            SELECT model,
                   resolved_model,
                   served_models_mixed,
                   total_prompt_tokens,
                   total_completion_tokens,
                   total_cache_read_tokens,
                   total_cache_creation_tokens,
                   cache_read_token_call_count,
                   cache_creation_token_call_count,
                   cache_read_cost_usd,
                   cache_creation_cost_usd,
                   cache_read_cost_call_count,
                   cache_creation_cost_call_count,
                   measured_cost_usd,
                   measured_call_count,
                   estimated_cost_usd,
                   estimated_call_count,
                   unpriced_call_count,
                   total_latency_ms,
                   call_count
            FROM aisoc_run_costs
            WHERE run_id = :run_id
            ORDER BY measured_cost_usd DESC, estimated_cost_usd DESC, model ASC
            """
        ),
        {"run_id": str(run_id)},
    )
    rows = result.mappings().all()
    return [
        ModelCostBreakdown(
            model=row["model"],
            resolved_model=(str(row["resolved_model"]) if row["resolved_model"] and not row.get("served_models_mixed") else None),
            served_models_mixed=row.get("served_models_mixed"),
            total_prompt_tokens=int(row["total_prompt_tokens"] or 0),
            total_completion_tokens=int(row["total_completion_tokens"] or 0),
            total_cache_read_tokens=int(row["total_cache_read_tokens"] or 0),
            total_cache_creation_tokens=int(row["total_cache_creation_tokens"] or 0),
            cache_read_token_call_count=int(row["cache_read_token_call_count"] or 0),
            cache_creation_token_call_count=int(row["cache_creation_token_call_count"] or 0),
            cache_read_cost_usd=float(row["cache_read_cost_usd"] or 0.0),
            cache_creation_cost_usd=float(row["cache_creation_cost_usd"] or 0.0),
            cache_read_cost_call_count=int(row["cache_read_cost_call_count"] or 0),
            cache_creation_cost_call_count=int(row["cache_creation_cost_call_count"] or 0),
            total_cost_usd=float(row["measured_cost_usd"] or 0.0),
            measured_call_count=int(row["measured_call_count"] or 0),
            estimated_cost_usd=float(row["estimated_cost_usd"] or 0.0),
            estimated_call_count=int(row["estimated_call_count"] or 0),
            unpriced_call_count=int(row["unpriced_call_count"] or 0),
            total_latency_ms=int(row["total_latency_ms"] or 0),
            call_count=int(row["call_count"] or 0),
        )
        for row in rows
    ]


# ---------------------------------------------------------------------------
# List + detail
# ---------------------------------------------------------------------------


@router.get("", response_model=list[RunSummary])
async def list_runs(
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    case_id: str | None = Query(default=None, description="Filter by external case id"),
    status_filter: str | None = Query(
        default=None,
        alias="status",
        description="Filter by status: running | completed | failed",
    ),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[RunSummary]:
    """List recent investigation runs for the caller's tenant."""
    q = select(InvestigationRun).where(InvestigationRun.tenant_id == current_user.tenant_id)
    if case_id:
        q = q.where(InvestigationRun.case_id == case_id)
    if status_filter:
        q = q.where(InvestigationRun.status == status_filter)
    q = q.order_by(InvestigationRun.started_at.desc()).limit(limit)

    result = await db.execute(q)
    runs = result.scalars().all()
    return [_run_to_summary(r) for r in runs]


@router.get("/costs/aggregate", response_model=CostAggregateResponse)
async def aggregate_costs(
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    window_days: int = Query(
        default=30,
        ge=1,
        le=365,
        description="Look-back window in days (anchored on run start time)",
    ),
) -> CostAggregateResponse:
    """Aggregate LLM spend across investigation runs for this tenant.

    Joins ``aisoc_run_costs`` against ``investigation_runs`` on ``run_id``
    and filters by ``investigation_runs.tenant_id``. We deliberately do NOT
    filter on ``aisoc_run_costs.tenant_id`` directly: the agents service
    writes whatever ``tenant_id`` string the request carried (e.g. the slug
    ``"default"``), which need not match the API-side UUID. Anchoring on
    the run's canonical tenant column keeps the answer correct regardless
    of how the cost row was tagged, and cannot leak across tenants because
    ``investigation_runs`` is RLS-bound and we re-filter explicitly.

    Uses Postgres ``GROUPING SETS`` to compute per-model rows and the
    grand total in one round-trip; ``COUNT(DISTINCT run_id)`` then yields
    a correct run count for both groupings (a naive ``SUM(runs)`` across
    models would double-count runs that touched more than one model).
    """
    rows = (
        (
            await db.execute(
                text(
                    """
                SELECT GROUPING(c.model)              AS is_total,
                       COALESCE(c.model, '__total__') AS model,
                       COUNT(DISTINCT c.run_id)       AS runs,
                       SUM(c.call_count)              AS calls,
                       SUM(c.total_prompt_tokens)     AS total_prompt_tokens,
                       SUM(c.total_completion_tokens) AS total_completion_tokens,
                       SUM(c.total_cache_read_tokens) AS total_cache_read_tokens,
                       SUM(c.total_cache_creation_tokens) AS total_cache_creation_tokens,
                       SUM(c.cache_read_token_call_count) AS cache_read_token_call_count,
                       SUM(c.cache_creation_token_call_count) AS cache_creation_token_call_count,
                       SUM(c.cache_read_cost_usd) AS cache_read_cost_usd,
                       SUM(c.cache_creation_cost_usd) AS cache_creation_cost_usd,
                       SUM(c.cache_read_cost_call_count) AS cache_read_cost_call_count,
                       SUM(c.cache_creation_cost_call_count) AS cache_creation_cost_call_count,
                       SUM(c.measured_cost_usd)       AS measured_cost_usd,
                       SUM(c.measured_call_count)     AS measured_call_count,
                       SUM(c.estimated_cost_usd)      AS estimated_cost_usd,
                       SUM(c.estimated_call_count)    AS estimated_call_count,
                       SUM(c.unpriced_call_count)     AS unpriced_call_count,
                       SUM(c.total_latency_ms)        AS total_latency_ms
                FROM aisoc_run_costs c
                JOIN investigation_runs r ON r.id::text = c.run_id
                WHERE r.tenant_id = :tenant_id
                  AND r.started_at >= now() - make_interval(days => :window_days)
                GROUP BY GROUPING SETS ((c.model), ())
                ORDER BY GROUPING(c.model), SUM(c.measured_cost_usd) DESC
                """
                ),
                {
                    "tenant_id": current_user.tenant_id,
                    "window_days": window_days,
                },
            )
        )
        .mappings()
        .all()
    )

    by_model: list[CostAggregateRow] = []
    totals: CostAggregateRow | None = None
    for row in rows:
        if int(row["is_total"]) == 1:
            totals = _aggregate_row(row)
        else:
            by_model.append(_aggregate_row(row))

    return CostAggregateResponse(
        window_days=window_days,
        by_model=by_model,
        totals=totals,
    )


@router.get("/{run_id}", response_model=RunDetail)
async def get_run(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> RunDetail:
    """Run summary plus count of attached events and artifacts."""
    run = await _fetch_run(db, run_id, current_user.tenant_id)

    event_count = (await db.execute(select(func.count(InvestigationEvent.id)).where(InvestigationEvent.run_id == run_id))).scalar_one()
    artifact_count = (
        await db.execute(select(func.count(InvestigationArtifact.id)).where(InvestigationArtifact.run_id == run_id))
    ).scalar_one()
    model_costs = await _fetch_model_costs(db, run_id)

    base = _run_to_summary(run)
    return RunDetail(
        **base.model_dump(),
        alert_summary=run.alert_summary,
        event_count=event_count,
        artifact_count=artifact_count,
        model_costs=model_costs,
    )


# ---------------------------------------------------------------------------
# Event timeline
# ---------------------------------------------------------------------------


@router.get("/{run_id}/events", response_model=EventListResponse)
async def list_events(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    since: int | None = Query(
        default=None,
        ge=0,
        description="Return only events with seq strictly greater than this value (long-poll)",
    ),
    limit: int = Query(default=200, ge=1, le=1000),
) -> EventListResponse:
    """Paginated event stream for a run.

    The ``since`` cursor lets clients tail the stream — pass the previously
    returned ``next_seq`` to fetch the next page without overlap.
    """
    # 404 instead of empty if the run doesn't exist or isn't ours
    await _fetch_run(db, run_id, current_user.tenant_id)

    q = select(InvestigationEvent).where(InvestigationEvent.run_id == run_id)
    if since is not None:
        q = q.where(InvestigationEvent.seq > since)

    total_q = select(func.count()).select_from(q.subquery())
    total: int = (await db.execute(total_q)).scalar_one()

    q = q.order_by(InvestigationEvent.seq.asc()).limit(limit)
    events = (await db.execute(q)).scalars().all()

    next_seq = events[-1].seq if events else None
    return EventListResponse(
        items=[_event_to_out(e) for e in events],
        total=total,
        since=since,
        next_seq=next_seq,
    )


@router.get("/{run_id}/replay", response_model=list[EventOut])
async def replay_run(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    max_events: int = Query(default=10000, ge=1, le=50000),
) -> list[EventOut]:
    """Return the full ordered event list for a run.

    Bounded by ``max_events`` to keep responses sane; runs that exceed the
    bound should fall back to the paginated ``/events`` endpoint.
    """
    await _fetch_run(db, run_id, current_user.tenant_id)
    q = select(InvestigationEvent).where(InvestigationEvent.run_id == run_id).order_by(InvestigationEvent.seq.asc()).limit(max_events)
    events = (await db.execute(q)).scalars().all()
    return [_event_to_out(e) for e in events]


# ---------------------------------------------------------------------------
# Explain (single-step deep dive)
# ---------------------------------------------------------------------------


@router.get("/{run_id}/explain", response_model=ExplainResponse)
async def explain_step(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    step: int = Query(..., ge=0, alias="step", description="Event seq to explain"),
) -> ExplainResponse:
    """Return prompt + response + evidence for a single step.

    Renders three events for context: the previous decision that led into
    this step, the focal event, and the next decision. All artifacts
    attached to the focal event are inlined so the auditor sees the
    literal LLM transcript.
    """
    run = await _fetch_run(db, run_id, current_user.tenant_id)

    focus_q = select(InvestigationEvent).where(
        InvestigationEvent.run_id == run_id,
        InvestigationEvent.seq == step,
    )
    focus = (await db.execute(focus_q)).scalar_one_or_none()
    if focus is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No event with seq={step} for this run",
        )

    prev_q = (
        select(InvestigationEvent)
        .where(
            InvestigationEvent.run_id == run_id,
            InvestigationEvent.seq < step,
        )
        .order_by(InvestigationEvent.seq.desc())
        .limit(1)
    )
    nxt_q = (
        select(InvestigationEvent)
        .where(
            InvestigationEvent.run_id == run_id,
            InvestigationEvent.seq > step,
        )
        .order_by(InvestigationEvent.seq.asc())
        .limit(1)
    )
    prev = (await db.execute(prev_q)).scalar_one_or_none()
    nxt = (await db.execute(nxt_q)).scalar_one_or_none()

    arts_q = select(InvestigationArtifact).where(
        InvestigationArtifact.run_id == run_id,
        InvestigationArtifact.event_id == focus.id,
    )
    arts = (await db.execute(arts_q)).scalars().all()

    return ExplainResponse(
        run=_run_to_summary(run),
        previous=_event_to_out(prev) if prev else None,
        focus=_event_to_out(focus),
        next=_event_to_out(nxt) if nxt else None,
        artifacts=[
            ArtifactDetail(
                id=a.id,
                kind=a.kind,
                sha256=a.sha256,
                size_bytes=a.size_bytes,
                event_id=a.event_id,
                created_at=a.created_at,
                content=a.content,
                blob_ref=a.blob_ref,
            )
            for a in arts
        ],
    )


# ---------------------------------------------------------------------------
# Artifacts
# ---------------------------------------------------------------------------


@router.get("/{run_id}/artifacts", response_model=list[ArtifactSummary])
async def list_artifacts(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> list[ArtifactSummary]:
    await _fetch_run(db, run_id, current_user.tenant_id)
    q = select(InvestigationArtifact).where(InvestigationArtifact.run_id == run_id).order_by(InvestigationArtifact.created_at.asc())
    arts = (await db.execute(q)).scalars().all()
    return [
        ArtifactSummary(
            id=a.id,
            kind=a.kind,
            sha256=a.sha256,
            size_bytes=a.size_bytes,
            event_id=a.event_id,
            created_at=a.created_at,
        )
        for a in arts
    ]


@router.get("/{run_id}/artifacts/{artifact_id}", response_model=ArtifactDetail)
async def get_artifact(
    run_id: uuid.UUID,
    artifact_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> ArtifactDetail:
    await _fetch_run(db, run_id, current_user.tenant_id)
    q = select(InvestigationArtifact).where(
        InvestigationArtifact.run_id == run_id,
        InvestigationArtifact.id == artifact_id,
    )
    art = (await db.execute(q)).scalar_one_or_none()
    if art is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found",
        )
    return ArtifactDetail(
        id=art.id,
        kind=art.kind,
        sha256=art.sha256,
        size_bytes=art.size_bytes,
        event_id=art.event_id,
        created_at=art.created_at,
        content=art.content,
        blob_ref=art.blob_ref,
    )


# ---------------------------------------------------------------------------
# Close + auto-summary  (WS-D2)
# ---------------------------------------------------------------------------


class CloseRequest(BaseModel):
    """Optional analyst note appended to the auto-generated summary."""

    analyst_note: str | None = None


class ClosedSummary(BaseModel):
    """Response body for POST /close."""

    run_id: uuid.UUID
    status: str
    artifact_id: uuid.UUID
    summary_markdown: str


# ---------------------------------------------------------------------------
# Timeline schemas (WS-D3)
# ---------------------------------------------------------------------------


class TimelineDecision(BaseModel):
    """Agent decision provenance annotation for a single timeline node."""

    reason: str | None
    confidence: float | None
    next_phase: str | None
    tool_name: str | None
    tool_args: dict | None
    tool_result_summary: str | None


class TimelineNode(BaseModel):
    """One node in the scrubbable investigation timeline."""

    seq: int
    ts: datetime
    kind: str
    agent: str
    summary: str
    duration_ms: int
    decision: TimelineDecision | None
    has_artifact: bool
    diff_vs_prev_attempt: str | None


class TimelineResponse(BaseModel):
    """Full timeline for a closed or in-progress run.

    ``nodes`` are ordered by ``seq`` ascending. ``total_duration_ms`` is the
    wall-clock span from first to last event. ``attempt_count`` counts unique
    retry attempts inferred from ``agent_start`` events.
    """

    run_id: uuid.UUID
    case_id: str
    status: str
    total_duration_ms: int
    attempt_count: int
    nodes: list[TimelineNode]


def _extract_decision(event: InvestigationEvent) -> TimelineDecision | None:
    """Extract decision-provenance fields from an event's payload.

    The agent graph stores structured decision metadata in the JSONB
    ``payload`` column. The keys used here mirror ``StepKind`` labels in
    ``services/agents/app/investigator/state.py``.  We gracefully tolerate
    missing keys so older ledger rows still render without error.
    """
    if event.payload is None:
        return None
    p = event.payload
    reason = p.get("reason") or p.get("rationale") or p.get("explanation")
    confidence = p.get("confidence")
    try:
        confidence = float(confidence) if confidence is not None else None
    except (TypeError, ValueError):
        confidence = None

    next_phase = p.get("next_phase") or p.get("next_step") or p.get("transition")
    tool_name = p.get("tool") or p.get("tool_name") or p.get("action")
    tool_args = p.get("tool_args") or p.get("args") or p.get("parameters")
    result = p.get("result") or p.get("output") or p.get("tool_result")
    if isinstance(result, dict):
        tool_result_summary = result.get("summary") or result.get("message") or str(result)[:200]
    elif isinstance(result, str):
        tool_result_summary = result[:200]
    else:
        tool_result_summary = None

    if not any([reason, confidence, next_phase, tool_name]):
        return None
    return TimelineDecision(
        reason=reason,
        confidence=confidence,
        next_phase=next_phase,
        tool_name=tool_name,
        tool_args=tool_args,
        tool_result_summary=tool_result_summary,
    )


def _diff_vs_prev(
    events: list[InvestigationEvent],
    idx: int,
) -> str | None:
    """Produce a one-line diff annotation when the same agent re-ran a step.

    Compares ``summary`` text between the current event and the last event
    of the same ``kind`` and ``agent`` combination that occurred earlier
    in the same run.  Returns ``None`` when no prior attempt exists or the
    summaries are identical.
    """
    current = events[idx]
    for prior in reversed(events[:idx]):
        if prior.kind == current.kind and prior.agent == current.agent:
            if prior.summary == current.summary:
                return None
            old_words = set(prior.summary.split())
            new_words = set(current.summary.split())
            added = new_words - old_words
            removed = old_words - new_words
            parts: list[str] = []
            if removed:
                parts.append(f"-{len(removed)} words")
            if added:
                parts.append(f"+{len(added)} words")
            return f"Changed vs seq {prior.seq}: {', '.join(parts)}" if parts else None
    return None


@router.get("/{run_id}/timeline", response_model=TimelineResponse)
async def get_timeline(
    run_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> TimelineResponse:
    """Return a scrubbable investigation timeline with decision-provenance annotations.

    Each node carries:
    * ``decision`` — structured provenance (reason, confidence, next phase,
      tool name/args/result) extracted from the event ``payload``.
    * ``has_artifact`` — whether a detailed transcript artifact is attached.
    * ``diff_vs_prev_attempt`` — one-line diff for repeated steps so analysts
      can see how the agent corrected itself across retry attempts.

    The response is bounded at 10 000 events. Use the paginated ``/events``
    endpoint for runs that exceed this.
    """
    run = await _fetch_run(db, run_id, current_user.tenant_id)

    events_q = select(InvestigationEvent).where(InvestigationEvent.run_id == run_id).order_by(InvestigationEvent.seq.asc()).limit(10000)
    events: list[InvestigationEvent] = list((await db.execute(events_q)).scalars().all())

    artifact_event_ids_q = select(InvestigationArtifact.event_id).where(
        InvestigationArtifact.run_id == run_id,
        InvestigationArtifact.event_id.isnot(None),
    )
    artifact_event_ids: set[uuid.UUID] = {eid for eid in (await db.execute(artifact_event_ids_q)).scalars().all() if eid is not None}

    nodes: list[TimelineNode] = []
    for idx, ev in enumerate(events):
        nodes.append(
            TimelineNode(
                seq=ev.seq,
                ts=ev.ts,
                kind=ev.kind,
                agent=ev.agent,
                summary=ev.summary,
                duration_ms=ev.duration_ms,
                decision=_extract_decision(ev),
                has_artifact=ev.id in artifact_event_ids,
                diff_vs_prev_attempt=_diff_vs_prev(events, idx),
            )
        )

    total_ms = 0
    if len(events) >= 2:
        first_ts = events[0].ts
        last_ts = events[-1].ts
        total_ms = int((last_ts - first_ts).total_seconds() * 1000)

    attempt_count = sum(1 for e in events if e.kind in ("agent_start", "run_start"))
    if attempt_count == 0:
        attempt_count = 1

    return TimelineResponse(
        run_id=run.id,
        case_id=run.case_id,
        status=run.status,
        total_duration_ms=total_ms,
        attempt_count=attempt_count,
        nodes=nodes,
    )


def _build_summary_markdown(
    run: InvestigationRun,
    events: list[InvestigationEvent],
    analyst_note: str | None,
    branding: Branding | None = None,
) -> str:
    """Build a structured Markdown investigation summary from ORM objects.

    The summary is deterministic (no LLM call) so it is always available
    even in air-gapped / local-LLM mode. It mirrors the structure that
    WS-H3 (Audit export) will ingest.

    The closing line is branded because this markdown *is* the exported PDF:
    ``_render_pdf`` draws a branded header and footer around it, so a
    hard-coded platform name here put both names on one document. The
    support contact is whatever the organisation configured, and an
    organisation that configured none prints none -- a fixed mailbox in a
    managed customer's report directs their "something is wrong with this"
    to somebody who cannot act on it.

    ``branding`` is optional so every existing caller keeps working and an
    unbranded deployment is unchanged.
    """
    started = run.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if run.started_at else "—"
    closed_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Tally event kinds
    kind_counts: dict[str, int] = {}
    for ev in events:
        kind_counts[ev.kind] = kind_counts.get(ev.kind, 0) + 1

    timeline_lines = []
    for ev in events[-20:]:  # last 20 steps to keep the artifact manageable
        ts = ev.ts.strftime("%H:%M:%S") if ev.ts else "—"
        timeline_lines.append(f"| {ts} | `{ev.kind}` | {ev.agent} | {ev.summary[:120]} |")

    timeline_md = (
        ("| Time | Kind | Agent | Summary |\n|------|------|-------|---------|  \n" + "\n".join(timeline_lines))
        if timeline_lines
        else "_No events recorded._"
    )

    note_section = f"\n## Analyst Note\n\n{analyst_note}\n" if analyst_note else ""

    brand = branding or DEFAULT_BRANDING
    support = brand.support_url or brand.support_email
    generated_by = f"*Generated by {brand.product_name}" + (f" — {support}*" if support else "*")

    return textwrap.dedent(f"""\
        # Investigation Summary — {run.case_id}

        **Run ID:** `{run.id}`
        **Status:** {run.status}
        **Model:** {run.model_used or "unknown"}
        **Started:** {started}
        **Closed:** {closed_at}

        ## Metrics

        | Metric | Value |
        |--------|-------|
        | Iterations | {run.iterations} |
        | Total tokens | {run.total_tokens:,} |
        | LLM cost (USD) | {_export_cost_cell(run)} |
        | Events recorded | {len(events)} |

        ## Event Kind Breakdown

        {chr(10).join(f"- **{k}**: {v}" for k, v in sorted(kind_counts.items()))}

        ## Timeline (last {min(20, len(events))} steps)

        {timeline_md}
        {note_section}
        ---
        {generated_by}
    """)


@router.post("/{run_id}/close", response_model=ClosedSummary)
async def close_investigation(
    run_id: uuid.UUID,
    body: CloseRequest,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
    db: TenantDBSession,
) -> ClosedSummary:
    """Close an investigation run and persist an auto-generated summary artifact.

    Idempotent: if the run is already closed a summary artifact is still
    generated and returned (useful for re-generating the PDF).

    Status transitions: ``running | completed | failed`` → ``closed``
    """
    # Concurrent closes must agree on which request first closed the run.
    run = await _fetch_run(db, run_id, current_user.tenant_id, for_update=True)
    operation = "regenerate_summary" if run.status == "closed" else "close"

    # Load all events for summary generation
    events_result = await db.execute(
        select(InvestigationEvent).where(InvestigationEvent.run_id == run_id).order_by(InvestigationEvent.seq.asc())
    )
    events = list(events_result.scalars().all())

    summary_md = _build_summary_markdown(run, events, body.analyst_note, await resolve_branding(db, current_user.tenant_id))
    encoded = summary_md.encode()
    sha = hashlib.sha256(encoded).hexdigest()

    artifact = InvestigationArtifact(
        run_id=run_id,
        tenant_id=current_user.tenant_id,
        kind="investigation-summary",
        content=summary_md,
        sha256=sha,
        size_bytes=len(encoded),
    )
    db.add(artifact)

    # Transition status to closed
    run.status = "closed"
    run.completed_at = run.completed_at or datetime.now(UTC)

    await db.flush()
    artifact_id = artifact.id
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=None if current_user.role == "api_service" else current_user.user_id,
        actor_email=current_user.email,
        api_key_prefix=current_user.api_key_prefix,
        action="investigation.close",
        resource="investigation_run",
        resource_id=str(run_id),
        changes={"operation": operation, "artifact_id": str(artifact_id)},
        request=request,
    )
    await db.commit()

    return ClosedSummary(
        run_id=run_id,
        status="closed",
        artifact_id=artifact_id,
        summary_markdown=summary_md,
    )


async def _audit_export(
    db: TenantDBSession,
    current_user: AuthUser,
    request: Request,
    run_id: uuid.UUID,
    export_format: Literal["summary.pdf", "bundle.json"],
) -> None:
    """Record file generation without copying investigation contents into the log."""
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=None if current_user.role == "api_service" else current_user.user_id,
        actor_email=current_user.email,
        api_key_prefix=current_user.api_key_prefix,
        action="investigation.export",
        resource="investigation_run",
        resource_id=str(run_id),
        changes={"format": export_format},
        request=request,
    )
    # Release the tenant's audit chain lock before streaming the file.
    await db.commit()


@router.get("/{run_id}/summary.pdf")
async def export_summary_pdf(
    run_id: uuid.UUID,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> StreamingResponse:
    """Stream the investigation summary as a PDF.

    Looks for the most recent ``investigation-summary`` artifact. If none
    exists yet the caller should ``POST /close`` first. The PDF is generated
    server-side using pure-Python ``reportlab`` so there are no browser or
    headless-Chrome dependencies.
    """
    await _fetch_run(db, run_id, current_user.tenant_id)

    # Fetch most recent summary artifact
    q = (
        select(InvestigationArtifact)
        .where(
            InvestigationArtifact.run_id == run_id,
            InvestigationArtifact.kind == "investigation-summary",
        )
        .order_by(InvestigationArtifact.created_at.desc())
        .limit(1)
    )
    art = (await db.execute(q)).scalar_one_or_none()
    if art is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No summary artifact found. POST /close first to generate one.",
        )

    pdf_bytes = _render_pdf(art.content or "", str(run_id), await resolve_branding(db, current_user.tenant_id))
    filename = f"investigation-{run_id}.pdf"
    response = StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
    await _audit_export(db, current_user, request, run_id, "summary.pdf")
    return response


def _render_pdf(markdown_text: str, run_id: str, branding: Branding | None = None) -> bytes:
    """Render Markdown text to a minimal PDF using reportlab.

    Falls back to a plain-text PDF if reportlab is not installed so the
    endpoint never 500s in environments that haven't installed the optional
    dependency.

    The brand lines are drawn rather than referenced: reportlab has no HTML
    model, so there is nowhere to put a logo without an image file on disk.
    A managed customer reading this export sees their provider's name and
    support contact, which is the part of white-label that matters on a
    document forwarded outside the SOC.
    """
    brand = branding or DEFAULT_BRANDING
    support = brand.support_url or brand.support_email
    try:
        from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
        from reportlab.lib.styles import getSampleStyleSheet  # type: ignore[import-untyped]
        from reportlab.lib.units import cm  # type: ignore[import-untyped]
        from reportlab.platypus import (  # type: ignore[import-untyped]
            Paragraph,
            SimpleDocTemplate,
            Spacer,
        )

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
        )
        styles = getSampleStyleSheet()
        story = []
        # reportlab's `Paragraph` parses a mini-markup, so an operator-supplied
        # product name containing `<` would either break the parse or inject
        # into it. Escaped for the same reason every other renderer escapes it.
        story.append(
            Paragraph(
                f"<font size='8' color='{brand.primary_color}'>{escape(brand.product_name).upper()}</font>",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.3 * cm))

        for line in markdown_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("# "):
                story.append(Paragraph(stripped[2:], styles["Title"]))
            elif stripped.startswith("## "):
                story.append(Spacer(1, 0.3 * cm))
                story.append(Paragraph(stripped[3:], styles["Heading2"]))
            elif stripped.startswith("| "):
                # Render table rows as monospace for readability
                story.append(Paragraph(f"<font name='Courier' size='8'>{stripped}</font>", styles["Normal"]))
            elif stripped.startswith("- "):
                story.append(Paragraph(f"• {stripped[2:]}", styles["Normal"]))
            elif stripped.startswith("*") and stripped.endswith("*"):
                story.append(Spacer(1, 0.2 * cm))
                story.append(Paragraph(f"<i>{stripped.strip('*')}</i>", styles["Normal"]))
            elif stripped:
                story.append(Paragraph(stripped, styles["Normal"]))
            else:
                story.append(Spacer(1, 0.2 * cm))

        story.append(Spacer(1, 0.6 * cm))
        footer = escape(brand.footer_text) + (f"<br/>Support: {escape(support)}" if support else "")
        story.append(Paragraph(f"<font size='7' color='#94a3b8'>{footer}</font>", styles["Normal"]))

        doc.build(story)
        return buf.getvalue()

    except ImportError:
        # reportlab not installed — emit a plain-text PDF-like fallback. The
        # brand lines are repeated here so the two paths do not disagree about
        # whose document this is.
        header = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        body = f"{brand.product_name}\n\n{markdown_text}\n\n{brand.footer_text}\n".encode(errors="replace")
        return header + body


# ---------------------------------------------------------------------------
# Evidence bundle export (parity 3.7)
# ---------------------------------------------------------------------------


@router.get("/{run_id}/bundle")
async def export_evidence_bundle(
    run_id: uuid.UUID,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> Response:
    """Export this investigation as a signed, replayable evidence bundle.

    Two exports of one run produce identical bytes, so an auditor can
    diff them, re-hash them, and check the signature without trusting
    this endpoint. Prompts travel as digests rather than text, because a
    bundle is the artefact most likely to leave the customer's control
    and a prompt carries their hostnames and usernames.

    Served as a download rather than JSON so what the auditor verifies is
    the same byte sequence the signature was computed over. A client that
    re-serialised a parsed body would change the bytes and the signature
    would stop matching for a reason nobody could see.
    """
    run = await _fetch_run(db, run_id, current_user.tenant_id)

    events = (
        (await db.execute(select(InvestigationEvent).where(InvestigationEvent.run_id == run_id).order_by(InvestigationEvent.seq)))
        .scalars()
        .all()
    )
    artifacts = (await db.execute(select(InvestigationArtifact).where(InvestigationArtifact.run_id == run_id))).scalars().all()

    # When the run is tied to a case that carries resolution facts or
    # a root-cause record, the customer-facing summary rides in the bundle.
    resolution_summary = None
    try:
        case_uuid = uuid.UUID(str(run.case_id or ""))
    except (ValueError, AttributeError, TypeError):
        case_uuid = None
    if case_uuid is not None:
        case_row = (
            await db.execute(
                text("SELECT title FROM aisoc_cases WHERE id = :cid AND tenant_id = :tid"),
                {"cid": str(case_uuid), "tid": str(current_user.tenant_id)},
            )
        ).fetchone()
        if case_row is not None:
            facts = await case_resolution.fetch_facts(db, current_user.tenant_id, case_uuid)
            record = await case_root_cause.fetch_record(db, tenant_id=current_user.tenant_id, case_id=case_uuid)
            if facts is not None or record is not None:
                resolution_summary = case_resolution.build_resolution_summary(
                    case_title=str(case_row.title), facts=facts, root_cause=record
                )

    bundle = build_bundle(
        run={c.name: getattr(run, c.name, None) for c in run.__table__.columns},
        events=[{c.name: getattr(e, c.name, None) for c in e.__table__.columns} for e in events],
        artifacts=[{c.name: getattr(a, c.name, None) for c in a.__table__.columns} for a in artifacts],
        # Approvals live in the actions service rather than this schema.
        # An empty list is honest: this bundle records none, which is a
        # different statement from "none were required" and is why the
        # field is present and empty rather than omitted.
        approvals=[],
        resolution_summary=resolution_summary,
        signing_key=settings.SECRET_KEY,
        authority_uid=settings.EVIDENCE_AUTHORITY_UID or None,
    )
    if settings.EVIDENCE_SIGNER_URL:
        # Fail rather than export HMAC-only: a deployment that promised a
        # public-key signature and dropped it would mislead exactly the
        # verifier who relies on it. The signer's key is pinned, so a
        # missing pin or a signer answering with another key fails too.
        try:
            pin = signer_pin(settings.EVIDENCE_SIGNER_KEY_UID, settings.EVIDENCE_SIGNER_PUBLIC_KEY)
            bundle = await countersign(bundle, HttpEvidenceSigner(settings.EVIDENCE_SIGNER_URL), pin=pin)
        except SignerError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"the evidence signer could not sign this bundle: {exc}",
            ) from exc

    response = Response(
        content=serialize_bundle(bundle),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{bundle_filename(run_id)}"'},
    )
    await _audit_export(db, current_user, request, run_id, "bundle.json")
    return response
