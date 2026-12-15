"""Investigation cost telemetry — what a run spent, and how that is known.

Tracks token usage, model calls, latency, and USD cost per run. Persists
aggregates to PostgreSQL (best-effort) and emits structlog events that feed
the cost dashboard and the SOC metrics dashboard.

Every dollar figure here carries its provenance
-----------------------------------------------
This module used to price a call by looking its **model name** up in a table
of hosted list prices. The name it looked up was an ``aisoc-<role>`` alias,
which is not a model — it is a label the LiteLLM gateway resolves to one. No
alias is in the table, so every call fell through to a ``(0.001, 0.002)``
default: a price nobody charges, for a model nobody named. A 903-token
completion on an operator's own hardware was reported as
``total_cost_usd=0.000999``, and that number reached the cost dashboard, the
per-run ledger, and the budget circuit breaker, which trips at
``AISOC_BUDGET_HARD_USD`` and would have degraded a working local deployment
to deterministic-only over money that was never spent.

A call is now booked under exactly one of three provenances, and the counts
travel with the sums everywhere:

``GATEWAY`` — gateway-reported
    The gateway reported the cost on the response headers. It resolved the
    alias and applied its configured accounting, including prompt caching.
    This is a reported cost, not an independently reconciled provider invoice.
    It can legitimately be ``0.0`` for a local model: a reported zero, not an
    absent measurement.

``LIST_PRICE_ESTIMATE`` — estimated, and labelled as such on every surface
    No gateway figure, but the concrete model is one this table has a public
    list price for. Only ever keyed on a **concrete** requested or resolved
    model id, never on an alias alone.

``UNPRICED`` — not measured
    Neither of the above. Reported as *not measured*, never as zero. Following
    the precedent set for MTTR (``services/api/app/api/v1/endpoints/metrics.py``),
    where a mean over zero rows was shipping as a confident ``0.0`` until the
    sample count travelled with it.

There is deliberately no "total cost" that mixes measured with estimated
money: a single number cannot be labelled two ways, and un-labelling an
estimate by adding it to a measurement is the defect one level up.

Usage::

    from app.core.cost_telemetry import CostTracker

    async with CostTracker(run_id="r1", tenant_id="t1") as tracker:
        result = await llm_call(...)
        tracker.record(
            model="aisoc-triage",
            prompt_tokens=..., completion_tokens=..., latency_ms=...,
            gateway_cost=extract_gateway_cost(result),   # None => not measured
        )
    # On __aexit__, aggregates are flushed to DB.
"""

from __future__ import annotations

import asyncio
import contextvars
import os
import time
from dataclasses import dataclass, field
from typing import Any

import structlog

from app.core.gateway_cost import GatewayCost, extract_gateway_cost
from app.core.model_attribution import ATTRIBUTION_GATEWAY_HEADER, extract_serving_attribution
from app.core.schema_bootstrap import ensure_columns, ensure_table
from app.core.token_usage import extract_token_usage

logger = structlog.get_logger()

# ---------------------------------------------------------------------------
# Active-tracker context variable
# ---------------------------------------------------------------------------
# LangGraph threads the agent state through its nodes as a plain dict, so we
# cannot pass a CostTracker via the call signature without rewriting every
# agent. A contextvar lets each agent look up the tracker bound by its caller
# (the orchestrator) without changing the graph schema.

_current_tracker: contextvars.ContextVar[CostTracker | None] = contextvars.ContextVar(
    "aisoc_cost_tracker",
    default=None,
)


def current_cost_tracker() -> CostTracker | None:
    """Return the cost tracker bound to the current async context, if any."""
    return _current_tracker.get()


# ---------------------------------------------------------------------------
# Cost provenance
# ---------------------------------------------------------------------------

#: The gateway reported what the call cost under its configured accounting;
#: ``0.0`` is a reported zero (a local model), not a missing figure.
GATEWAY = "gateway"

#: Re-priced from a public list price for a concrete model. An approximation,
#: and labelled as one on every surface it reaches.
LIST_PRICE_ESTIMATE = "list_price_estimate"

#: Neither available. Reported as "not measured", never as zero.
UNPRICED = "unpriced"

COST_SOURCES = (GATEWAY, LIST_PRICE_ESTIMATE, UNPRICED)


# ---------------------------------------------------------------------------
# Public list pricing (USD per 1 k tokens, input / output)
#
# Keys are **concrete model ids**. There is deliberately no default entry: a
# model absent from this table has no known price, and inventing one is the
# defect this module was rewritten to remove. A gateway alias is never a key
# here and can never become one — see ``_estimate_cost``.
# ---------------------------------------------------------------------------
_PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o": (0.0025, 0.01),
    "gpt-4o-mini": (0.00015, 0.0006),
    "gpt-4-turbo": (0.01, 0.03),
    "gpt-4": (0.03, 0.06),
    "gpt-3.5-turbo": (0.0005, 0.0015),
    "claude-3-5-sonnet-20241022": (0.003, 0.015),
    "claude-sonnet-4-6": (0.003, 0.015),
    "claude-3-opus-20240229": (0.015, 0.075),
    "claude-3-haiku-20240307": (0.00025, 0.00125),
    "gemini-1.5-pro": (0.00125, 0.005),
    "gemini-1.5-flash": (0.000075, 0.0003),
}

# USD per 1k tokens: cache read, five-minute write, one-hour write.
# Explicit model rates, never a universal cache discount. Unsupported cache
# pricing stays unknown. Sources and version boundaries are in
# docs/research/investigation-cost-accounting.md.
_CACHE_PRICING: dict[str, tuple[float, float | None, float | None]] = {
    "gpt-4o": (0.00125, None, None),
    "gpt-4o-mini": (0.000075, None, None),
    "claude-sonnet-4-6": (0.0003, 0.00375, 0.006),
}

#: Shape of a logical task alias. An alias is resolved by the gateway and
#: carries no price of its own, so it is refused as a pricing key outright
#: rather than being allowed to miss the table and take a default.
_GATEWAY_ALIAS_PREFIX = "aisoc-"


def _price_key(model: str | None) -> str | None:
    """The table key for ``model``, or ``None`` if it cannot be priced.

    Only the model's own provider prefix is accepted. A similarly named model
    hosted on another platform does not inherit direct-provider prices.
    """
    name = (model or "").strip().lower()
    if not name or name.startswith(_GATEWAY_ALIAS_PREFIX):
        return None
    if name in _PRICING:
        return name
    provider, separator, bare = name.partition("/")
    expected = "openai" if bare.startswith("gpt-") else "anthropic" if bare.startswith("claude-") else "gemini"
    return bare if separator and provider == expected and bare in _PRICING else None


def _estimate_cost(
    model: str | None,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    cache_read_tokens: int | None = None,
    cache_creation_tokens: int | None = None,
    cache_creation_5m_tokens: int | None = None,
    cache_creation_1h_tokens: int | None = None,
) -> float | None:
    """List-price estimate for ``model``, or ``None`` when it has no known price.

    ``None`` is the whole point. The previous version returned a number
    unconditionally, so "we know this model's price" and "we guessed" were
    indistinguishable by the time the figure reached a dashboard.
    """
    key = _price_key(model)
    if key is None:
        return None
    in_price, out_price = _PRICING[key]
    read, write = cache_read_tokens or 0, cache_creation_tokens or 0
    if min(prompt_tokens, completion_tokens, read, write) < 0 or read + write > prompt_tokens:
        return None
    cache_cost = 0.0
    if read or write:
        rates = _CACHE_PRICING.get(key)
        if rates is None:
            return None
        read_price, short_price, long_price = rates
        cache_cost = read * read_price
        if write:
            short, long = cache_creation_5m_tokens, cache_creation_1h_tokens
            if short is None or long is None or min(short, long) < 0 or short + long != write:
                return None
            if short_price is None or long_price is None:
                return None
            cache_cost += short * short_price + long * long_price
    return ((prompt_tokens - read - write) * in_price + cache_cost + completion_tokens * out_price) / 1000


# ---------------------------------------------------------------------------
# Per-call record
# ---------------------------------------------------------------------------


@dataclass
class CallRecord:
    """One LLM call, with what it cost and how that is known.

    ``cost_usd`` is ``None`` when ``cost_source`` is :data:`UNPRICED`. It is
    never silently zero: a caller that wants to add these up must decide what
    to do about the calls nobody can price.
    """

    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    cost_usd: float | None = None
    cost_source: str = UNPRICED
    #: The model that actually served the call, when some party named it. The
    #: alias asked for is not the model billed, and only this answers "billed
    #: for what". Never a copy of ``model``: an unattributed call keeps
    #: ``None`` here — see :mod:`app.core.model_attribution`.
    resolved_model: str | None = None
    #: Who named ``resolved_model``: ``gateway_header`` (the gateway said what
    #: it routed to — verified), ``response_body`` (the serving endpoint named
    #: itself — self-reported), or ``None`` when nobody did.
    attribution_source: str | None = None
    #: The backend's configuration fingerprint, when it published one.
    system_fingerprint: str | None = None
    #: Correlates with the gateway's own ``/spend/logs`` entry.
    call_id: str | None = None
    tool: str | None = None
    step: str | None = None
    gateway_cost: GatewayCost | None = None
    cache_read_tokens: int | None = None
    cache_creation_tokens: int | None = None
    cache_creation_5m_tokens: int | None = None
    cache_creation_1h_tokens: int | None = None
    cache_read_cost_usd: float | None = None
    cache_creation_cost_usd: float | None = None
    usage_supports_estimate: bool = True
    #: True once this record has been committed to ``aisoc_run_costs``. Set only
    #: after its group's transaction commits, so a failed or cancelled write
    #: leaves it pending and the next flush sends it exactly once.
    flushed: bool = False

    def __post_init__(self) -> None:
        gateway = self.gateway_cost
        if gateway is not None:
            self.cost_usd = gateway.cost_usd
            self.cost_source = GATEWAY
            if self.resolved_model is None and gateway.resolved_model:
                self.resolved_model = gateway.resolved_model
                self.attribution_source = self.attribution_source or ATTRIBUTION_GATEWAY_HEADER
            self.call_id = self.call_id or gateway.call_id
            self.cache_read_cost_usd = gateway.cache_read_cost_usd
            self.cache_creation_cost_usd = gateway.cache_creation_cost_usd
            return
        # No gateway figure. An estimate is allowed only against a concrete
        # model id — preferring what the gateway said it resolved to, since
        # that is the thing that would actually have been billed.
        estimate = (
            _estimate_cost(
                self.resolved_model or self.model,
                self.prompt_tokens,
                self.completion_tokens,
                cache_read_tokens=self.cache_read_tokens,
                cache_creation_tokens=self.cache_creation_tokens,
                cache_creation_5m_tokens=self.cache_creation_5m_tokens,
                cache_creation_1h_tokens=self.cache_creation_1h_tokens,
            )
            if self.usage_supports_estimate
            else None
        )
        if estimate is None:
            self.cost_usd = None
            self.cost_source = UNPRICED
        else:
            self.cost_usd = estimate
            self.cost_source = LIST_PRICE_ESTIMATE

    @property
    def is_measured(self) -> bool:
        return self.cost_source == GATEWAY

    @property
    def is_estimated(self) -> bool:
        return self.cost_source == LIST_PRICE_ESTIMATE


@dataclass(frozen=True)
class CostSummary:
    """A run's spend and the provenance of it, as one value.

    Exists so callers pass the whole picture around rather than a bare float.
    A single ``cost_usd: float = 0.0`` parameter is what let an unmeasured run
    be persisted, traced and budgeted as a free one — the default was
    indistinguishable from a measurement of zero at every call site.
    """

    measured_usd: float | None = None
    measured_calls: int = 0
    estimated_usd: float | None = None
    estimated_calls: int = 0
    unpriced_calls: int = 0

    #: The serving models some party named, when any did. Empty means either
    #: no model call was placed on this run — the honest answer for the
    #: deterministic tier — or calls were placed and nobody named the server,
    #: which ``attribution_sources`` distinguishes. Replay records it per
    #: decision so a report names the model it graded.
    resolved_models: tuple[str, ...] = ()

    #: How many calls each attribution source vouched for:
    #: ``{"gateway_header": n, "response_body": m}``. Empty when no call was
    #: attributed. The counts are what lets a run-level provenance status be
    #: computed honestly — "72 calls, 72 attributed by the body" is a
    #: different claim from "72 calls, none attributed", and ``resolved_models``
    #: alone cannot carry the difference.
    attribution_sources: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_tracker(cls, tracker: CostTracker) -> CostSummary:
        return cls(
            measured_usd=tracker.measured_cost_usd,
            measured_calls=tracker.measured_call_count,
            estimated_usd=tracker.estimated_cost_usd,
            estimated_calls=tracker.estimated_call_count,
            unpriced_calls=tracker.unpriced_call_count,
            resolved_models=tracker.resolved_models,
            attribution_sources=tracker.attribution_sources,
        )


# ---------------------------------------------------------------------------
# DB persistence
# ---------------------------------------------------------------------------

_POOL: Any = None
_CACHE_COLUMNS_AVAILABLE = True
_MIXED_COLUMN_AVAILABLE = True

_CACHE_COUNTERS = {
    "cache_read_tokens": "cache_read_token_call_count",
    "cache_creation_tokens": "cache_creation_token_call_count",
    "cache_read_cost_usd": "cache_read_cost_call_count",
    "cache_creation_cost_usd": "cache_creation_cost_call_count",
}


def _cache_summary(records: list[CallRecord]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for value_name, count_name in _CACHE_COUNTERS.items():
        values = [value for record in records if (value := getattr(record, value_name)) is not None]
        result[value_name] = sum(values) if values else None
        result[count_name] = len(values)
    return result


#: Only used when the table is genuinely absent — normally it arrives with
#: ``services/api/migrations/020_soc_metrics_h2.sql``, which also gives it the
#: RLS policy this copy cannot.
_RUN_COSTS_DDL = """
CREATE TABLE IF NOT EXISTS aisoc_run_costs (
    run_id          TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    model           TEXT,
    total_prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    total_completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_cost_usd  DOUBLE PRECISION NOT NULL DEFAULT 0,
    total_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    call_count      INTEGER NOT NULL DEFAULT 0,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, tenant_id, model)
);
CREATE INDEX IF NOT EXISTS aisoc_run_costs_tenant_run
    ON aisoc_run_costs (tenant_id, run_id);
"""

#: The columns ``_RUN_COSTS_PROVENANCE_DDL`` adds, listed so the writer can
#: ask whether they are there before asking for the privilege to add them.
_RUN_COSTS_PROVENANCE_COLUMNS = (
    "measured_cost_usd",
    "measured_call_count",
    "estimated_cost_usd",
    "estimated_call_count",
    "unpriced_call_count",
    "resolved_model",
)

#: Cost provenance, added by ``services/api/migrations/063_cost_provenance.sql``.
#: Applied here too because this writer has to run against a database whose
#: migrations it does not own, and a write that silently drops the provenance
#: columns would leave every new row indistinguishable from the pre-provenance
#: rows it exists to separate. Idempotent, and a no-op where 063 already ran.
_RUN_COSTS_PROVENANCE_DDL = """
ALTER TABLE aisoc_run_costs
    ADD COLUMN IF NOT EXISTS measured_cost_usd    DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS measured_call_count  INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS estimated_cost_usd   DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS estimated_call_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS unpriced_call_count  INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS resolved_model       TEXT;
"""

# Migration 185 supplies these for DML-only runtime roles. A missing migration
# must not prevent the legacy totals from being persisted during an upgrade.
_RUN_COSTS_CACHE_COLUMNS = (
    "total_cache_read_tokens",
    "total_cache_creation_tokens",
    "cache_read_token_call_count",
    "cache_creation_token_call_count",
    "cache_read_cost_usd",
    "cache_creation_cost_usd",
    "cache_read_cost_call_count",
    "cache_creation_cost_call_count",
)
_RUN_COSTS_CACHE_DDL = """
ALTER TABLE aisoc_run_costs
    ADD COLUMN IF NOT EXISTS total_cache_read_tokens BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_cache_creation_tokens BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_read_token_call_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_creation_token_call_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_read_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_creation_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_read_cost_call_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cache_creation_cost_call_count INTEGER NOT NULL DEFAULT 0;
"""


#: TRUE when the calls booked into a row were served by more than one model;
#: FALSE when they were all served by one; NULL for rows written before this
#: column existed (unknown, not proven single-model). See migration 185.
_RUN_COSTS_MIXED_COLUMNS = ("served_models_mixed",)
_RUN_COSTS_MIXED_DDL = """
ALTER TABLE aisoc_run_costs
    ADD COLUMN IF NOT EXISTS served_models_mixed BOOLEAN;
"""


async def _get_pool() -> Any | None:
    global _POOL, _CACHE_COLUMNS_AVAILABLE, _MIXED_COLUMN_AVAILABLE
    if _POOL is not None:
        return _POOL
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        return None
    try:
        import asyncpg  # type: ignore[import]

        pool = await asyncpg.create_pool(
            dsn.replace("postgresql+asyncpg://", "postgresql://").replace("postgres+asyncpg://", "postgresql://"),
            min_size=1,
            max_size=2,
        )
        async with pool.acquire() as conn:
            # Probe before creating: the runtime role holds DML only, and
            # `CREATE TABLE IF NOT EXISTS` checks the schema ACL before the
            # existence test, so it raises even when the table is there. See
            # app/core/schema_bootstrap.py.
            if not await ensure_table(conn, "aisoc_run_costs", _RUN_COSTS_DDL):
                await pool.close()
                return None
            # Probe before altering, for the same reason as the table above:
            # ownership is checked before `IF NOT EXISTS`, so this raised
            # `must be owner of table aisoc_run_costs` on every run against a
            # database where all six columns were already present and being
            # written. `ensure_columns` reports only when they are genuinely
            # absent, and never fails the run either way — the token counts
            # still land, and a dashboard stuck on "not measured" is
            # diagnosable from the message it now prints.
            await ensure_columns(conn, "aisoc_run_costs", _RUN_COSTS_PROVENANCE_COLUMNS, _RUN_COSTS_PROVENANCE_DDL)
            _CACHE_COLUMNS_AVAILABLE = await ensure_columns(conn, "aisoc_run_costs", _RUN_COSTS_CACHE_COLUMNS, _RUN_COSTS_CACHE_DDL)
            _MIXED_COLUMN_AVAILABLE = await ensure_columns(conn, "aisoc_run_costs", _RUN_COSTS_MIXED_COLUMNS, _RUN_COSTS_MIXED_DDL)
        _POOL = pool
        return _POOL
    except Exception as exc:
        logger.debug("cost_telemetry.db_unavailable", error=str(exc))
        return None


async def _flush_to_db(
    run_id: str,
    tenant_id: str,
    records: list[CallRecord],
) -> None:
    """Write every record not yet committed for ``run_id`` into ``aisoc_run_costs``.

    Records are grouped by model label and each group is one
    transaction: its mixed-model mark, its additive upsert and its cache update
    commit together or not at all. A record is marked ``flushed`` as soon as its
    group's commit returns, before the connection is released, so a failed or
    cancelled write leaves that group pending and the next flush sends it, while
    an error returning the connection afterwards cannot cause a second write.
    Records already marked are skipped. The one case that can still add a record
    twice is a commit the database accepted but never acknowledged to this
    process; see docs/research/investigation-cost-accounting.md.
    """
    pending = [record for record in records if not record.flushed]
    if not pending:
        return
    pool = await _get_pool()
    if pool is None:
        return

    # Aggregate by model
    by_model: dict[str, dict] = {}
    for r in pending:
        m = by_model.setdefault(
            r.model,
            {
                "prompt": 0,
                "completion": 0,
                "measured": 0.0,
                "measured_calls": 0,
                "estimated": 0.0,
                "estimated_calls": 0,
                "unpriced_calls": 0,
                "latency": 0.0,
                "calls": 0,
                "resolved": None,
                "served": set(),
                "unattributed": 0,
                "records": [],
            },
        )
        m["prompt"] += r.prompt_tokens
        m["completion"] += r.completion_tokens
        m["latency"] += r.latency_ms
        m["calls"] += 1
        m["records"].append(r)
        if r.is_measured:
            m["measured"] += r.cost_usd or 0.0
            m["measured_calls"] += 1
        elif r.is_estimated:
            m["estimated"] += r.cost_usd or 0.0
            m["estimated_calls"] += 1
        else:
            m["unpriced_calls"] += 1
        if r.resolved_model:
            m["served"].add(r.resolved_model)
            if not m["resolved"]:
                m["resolved"] = r.resolved_model
        else:
            m["unattributed"] += 1

    for model, agg in by_model.items():
        # The label is one value per row, but the calls may have been served by
        # different models (for example after a gateway fallback). Record that
        # fact rather than letting the first label stand for all of them.
        # Tri-state. TRUE: two or more served models were named. FALSE: every call
        # in the group was attributed and one model served them. NULL: a call carried
        # no attribution, so a single served model is not proven.
        mixed: bool | None
        if len(agg["served"]) > 1:
            mixed = True
        elif agg["unattributed"] == 0:
            mixed = False
        else:
            mixed = None
        cache = _cache_summary(agg["records"])
        try:
            async with pool.acquire() as conn:
                async with conn.transaction():
                    if _MIXED_COLUMN_AVAILABLE:
                        # Runs before the upsert so it sees the row's previous label.
                        # A row created here starts with the flag; an existing NULL
                        # (written before the column) stays unknown unless this flush
                        # itself proves two served models.
                        await conn.execute(
                            """
                            INSERT INTO aisoc_run_costs (run_id, tenant_id, model, resolved_model, served_models_mixed)
                            VALUES ($1, $2, $3, $4, $5)
                            ON CONFLICT (run_id, tenant_id, model) DO UPDATE
                                SET served_models_mixed = CASE
                                    WHEN aisoc_run_costs.served_models_mixed IS TRUE THEN TRUE
                                    WHEN EXCLUDED.served_models_mixed IS TRUE THEN TRUE
                                    WHEN aisoc_run_costs.resolved_model IS NOT NULL
                                         AND EXCLUDED.resolved_model IS NOT NULL
                                         AND aisoc_run_costs.resolved_model <> EXCLUDED.resolved_model THEN TRUE
                                    WHEN EXCLUDED.served_models_mixed IS NULL THEN NULL
                                    WHEN aisoc_run_costs.served_models_mixed IS NULL THEN NULL
                                    ELSE FALSE
                                END
                            """,
                            run_id,
                            tenant_id,
                            model,
                            agg["resolved"],
                            mixed,
                        )
                    # ``total_cost_usd`` carries **measured** cost only, and the
                    # provenance columns beside it say how much of the window
                    # that covers. It cannot also carry the estimate: a column
                    # named for money cannot be labelled two ways at once, and
                    # summing a guess into a measurement is how the guess stops
                    # looking like one.
                    await conn.execute(
                        """
                        INSERT INTO aisoc_run_costs
                            (run_id, tenant_id, model,
                             total_prompt_tokens, total_completion_tokens,
                             total_cost_usd, total_latency_ms, call_count,
                             measured_cost_usd, measured_call_count,
                             estimated_cost_usd, estimated_call_count,
                             unpriced_call_count, resolved_model)
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                        ON CONFLICT (run_id, tenant_id, model) DO UPDATE
                            SET total_prompt_tokens     = aisoc_run_costs.total_prompt_tokens + EXCLUDED.total_prompt_tokens,
                                total_completion_tokens = aisoc_run_costs.total_completion_tokens + EXCLUDED.total_completion_tokens,
                                total_cost_usd          = aisoc_run_costs.total_cost_usd + EXCLUDED.total_cost_usd,
                                total_latency_ms        = aisoc_run_costs.total_latency_ms + EXCLUDED.total_latency_ms,
                                call_count              = aisoc_run_costs.call_count + EXCLUDED.call_count,
                                measured_cost_usd       = aisoc_run_costs.measured_cost_usd + EXCLUDED.measured_cost_usd,
                                measured_call_count     = aisoc_run_costs.measured_call_count + EXCLUDED.measured_call_count,
                                estimated_cost_usd      = aisoc_run_costs.estimated_cost_usd + EXCLUDED.estimated_cost_usd,
                                estimated_call_count    = aisoc_run_costs.estimated_call_count + EXCLUDED.estimated_call_count,
                                unpriced_call_count     = aisoc_run_costs.unpriced_call_count + EXCLUDED.unpriced_call_count,
                                resolved_model          = COALESCE(EXCLUDED.resolved_model, aisoc_run_costs.resolved_model),
                                recorded_at             = now()
                        """,
                        run_id,
                        tenant_id,
                        model,
                        agg["prompt"],
                        agg["completion"],
                        agg["measured"],
                        agg["latency"],
                        agg["calls"],
                        agg["measured"],
                        agg["measured_calls"],
                        agg["estimated"],
                        agg["estimated_calls"],
                        agg["unpriced_calls"],
                        agg["resolved"],
                    )
                    if _CACHE_COLUMNS_AVAILABLE:
                        # Keep both statements literal so the SQL/migration gate
                        # can validate every column. The transaction keeps cache
                        # details and legacy totals on the same set of calls.
                        await conn.execute(
                            """
                            UPDATE aisoc_run_costs SET
                                total_cache_read_tokens = total_cache_read_tokens + $4,
                                total_cache_creation_tokens = total_cache_creation_tokens + $5,
                                cache_read_token_call_count = cache_read_token_call_count + $6,
                                cache_creation_token_call_count = cache_creation_token_call_count + $7,
                                cache_read_cost_usd = cache_read_cost_usd + $8,
                                cache_creation_cost_usd = cache_creation_cost_usd + $9,
                                cache_read_cost_call_count = cache_read_cost_call_count + $10,
                                cache_creation_cost_call_count = cache_creation_cost_call_count + $11
                            WHERE run_id = $1 AND tenant_id = $2 AND model = $3
                            """,
                            run_id,
                            tenant_id,
                            model,
                            cache["cache_read_tokens"] or 0,
                            cache["cache_creation_tokens"] or 0,
                            cache["cache_read_token_call_count"],
                            cache["cache_creation_token_call_count"],
                            cache["cache_read_cost_usd"] or 0.0,
                            cache["cache_creation_cost_usd"] or 0.0,
                            cache["cache_read_cost_call_count"],
                            cache["cache_creation_cost_call_count"],
                        )
                # The transaction block exited without raising, so the database
                # holds this group. Mark it before the connection goes back to the
                # pool: handing it back can raise, and a group that is already
                # committed must not be sent again by the next flush.
                for record in agg["records"]:
                    record.flushed = True
        except Exception as exc:  # noqa: BLE001 - a failed group stays pending for the next flush
            if all(record.flushed for record in agg["records"]):
                logger.warning("cost_telemetry.release_error_after_commit", run_id=run_id, model=model, error=str(exc))
            else:
                logger.warning("cost_telemetry.flush_error", run_id=run_id, model=model, error=str(exc))


# ---------------------------------------------------------------------------
# CostTracker
# ---------------------------------------------------------------------------


@dataclass
class CostTracker:
    run_id: str
    tenant_id: str

    #: Whether :meth:`flush` may write to ``aisoc_run_costs``.
    #:
    #: Gap-closure Phase 1.2. Shadow-mode replay has to *measure* spend, because
    #: tokens, latency and measured cost are fields the replay report records
    #: per decision. It must not *persist* it: a replay of somebody's closed
    #: history is not a run their cost dashboard should bill them for, and the
    #: run ids are synthetic. Measurement and persistence were the same step
    #: until this flag, so the only way to decline the row was to decline the
    #: numbers with it.
    persist: bool = True

    _records: list[CallRecord] = field(default_factory=list, init=False)
    _start: float = field(default_factory=time.monotonic, init=False)

    _token: Any = field(default=None, init=False, repr=False)
    _flush_lock: asyncio.Lock | None = field(default=None, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    # ── In-loop budget enforcement (parity 2.6) ──────────────────────────

    @property
    def tokens_used(self) -> int:
        """Prompt plus completion tokens across every call in this run."""
        return sum(r.prompt_tokens + r.completion_tokens for r in self._records)

    @property
    def calls_made(self) -> int:
        """How many model calls this run has placed."""
        return len(self._records)

    async def __aenter__(self) -> CostTracker:
        # Bind into the current context so nested agents can find us.
        self._token = _current_tracker.set(self)
        return self

    async def __aexit__(self, *_: Any) -> None:
        self._closed = True
        try:
            await self.flush()
        finally:
            if self._token is not None:
                try:
                    _current_tracker.reset(self._token)
                except (LookupError, ValueError):
                    pass
                self._token = None

    def record(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: float,
        tool: str | None = None,
        step: str | None = None,
        gateway_cost: GatewayCost | None = None,
        resolved_model: str | None = None,
        attribution_source: str | None = None,
        system_fingerprint: str | None = None,
        cache_read_tokens: int | None = None,
        cache_creation_tokens: int | None = None,
        cache_creation_5m_tokens: int | None = None,
        cache_creation_1h_tokens: int | None = None,
        usage_supports_estimate: bool = True,
    ) -> CallRecord:
        rec = CallRecord(
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=latency_ms,
            tool=tool,
            step=step,
            gateway_cost=gateway_cost,
            resolved_model=resolved_model,
            attribution_source=attribution_source,
            system_fingerprint=system_fingerprint,
            cache_read_tokens=cache_read_tokens,
            cache_creation_tokens=cache_creation_tokens,
            cache_creation_5m_tokens=cache_creation_5m_tokens,
            cache_creation_1h_tokens=cache_creation_1h_tokens,
            usage_supports_estimate=usage_supports_estimate,
        )
        return self._add_record(rec)

    def _add_record(self, rec: CallRecord) -> CallRecord:
        self._records.append(rec)
        if self._closed:
            # Recorded after the final flush. It reaches aisoc_run_costs only if
            # flush() is called again after close, which the tracker never does.
            logger.warning(
                "cost_telemetry.record_after_close",
                run_id=self.run_id,
                model=rec.model,
                cost_source=rec.cost_source,
            )
        logger.info(
            "cost_telemetry.call",
            run_id=self.run_id,
            tenant_id=self.tenant_id,
            model=rec.model,
            resolved_model=rec.resolved_model,
            prompt_tokens=rec.prompt_tokens,
            completion_tokens=rec.completion_tokens,
            cache_read_tokens=rec.cache_read_tokens,
            cache_creation_tokens=rec.cache_creation_tokens,
            cache_read_cost_usd=rec.cache_read_cost_usd,
            cache_creation_cost_usd=rec.cache_creation_cost_usd,
            # "not_measured" rather than "0.000000": the log line is read by a
            # human deciding whether a deployment is spending money, and the
            # two answers are not the same answer.
            cost_usd=("not_measured" if rec.cost_usd is None else f"{rec.cost_usd:.6f}"),
            cost_source=rec.cost_source,
            latency_ms=f"{rec.latency_ms:.1f}",
            tool=rec.tool,
            step=rec.step,
        )
        return rec

    @property
    def measured_cost_usd(self) -> float | None:
        """Money the gateway said was spent, or ``None`` if nothing was measured.

        ``None`` and ``0.0`` are different facts: the first is "no call on this
        run reported a cost", the second is "every call that reported one
        reported zero", which is what a local model genuinely costs.
        """
        measured = [r.cost_usd or 0.0 for r in self._records if r.is_measured]
        return sum(measured) if measured else None

    @property
    def measured_call_count(self) -> int:
        return sum(1 for r in self._records if r.is_measured)

    @property
    def estimated_cost_usd(self) -> float | None:
        """List-price estimate for the calls nobody billed us for, or ``None``."""
        estimated = [r.cost_usd or 0.0 for r in self._records if r.is_estimated]
        return sum(estimated) if estimated else None

    @property
    def estimated_call_count(self) -> int:
        return sum(1 for r in self._records if r.is_estimated)

    @property
    def unpriced_call_count(self) -> int:
        return sum(1 for r in self._records if r.cost_source == UNPRICED)

    @property
    def prompt_tokens(self) -> int:
        return sum(r.prompt_tokens for r in self._records)

    @property
    def completion_tokens(self) -> int:
        return sum(r.completion_tokens for r in self._records)

    @property
    def total_tokens(self) -> int:
        return sum(r.prompt_tokens + r.completion_tokens for r in self._records)

    @property
    def total_latency_ms(self) -> float:
        return sum(r.latency_ms for r in self._records)

    @property
    def resolved_models(self) -> tuple[str, ...]:
        """Serving models some party named, sorted. Empty when none was attributed."""
        return tuple(sorted({r.resolved_model for r in self._records if r.resolved_model}))

    @property
    def attribution_sources(self) -> dict[str, int]:
        """Calls vouched for by each attribution source. Empty when none was."""
        counts: dict[str, int] = {}
        for r in self._records:
            if r.resolved_model and r.attribution_source:
                counts[r.attribution_source] = counts.get(r.attribution_source, 0) + 1
        return counts

    def summary(self) -> dict:
        """The run's spend, with the provenance of every figure in it.

        There is no ``total_cost_usd`` key by design. It used to hold a number
        composed entirely of guesses against a default price, and a consumer
        reading a key by that name has no way to ask how it was arrived at.
        Anything that needs one dollar figure should use ``measured_cost_usd``
        and say "not measured" when ``measured_call_count`` is zero.

        The prompt/completion split is rolled up alongside the total because
        every ``CallRecord`` already carries both and the summary was the only
        place the split was dropped — a consumer wanting per-investigation
        token shape had to re-estimate numbers the tracker had measured.
        """
        return {
            "run_id": self.run_id,
            "tenant_id": self.tenant_id,
            "measured_cost_usd": self.measured_cost_usd,
            "measured_call_count": self.measured_call_count,
            "estimated_cost_usd": self.estimated_cost_usd,
            "estimated_call_count": self.estimated_call_count,
            "unpriced_call_count": self.unpriced_call_count,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "total_latency_ms": self.total_latency_ms,
            "call_count": len(self._records),
            "models": list({r.model for r in self._records}),
            "resolved_models": sorted({r.resolved_model for r in self._records if r.resolved_model}),
            "attribution_sources": self.attribution_sources,
            **_cache_summary(self._records),
        }

    async def flush(self) -> None:
        summary = self.summary()
        logger.info("cost_telemetry.run_summary", **summary, persisted=self.persist)
        if not self.persist:
            return
        # Shielded: a commit the database may already have accepted must not be
        # abandoned by a cancelled caller, because the next flush would then send
        # the same records again. The write runs to its own end or to a logged failure.
        await asyncio.shield(self._flush_pending())

    async def _flush_pending(self) -> None:
        # One flush at a time per tracker, so two flushes cannot both see a
        # record as pending.
        if self._flush_lock is None:
            self._flush_lock = asyncio.Lock()
        async with self._flush_lock:
            await _flush_to_db(self.run_id, self.tenant_id, self._records)


# ---------------------------------------------------------------------------
# Helpers for extracting token usage from LLM responses
# ---------------------------------------------------------------------------


def _extract_token_usage(response: Any) -> tuple[int, int]:
    """Compatibility view of normalized prompt/completion totals."""
    usage = extract_token_usage(response)
    return usage.prompt_tokens, usage.completion_tokens


def describe_llm_call(
    response: Any,
    *,
    model: str,
    latency_ms: float,
    step: str | None = None,
    tool: str | None = None,
) -> CallRecord | None:
    """Describe a response for audit without booking another model invocation.

    Investigator stages need the same cost provenance as the wrapper, but only
    the wrapper owns accounting. A local response-cache hit has no provider
    call or cost to describe.
    """
    metadata = getattr(response, "response_metadata", None)
    if isinstance(metadata, dict) and metadata.get("aisoc_response_cache_hit") is True:
        return None
    usage = extract_token_usage(response)
    attribution = extract_serving_attribution(response, requested=model)
    return CallRecord(
        model=model,
        prompt_tokens=usage.prompt_tokens,
        completion_tokens=usage.completion_tokens,
        latency_ms=latency_ms,
        tool=tool,
        step=step,
        gateway_cost=extract_gateway_cost(response),
        resolved_model=attribution.serving_model,
        attribution_source=attribution.source,
        system_fingerprint=attribution.system_fingerprint,
        cache_read_tokens=usage.cache_read_tokens,
        cache_creation_tokens=usage.cache_creation_tokens,
        cache_creation_5m_tokens=usage.cache_creation_5m_tokens,
        cache_creation_1h_tokens=usage.cache_creation_1h_tokens,
        usage_supports_estimate=usage.supports_estimate,
    )


def record_llm_call(
    response: Any,
    *,
    model: str,
    latency_ms: float,
    step: str | None = None,
    tool: str | None = None,
) -> CallRecord | None:
    """Record an LLM call against the currently active CostTracker, if any.

    No-op when no tracker is bound. Returns the ``CallRecord`` so callers can
    persist ``cost_usd`` and ``cost_source`` into the audit log alongside the
    existing ``tokens_used`` field.

    The cost is taken off the gateway's response headers when they are there.
    They are there when the client asked for them — see
    ``INCLUDE_HEADERS_PARAM`` in :mod:`app.core.gateway_cost` and the factory
    that sets it — and absent otherwise, in which case the call is booked as
    an estimate or as not measured rather than as zero.
    """
    tracker = current_cost_tracker()
    if tracker is None:
        return None
    record = describe_llm_call(response, model=model, latency_ms=latency_ms, step=step, tool=tool)
    return tracker._add_record(record) if record is not None else None
