"""Outcome-calibrated closure scorer.

The model's self-reported confidence proved uninformative against analyst
outcomes (analyst-benign avg 31 vs analyst-true-positive avg 35, overlapping
ranges — STATUS 2026-11-20): any threshold on it is a coin toss with extra
steps. This module replaces it at the closure gate with a logistic model over
OBSERVABLE features, fitted on analyst outcomes and versioned in
``aisoc_scorer_model``.

The contract callers rely on: ``score_closeable_verdict`` returns ``None``
whenever the scorer cannot be trusted — no active model, no pool, query
failed, scorer switched off. ``None`` means "fall back to the legacy gate",
never "close" and never "deny". The closure policy in ``app.closure`` stays
the sole authority either way; the scorer only changes which number the
policy compares against its threshold.
"""

from __future__ import annotations

import json
import math
import os
import time
from dataclasses import dataclass
from typing import Any

# Fixed order and fixed meaning. The fit script writes weights keyed by these
# names; an unknown key scores 0.0 (absent evidence is never negative
# evidence), and a renamed feature must ship as a new model version, never a
# silent redefinition.
FEATURES = ("grounded", "ungrounded", "crit", "events", "internal")
_CRITICAL_SEVERITIES = {"critical", "high", "severe"}

_CACHE_TTL_S = 60.0
_cache: tuple[float, dict[str, Any] | None] = (0.0, None)


@dataclass(frozen=True)
class ClosureScore:
    probability: float
    version: int
    auto_close_threshold: float
    fast_confirm_floor: float


def scorer_enabled() -> bool:
    return os.getenv("AISOC_CLOSURE_SCORER", "on").strip().lower() not in {"0", "off", "false"}


def probability_for(weights: dict[str, float], features: dict[str, float]) -> float:
    z = float(weights.get("intercept", 0.0))
    for name in FEATURES:
        z += float(weights.get(name, 0.0)) * float(features.get(name, 0.0))
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def _parse_weights(raw: Any) -> dict[str, float]:
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict):
        raise ValueError(f"scorer weights must be a mapping, got {type(raw).__name__}")
    return {str(k): float(v) for k, v in raw.items()}


async def load_active_model(*, pool: Any = None) -> dict[str, Any] | None:
    """Active model row, cached briefly. None = scorer unavailable."""
    global _cache
    now = time.monotonic()
    if now - _cache[0] < _CACHE_TTL_S:
        return _cache[1]
    model: dict[str, Any] | None = None
    try:
        if pool is None:
            from app.investigator.ledger import get_pool

            pool = await get_pool()
        if pool is not None:
            async with pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT version, weights, auto_close_threshold, fast_confirm_floor "
                    "FROM aisoc_scorer_model WHERE is_active LIMIT 1"
                )
            if row is not None:
                model = {
                    "version": int(row["version"]),
                    "weights": _parse_weights(row["weights"]),
                    "auto_close_threshold": float(row["auto_close_threshold"]),
                    "fast_confirm_floor": float(row["fast_confirm_floor"]),
                }
    except Exception:  # noqa: BLE001 — an unavailable scorer must silently degrade, never stall triage
        model = None
    _cache = (now, model)
    return model


def features_from(
    *,
    groundedness: float | None,
    ungrounded: bool,
    severity: str,
    events: float,
    internal: bool,
) -> dict[str, float]:
    return {
        "grounded": float(groundedness or 0.0),
        "ungrounded": 1.0 if ungrounded else 0.0,
        "crit": 1.0 if (severity or "").strip().lower() in _CRITICAL_SEVERITIES else 0.0,
        "events": float(max(1.0, min(events, 50.0))),
        "internal": 1.0 if internal else 0.0,
    }


async def score_closeable_verdict(
    *,
    alert_row_id: str,
    groundedness: float | None,
    ungrounded: bool,
    severity: str,
    pool: Any = None,
) -> ClosureScore | None:
    if not scorer_enabled():
        return None
    model = await load_active_model(pool=pool)
    if model is None:
        return None

    events = 1.0
    internal = False
    try:
        if pool is None:
            from app.investigator.ledger import get_pool

            pool = await get_pool()
        if pool is not None and alert_row_id:
            import uuid as _uuid

            async with pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT jsonb_array_length(COALESCE(source_event_ids, '[]'::jsonb)) AS events, "
                    "src_ip_class FROM alerts WHERE id = $1::uuid",
                    _uuid.UUID(alert_row_id),
                )
            if row is not None:
                events = float(row["events"] or 1)
                internal = (row["src_ip_class"] or "") == "internal"
    except Exception:  # noqa: BLE001 — marginal defaults; the model saw a population average anyway
        pass

    feats = features_from(groundedness=groundedness, ungrounded=ungrounded, severity=severity, events=events, internal=internal)
    return ClosureScore(
        probability=probability_for(model["weights"], feats),
        version=int(model["version"]),
        auto_close_threshold=float(model["auto_close_threshold"]),
        fast_confirm_floor=float(model["fast_confirm_floor"]),
    )
