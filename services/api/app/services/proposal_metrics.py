"""The detection-engineering loop, measured (depth 3.7's missing half).

The governed proposal flow has run since wave 2 — gap ranking, NL propose,
replay backtest, separated approval — publishing nothing about itself. This
module computes the three figures the depth plan names, under the project's
measurement rules:

* **Acceptance** is accepted ÷ decided, with both terms in the payload.
  Undecided proposals are work in progress, not refusals, so they are not
  a denominator; zero decided proposals publishes ``rate: None`` with the
  reason, never ``0.0`` (which reads as "everything was rejected").
* **Decision latency** is measured from ``created_at`` to ``decided_at``
  over rows that carry both. A decided row missing its timestamp (legacy
  writes) is excluded from the latency set with the exclusion counted —
  a fabricated zero would drag the median toward instant.
* **Backtest noise** is the distribution of ``eval_result.backtest.hit_rate``
  over proposals that actually ran one, with that count beside the figure.
  (The backtest publishes a would-fire rate over routine history, not a
  false-positive rate — the field name keeps that distinction.)
* **Gap→proposal time is not measurable here and says so.** Coverage gaps
  are computed live from the tenant's connected sources; no gap-first-seen
  is recorded anywhere, so there is no interval to measure. Publishing a
  proxy (say, proposal age) under that name would be the fabrication the
  benchmark rules exist to prevent.

Pure over an iterable of proposal-shaped rows so the tests grade it with
doubles and the route stays a fetch-and-call.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any, Protocol


class _ProposalLike(Protocol):
    status: str
    created_at: Any
    decided_at: Any
    eval_result: dict[str, Any] | None


#: Terminal "yes" outcomes. ``approved`` is the decision; ``promoted`` is an
#: approved proposal that has also shipped — both are acceptances.
_ACCEPTED = frozenset({"approved", "promoted"})
_REJECTED = frozenset({"rejected"})

_GAP_TO_PROPOSAL_NOT_MEASURED = (
    "not measured: coverage gaps are computed live from the tenant's connected "
    "sources and no gap-first-seen is recorded anywhere, so there is no "
    "interval to measure. A proxy published under this name would be a "
    "fabrication."
)


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2:
        return round(ordered[mid], 4)
    return round((ordered[mid - 1] + ordered[mid]) / 2, 4)


def _p90(values: list[float]) -> float:
    ordered = sorted(values)
    # Nearest-rank: small sets are the norm here and interpolation would
    # publish a latency no proposal actually took.
    rank = max(1, math.ceil(0.9 * len(ordered)))
    return round(ordered[rank - 1], 4)


def compute_proposal_metrics(proposals: list[_ProposalLike] | Any) -> dict[str, Any]:
    rows = list(proposals)
    by_status = Counter(str(getattr(p, "status", "") or "unknown") for p in rows)

    accepted = sum(n for s, n in by_status.items() if s in _ACCEPTED)
    rejected = sum(n for s, n in by_status.items() if s in _REJECTED)
    decided = accepted + rejected

    acceptance: dict[str, Any] = {
        "accepted": accepted,
        "rejected": rejected,
        "decided": decided,
    }
    if decided:
        acceptance["rate"] = round(accepted / decided, 4)
    else:
        acceptance["rate"] = None
        acceptance["not_measured"] = "no proposal has been decided yet"

    latencies: list[float] = []
    missing_ts = 0
    for p in rows:
        if str(getattr(p, "status", "")) not in (_ACCEPTED | _REJECTED):
            continue
        created = getattr(p, "created_at", None)
        decided_at = getattr(p, "decided_at", None)
        if created is None or decided_at is None:
            missing_ts += 1
            continue
        latencies.append((decided_at - created).total_seconds() / 3600.0)

    latency: dict[str, Any] = {"decided": len(latencies)}
    if latencies:
        latency["median"] = _median(latencies)
        latency["p90"] = _p90(latencies)
    else:
        latency["median"] = None
        latency["p90"] = None
        latency["not_measured"] = "no decided proposal carries both timestamps"
    if missing_ts:
        latency["excluded_missing_timestamp"] = missing_ts

    hit_rates: list[float] = []
    for p in rows:
        backtest = (getattr(p, "eval_result", None) or {}).get("backtest") or {}
        rate = backtest.get("hit_rate")
        if isinstance(rate, (int, float)):
            hit_rates.append(float(rate))

    noise: dict[str, Any] = {"proposals_with_backtest": len(hit_rates)}
    if hit_rates:
        noise["median_hit_rate"] = _median(hit_rates)
        noise["max_hit_rate"] = round(max(hit_rates), 4)
    else:
        noise["median_hit_rate"] = None
        noise["max_hit_rate"] = None
        noise["not_measured"] = "no proposal has run a backtest"

    return {
        "proposals_total": len(rows),
        "by_status": dict(by_status),
        "acceptance": acceptance,
        "decision_latency_hours": latency,
        "backtest_noise": noise,
        "gap_to_proposal": {"not_measured": _GAP_TO_PROPOSAL_NOT_MEASURED},
    }
