"""Depth 3.7's missing half: the detection-engineering loop, measured.

The loop itself has run for two waves — gap ranking, NL propose, replay
backtest, separated approval — while publishing nothing about itself: not
how many proposals were accepted, not how long a decision takes, not how
noisy the drafts are on real history. A loop whose throughput nobody can
read is tuned by anecdote.

``compute_proposal_metrics`` is the pure half (route-independent, graded
here with doubles). Honesty rules carried from the eval harness:

* a rate with a zero denominator is **not measured, never 0.0** — zero
  decided proposals yields ``rate: None`` with the reason, because 0.0
  reads as "everything was rejected";
* gap→proposal time is published as *not measured* with the reason (no
  gap-first-seen exists anywhere — gaps are computed live from connected
  sources), rather than approximated by something that is not it;
* backtest noise is measured only over proposals that actually ran one,
  with that count beside the figure.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

_API_ROOT = Path(__file__).resolve().parents[1]
if str(_API_ROOT) not in sys.path:
    sys.path.insert(0, str(_API_ROOT))

from app.api.v1.endpoints.detection_proposals import router as proposals_router  # noqa: E402
from app.services.proposal_metrics import compute_proposal_metrics  # noqa: E402

_T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def _p(
    status: str,
    *,
    created_offset_h: float = 0.0,
    decided_offset_h: float | None = None,
    backtest_hit_rate: float | None = None,
) -> SimpleNamespace:
    eval_result: dict = {}
    if backtest_hit_rate is not None:
        eval_result["backtest"] = {"hit_rate": backtest_hit_rate, "events_scanned": 1000}
    return SimpleNamespace(
        status=status,
        created_at=_T0 + timedelta(hours=created_offset_h),
        decided_at=(_T0 + timedelta(hours=decided_offset_h)) if decided_offset_h is not None else None,
        eval_result=eval_result,
    )


def test_empty_is_not_measured_everywhere() -> None:
    m = compute_proposal_metrics([])
    assert m["proposals_total"] == 0
    assert m["acceptance"]["rate"] is None
    assert "no proposal has been decided" in m["acceptance"]["not_measured"]
    assert m["decision_latency_hours"]["median"] is None
    assert m["backtest_noise"]["median_hit_rate"] is None
    assert m["backtest_noise"]["proposals_with_backtest"] == 0
    # The one that can never be measured names its reason unconditionally.
    assert "gap-first-seen" in m["gap_to_proposal"]["not_measured"]


def test_acceptance_counts_only_decided_proposals() -> None:
    proposals = [
        _p("proposed"),
        _p("in_review"),
        _p("eval_passed"),
        _p("approved", decided_offset_h=4.0),
        _p("promoted", decided_offset_h=10.0),
        _p("rejected", decided_offset_h=1.0),
    ]
    m = compute_proposal_metrics(proposals)
    assert m["proposals_total"] == 6
    assert m["by_status"]["proposed"] == 1
    acc = m["acceptance"]
    # approved + promoted are the accepted outcomes; undecided rows are not
    # a denominator — they are work in progress, not refusals.
    assert acc["accepted"] == 2
    assert acc["rejected"] == 1
    assert acc["decided"] == 3
    assert acc["rate"] == round(2 / 3, 4)
    assert "not_measured" not in acc


def test_latency_is_median_and_p90_over_decided_rows_only() -> None:
    proposals = [
        _p("approved", decided_offset_h=2.0),
        _p("rejected", decided_offset_h=4.0),
        _p("promoted", decided_offset_h=12.0),
        _p("proposed"),  # no decided_at — must not poison the latency set
    ]
    m = compute_proposal_metrics(proposals)
    lat = m["decision_latency_hours"]
    assert lat["decided"] == 3
    assert lat["median"] == 4.0
    assert lat["p90"] == 12.0


def test_backtest_noise_only_over_rows_that_ran_one() -> None:
    proposals = [
        _p("approved", decided_offset_h=1.0, backtest_hit_rate=0.01),
        _p("rejected", decided_offset_h=1.0, backtest_hit_rate=0.40),
        _p("proposed"),  # never backtested
    ]
    m = compute_proposal_metrics(proposals)
    noise = m["backtest_noise"]
    assert noise["proposals_with_backtest"] == 2
    assert noise["median_hit_rate"] == round((0.01 + 0.40) / 2, 4)
    assert noise["max_hit_rate"] == 0.40


def test_metrics_route_is_registered_before_the_id_catchall() -> None:
    """``/metrics`` must not parse as a ``{proposal_id}``.

    FastAPI resolves in declaration order; a literal declared after the
    param route would answer 422 on a UUID parse. Pinned on the router's
    own route table so a refactor that reorders declarations fails here
    rather than in a browser.
    """

    paths = [r.path for r in proposals_router.routes]
    metrics_idx = paths.index("/detection-proposals/metrics")
    id_idxs = [i for i, p in enumerate(paths) if "{proposal_id}" in p]
    assert id_idxs, "expected proposal-id routes on this router"
    assert metrics_idx < min(id_idxs)


def test_a_decided_row_missing_its_timestamp_is_counted_but_not_averaged() -> None:
    """A legacy approved row with no decided_at must not fabricate a zero
    latency; it counts toward acceptance and is excluded from latency with
    the exclusion stated."""

    proposals = [_p("approved"), _p("rejected", decided_offset_h=6.0)]
    m = compute_proposal_metrics(proposals)
    assert m["acceptance"]["decided"] == 2
    lat = m["decision_latency_hours"]
    assert lat["decided"] == 1
    assert lat["median"] == 6.0
    assert lat.get("excluded_missing_timestamp") == 1
