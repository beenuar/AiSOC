"""A loop that cannot be proven to stop is not shippable.

Two claims are under test. First, that this is genuinely a loop: what one
iteration observes must change what the next iteration does, which is the
edge neither LangGraph pipeline in this tree has. Second, that every exit is
a *stated* criterion rather than exhaustion -- each budget is driven to its
limit and the reason checked by name, and a runaway control proves the bound
is what stops it.

The actor is supplied by the test, so none of this touches a network, a
database or a real clock.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from app.crawl.discovery import Candidate, SourceStats
from app.crawl.loop import Budget, Observation, PassResult, StopReason, run_pass

pytestmark = pytest.mark.asyncio


def _candidate(url: str, priority: int = 50) -> Candidate:
    return Candidate(url=url, origin="reference", priority=priority, rationale="seeded by a test")


class _Clock:
    """A clock the test moves, so time budgets are deterministic."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _barren(candidate: Candidate) -> Observation:
    """Fetches successfully and learns nothing."""
    return Observation(url=candidate.url, host=candidate.host, fetched=True)


# ── it is actually a loop ───────────────────────────────────────────────────


async def test_what_one_iteration_finds_is_fetched_by_the_next() -> None:
    """The loop-back edge. Without it this is a single pass over the seeds."""
    visited: list[str] = []

    async def act(candidate: Candidate) -> Observation:
        visited.append(candidate.url)
        if candidate.url == "https://a.example/1":
            return Observation(
                url=candidate.url,
                host=candidate.host,
                fetched=True,
                facts_found=1,
                new_cves=["CVE-2026-1"],
                discovered=[_candidate("https://a.example/2")],
            )
        if candidate.url == "https://a.example/2":
            return Observation(
                url=candidate.url,
                host=candidate.host,
                fetched=True,
                facts_found=1,
                new_cves=["CVE-2026-2"],
                discovered=[_candidate("https://a.example/3")],
            )
        return Observation(url=candidate.url, host=candidate.host, fetched=True, facts_found=1, new_cves=["CVE-2026-3"])

    result = await run_pass(seeds=[_candidate("https://a.example/1")], act=act, stats={})

    assert visited == ["https://a.example/1", "https://a.example/2", "https://a.example/3"]
    assert result.new_cves == {"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}
    assert result.iterations >= 3, "each discovery should have driven another iteration"


async def test_a_url_already_read_is_not_read_again_so_a_cycle_ends() -> None:
    """Reference graphs are full of cycles: A cites B, B cites A."""
    calls: list[str] = []

    async def act(candidate: Candidate) -> Observation:
        calls.append(candidate.url)
        other = "https://a.example/b" if candidate.url.endswith("/a") else "https://a.example/a"
        return Observation(url=candidate.url, host=candidate.host, fetched=True, facts_found=1, discovered=[_candidate(other)])

    result = await run_pass(seeds=[_candidate("https://a.example/a")], act=act, stats={})

    assert sorted(set(calls)) == ["https://a.example/a", "https://a.example/b"]
    assert len(calls) == 2, f"a cycle was re-walked: {calls}"
    # The guard that does this is `plan`'s `already_seen` refusal, not the
    # frontier prune in the loop body -- removing the prune leaves this
    # green. Recorded so nobody reads the prune as the cycle guard.
    assert result.stop_reason in (StopReason.FRONTIER_EMPTY, StopReason.NO_PROGRESS)


# ── every exit is named ─────────────────────────────────────────────────────


async def test_an_empty_frontier_stops_with_that_reason() -> None:
    result = await run_pass(seeds=[], act=_as_async(_barren), stats={})
    assert result.stop_reason == StopReason.FRONTIER_EMPTY
    assert result.stop_detail, "a stop with no detail is a shrug"


async def test_the_fetch_budget_stops_a_crawler_that_would_keep_going() -> None:
    """The runaway control: the actor always finds more, so only the bound ends it."""
    counter = {"n": 0}

    async def act(candidate: Candidate) -> Observation:
        counter["n"] += 1
        n = counter["n"]
        return Observation(
            url=candidate.url,
            host=candidate.host,
            fetched=True,
            facts_found=1,
            new_cves=[f"CVE-2026-{n}"],
            discovered=[_candidate(f"https://a.example/{n}-{i}") for i in range(3)],
        )

    result = await run_pass(
        seeds=[_candidate("https://a.example/seed")],
        act=act,
        stats={},
        budget=Budget(max_fetches=12, max_iterations=1000, max_barren_iterations=99),
    )

    assert result.stop_reason == StopReason.FETCH_BUDGET
    assert result.fetches == 12, "the bound is what stopped it, exactly"


async def test_the_iteration_budget_is_its_own_stop() -> None:
    async def act(candidate: Candidate) -> Observation:
        return Observation(
            url=candidate.url,
            host=candidate.host,
            fetched=True,
            facts_found=1,
            discovered=[_candidate(f"{candidate.url}/next")],
        )

    result = await run_pass(
        seeds=[_candidate("https://a.example/s")],
        act=act,
        stats={},
        budget=Budget(max_iterations=3, max_fetches=1000, max_barren_iterations=99),
    )
    assert result.stop_reason == StopReason.ITERATION_BUDGET
    assert result.iterations == 3


async def test_the_time_budget_stops_a_slow_publisher() -> None:
    """A slow trickle exhausts time without exhausting fetches."""
    clock = _Clock()

    async def act(candidate: Candidate) -> Observation:
        clock.t += 5.0
        return Observation(
            url=candidate.url,
            host=candidate.host,
            fetched=True,
            facts_found=1,
            discovered=[_candidate(f"{candidate.url}/n")],
        )

    result = await run_pass(
        seeds=[_candidate("https://a.example/s")],
        act=act,
        stats={},
        budget=Budget(max_seconds=12.0, max_fetches=1000, max_iterations=1000, max_barren_iterations=99),
        now=clock,
    )
    assert result.stop_reason == StopReason.TIME_BUDGET
    assert "of 12.0s" in result.stop_detail


async def test_a_pass_that_learns_nothing_stops_instead_of_burning_the_budget() -> None:
    """Twenty fetches that produce nothing is not working, and a reference
    cycle would otherwise spend the whole budget rediscovering itself."""
    result = await run_pass(
        seeds=[_candidate(f"https://a.example/{n}") for n in range(50)],
        act=_as_async(_barren),
        stats={},
        budget=Budget(max_fetches=1000, max_iterations=100, max_barren_iterations=2),
    )
    assert result.stop_reason == StopReason.NO_PROGRESS
    assert result.facts_found == 0
    assert result.fetches < 1000, "it stopped well before the fetch ceiling"


async def test_one_barren_iteration_is_tolerated() -> None:
    """A single empty iteration is normal; stopping on it would be twitchy."""
    calls = {"n": 0}

    async def act(candidate: Candidate) -> Observation:
        calls["n"] += 1
        if calls["n"] == 1:
            return Observation(url=candidate.url, host=candidate.host, fetched=True, discovered=[])
        return Observation(url=candidate.url, host=candidate.host, fetched=True, facts_found=1)

    result = await run_pass(
        seeds=[_candidate("https://a.example/1"), _candidate("https://b.example/2")],
        act=act,
        stats={},
        budget=Budget(max_barren_iterations=2),
    )
    assert result.facts_found >= 1


async def test_cancellation_is_recorded_distinctly_from_a_budget() -> None:
    """An operator halt must never read as a limit the loop set itself."""
    result = await run_pass(
        seeds=[_candidate("https://a.example/1")],
        act=_as_async(_barren),
        stats={},
        should_cancel=lambda: True,
    )
    assert result.stop_reason == StopReason.CANCELLED


async def test_the_host_budget_bounds_fan_out() -> None:
    """A crawl touching two hundred publishers at once is a scanner."""

    async def act(candidate: Candidate) -> Observation:
        return Observation(url=candidate.url, host=candidate.host, fetched=True, facts_found=1)

    result = await run_pass(
        seeds=[_candidate(f"https://h{n}.example/a") for n in range(50)],
        act=act,
        stats={},
        budget=Budget(max_hosts=5, max_fetches=1000, max_iterations=10, max_barren_iterations=99),
    )
    assert len(result.hosts_touched) <= 5


# ── refusals and reputation ─────────────────────────────────────────────────


async def test_a_refusal_counts_as_a_fetch_but_contributes_nothing() -> None:
    """Otherwise a host refusing everything looks free and is retried forever."""

    async def act(candidate: Candidate) -> Observation:
        return Observation(url=candidate.url, host=candidate.host, fetched=False, refusal="robots.txt disallows this path")

    result = await run_pass(
        seeds=[_candidate(f"https://a.example/{n}") for n in range(5)],
        act=act,
        stats={},
        budget=Budget(max_barren_iterations=1),
    )
    assert result.fetches >= 1
    assert result.facts_found == 0
    assert result.stop_reason == StopReason.NO_PROGRESS


async def test_a_demoted_host_is_never_acted_on() -> None:
    acted: list[str] = []

    async def act(candidate: Candidate) -> Observation:
        acted.append(candidate.host)
        return Observation(url=candidate.url, host=candidate.host, fetched=True, facts_found=1)

    result = await run_pass(
        seeds=[_candidate("https://dead.example/a"), _candidate("https://live.example/b")],
        act=act,
        stats={"dead.example": SourceStats(host="dead.example", demoted_at=datetime(2026, 6, 1, tzinfo=UTC))},
    )

    assert "dead.example" not in acted
    assert "live.example" in acted
    assert isinstance(result, PassResult)


# ── budgets must be real ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_iterations": 0},
        {"max_fetches": 0},
        {"max_hosts": 0},
        {"max_barren_iterations": 0},
        {"max_seconds": 0.0},
    ],
)
async def test_a_budget_of_zero_is_refused_rather_than_silently_disabling_the_loop(kwargs: dict) -> None:
    with pytest.raises(ValueError, match="must be"):
        Budget(**kwargs)


def _as_async(fn):  # noqa: ANN001, ANN202
    async def wrapper(candidate: Candidate) -> Observation:
        return fn(candidate)

    return wrapper
