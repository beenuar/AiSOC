"""Concurrent seed runs serialize on an advisory lock, taken before any read.

The defect this pins (issue #2172, "also observed"): every `pnpm aisoc:demo`
boot runs the seeder twice by design — the compose one-shot `seed` container
fires when the api turns healthy, and the orchestrator re-runs it as a safety
net moments later. Both transactions SELECTed the demo tenant, both saw
nothing (neither had committed), both INSERTed, and the loser died with
`duplicate key value violates unique constraint "tenants_pkey"` — logged
verbatim by the two release-day console-visuals runs. The idempotency checks
inside the seeder are correct but only serialize against *committed* state;
what serializes the runs themselves is `pg_advisory_xact_lock`, and it only
works if it is the first statement the transaction executes — a lock taken
after the tenant SELECT re-creates the exact race it exists to close.

No database here on purpose, matching the other seed_demo tests: the property
is mechanical — both seed entry points execute the advisory lock before any
other statement — so a recording fake stands in for the session and the test
stops the run at the first recorded call.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from app.scripts import seed_demo


class _StopAfterFirstExecute(Exception):
    """Sentinel: the fake session refuses to run past its first statement."""


class _RecordingSession:
    """Async-session stand-in that records execute() calls, then halts."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    async def __aenter__(self) -> _RecordingSession:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def execute(self, statement, params=None):  # noqa: ANN001 - mirror AsyncSession
        self.statements.append(str(statement))
        raise _StopAfterFirstExecute

    async def rollback(self) -> None:
        return None


@pytest.mark.parametrize(
    "entry",
    [
        # Factories, not coroutines: each parametrized run needs a fresh
        # coroutine object, and building one at collection time would be
        # awaited once and reused. The quick-seed case stays a lambda to
        # bind its clock argument.
        seed_demo._run_full_seed,
        lambda: seed_demo._run_quick_seed(datetime(2026, 1, 1, tzinfo=UTC)),
    ],
    ids=["full-seed", "demo-quick"],
)
def test_seed_entry_points_take_the_advisory_lock_first(monkeypatch, entry) -> None:
    session = _RecordingSession()
    monkeypatch.setattr(seed_demo, "AsyncSessionLocal", lambda: session)

    with pytest.raises(_StopAfterFirstExecute):
        asyncio.run(entry())

    assert session.statements, "the seeder never executed a statement"
    first = session.statements[0]
    assert "pg_advisory_xact_lock" in first, (
        f"the first statement a seed run executes must be the advisory lock — anything earlier can race a concurrent seeder; got: {first!r}"
    )


def test_both_seeders_share_one_lock_key() -> None:
    """The lock only serializes seeders that agree on the key.

    Trivial today because both entry points call the one helper, but the
    constant is the contract: a second seeder with its own key value would
    pass the test above and still race the first.
    """
    assert seed_demo._SEED_ADVISORY_LOCK_KEY == 0x41534F43
