"""Plan a drill from the techniques a tenant is most exposed to.

The API ranks ATT&CK techniques by the tenant's own incidents, alerts and
external exposure (``services/api/app/services/drill_targets.py``). This picks,
for each ranked technique, one synced Atomic Red Team test the lab can run,
and orders the steps along the kill chain so the drill reads as an attack
path rather than a list.

Nothing here executes. Queuing a drill creates pending executions exactly as
``/atomics/run`` does, tied together by a ``drill_id``; running them is the
same out-of-band step, behind the same lab scope guard.

A ranked technique with no runnable test is reported, not skipped silently:
"we could not drill the thing you are most exposed to" is the finding a
drill is for.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

#: ATT&CK enterprise tactics in kill-chain order. Atomic tests carry their
#: tactic by these short names.
KILL_CHAIN = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "stealth",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)
_ORDER = {t: i for i, t in enumerate(KILL_CHAIN)}


@dataclass(frozen=True)
class Priority:
    technique_id: str
    score: int
    reasons: tuple[str, ...] = ()


def _tactic_rank(tactic: str) -> int:
    return _ORDER.get(tactic.strip().lower().replace(" ", "-").replace("_", "-"), len(KILL_CHAIN))


def plan_drill(priorities: Iterable[Priority], atomics: Iterable[Any], *, platform: str = "", max_steps: int = 8) -> dict[str, Any]:
    """Steps for the highest-scored techniques that have a test, and the rest.

    ``atomics`` are ``AtomicTest`` rows (or anything with the same fields).
    A test is eligible when its technique matches exactly, and its platform
    matches ``platform`` when one is given. Among a technique's eligible
    tests the choice is deterministic (lowest ``test_guid``), so the same
    inputs plan the same drill.
    """
    by_technique: dict[str, list[Any]] = {}
    for a in atomics:
        by_technique.setdefault(str(a.technique_id).upper(), []).append(a)

    wanted = platform.strip().lower()
    chosen: list[tuple[Priority, Any]] = []
    unrunnable: list[dict[str, Any]] = []
    for p in sorted(priorities, key=lambda p: (-p.score, p.technique_id)):
        tests = by_technique.get(p.technique_id.upper(), [])
        has_any = bool(tests)
        if wanted:
            tests = [t for t in tests if wanted in str(t.platform).lower()]
        if not tests:
            unrunnable.append(
                {
                    "technique_id": p.technique_id,
                    "score": p.score,
                    "reason": (f"no synced atomic test for {wanted}" if wanted and has_any else "no synced atomic test"),
                }
            )
            continue
        if len(chosen) < max_steps:
            chosen.append((p, min(tests, key=lambda t: str(t.test_guid))))

    ordered = sorted(chosen, key=lambda pt: (_tactic_rank(str(pt[1].tactic)), -pt[0].score, pt[0].technique_id))
    steps = [
        {
            "order": i + 1,
            "technique_id": test.technique_id,
            "technique_name": test.technique_name,
            "tactic": test.tactic,
            "test_guid": test.test_guid,
            "test_name": test.test_name,
            "platform": test.platform,
            "score": p.score,
            "reasons": list(p.reasons),
        }
        for i, (p, test) in enumerate(ordered)
    ]
    return {"steps": steps, "unrunnable": unrunnable}
