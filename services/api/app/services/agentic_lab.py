"""The AI attack agent training lab: drills an analyst works and is scored on.

Training mode (:mod:`app.services.training`) replays the tenant's own closed
cases. That cannot teach what most tenants have not closed a case on yet: an
agent that changes its payload after a block, a test window edited after it
was signed, an assistant acting beyond the person it acts for. The lab ships
drills for those, written to teach, and says so on every one: they are
synthetic, and never shown as a record of anything that happened.

Each drill gives a briefing and the evidence, and asks four things: is it an
AI agent (the five verdicts the product gives), which containment scenario it
falls under, the first action, and which evidence decided it. The answer key
and the reason come back after the answers are in. ``tests/test_agentic_lab.py``
holds every key to the shipped verdict rules and containment catalogue, so a
drill cannot teach an answer the product would not give.

Attempts are stored per tenant and per person, like training attempts.
"""

from __future__ import annotations

import json
import uuid
from functools import cache
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.agentic_containment import ACTIONS, SCENARIOS
from app.services.agentic_verdict import VERDICTS

_PATH = Path(__file__).resolve().parents[1] / "data" / "agentic_lab.json"

#: Answers to "first action" that are not containment actions.
NON_ACTIONS = {"stand_down": "Stand down: it is covered by an authorised test", "watch": "Watch: no containment action yet"}
WEIGHTS = {"verdict": 40, "scenario": 20, "action": 20, "evidence": 20}

_INSERT_SQL = text("""
    INSERT INTO agentic_lab_attempts (tenant_id, user_id, scenario_id, answers, score, breakdown)
    VALUES (CAST(:t AS uuid), CAST(:u AS uuid), :s, CAST(:answers AS jsonb), :score, CAST(:breakdown AS jsonb))
    RETURNING id::text AS id, created_at
""")
_MINE_SQL = text("""
    SELECT id::text AS id, scenario_id, score, created_at
      FROM agentic_lab_attempts
     WHERE tenant_id = CAST(:t AS uuid) AND user_id = CAST(:u AS uuid)
     ORDER BY created_at DESC
     LIMIT 200
""")


class UnknownDrill(LookupError):
    pass


@cache
def load() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(_PATH.read_text())
    return data


def _drill(drill_id: str) -> dict[str, Any]:
    for scenario in load()["scenarios"]:
        if scenario["id"] == drill_id:
            return dict(scenario)
    raise UnknownDrill(drill_id)


def options() -> dict[str, list[dict[str, str]]]:
    return {
        "verdict": [{"value": v, "label": v.replace("_", " ")} for v in VERDICTS],
        "scenario": [{"value": "none", "label": "None of these"}] + [{"value": s.key, "label": s.label} for s in SCENARIOS.values()],
        "action": [{"value": k, "label": v} for k, v in ACTIONS.items()] + [{"value": k, "label": v} for k, v in NON_ACTIONS.items()],
    }


def public(scenario: dict[str, Any]) -> dict[str, Any]:
    """What a learner sees before answering: no key, no reason, no actor model."""
    return {
        "id": scenario["id"],
        "title": scenario["title"],
        "difficulty": scenario["difficulty"],
        "summary": scenario["summary"],
        "briefing": scenario["briefing"],
        "evidence": scenario["evidence"],
        "synthetic": True,
    }


def catalogue() -> list[dict[str, Any]]:
    return [
        {"id": s["id"], "title": s["title"], "difficulty": s["difficulty"], "summary": s["summary"], "synthetic": True}
        for s in load()["scenarios"]
    ]


def drill(drill_id: str) -> dict[str, Any]:
    return {**public(_drill(drill_id)), "questions": options()}


def score(scenario: dict[str, Any], answers: dict[str, Any]) -> dict[str, Any]:
    key = scenario["key"]
    breakdown: dict[str, Any] = {}
    for part in ("verdict", "scenario", "action"):
        given = str(answers.get(part) or "")
        right = given == key[part]
        breakdown[part] = {"given": given, "expected": key[part], "points": WEIGHTS[part] if right else 0, "of": WEIGHTS[part]}
    given_evidence = sorted({str(e) for e in answers.get("evidence") or []})
    expected = set(key["evidence"])
    union = expected | set(given_evidence)
    overlap = len(expected & set(given_evidence)) / len(union) if union else 0.0
    breakdown["evidence"] = {
        "given": given_evidence,
        "expected": sorted(expected),
        "points": round(WEIGHTS["evidence"] * overlap),
        "of": WEIGHTS["evidence"],
    }
    total = sum(int(p["points"]) for p in breakdown.values())
    return {"score": total, "breakdown": breakdown, "key": key, "explanation": scenario["explanation"], "synthetic": True}


async def attempt(db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID, drill_id: str, answers: dict[str, Any]) -> dict[str, Any]:
    result = score(_drill(drill_id), answers)
    clean = {
        "verdict": result["breakdown"]["verdict"]["given"],
        "scenario": result["breakdown"]["scenario"]["given"],
        "action": result["breakdown"]["action"]["given"],
        "evidence": result["breakdown"]["evidence"]["given"],
    }
    row = (
        (
            await db.execute(
                _INSERT_SQL,
                {
                    "t": str(tenant_id),
                    "u": str(user_id),
                    "s": drill_id,
                    "answers": json.dumps(clean),
                    "score": result["score"],
                    "breakdown": json.dumps(result["breakdown"]),
                },
            )
        )
        .mappings()
        .one()
    )
    return {"id": row["id"], "scenario_id": drill_id, "created_at": row["created_at"].isoformat(), **result}


async def my_attempts(db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = (await db.execute(_MINE_SQL, {"t": str(tenant_id), "u": str(user_id)})).mappings().all()
    return [{**dict(r), "created_at": r["created_at"].isoformat()} for r in rows]
