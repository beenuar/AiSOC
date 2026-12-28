""" "Is this an AI agent?", answered with the evidence on both sides.

The actor view scores a source and calls it ``agentic``, ``automated`` or
``unknown``. That is the classifier's output, not an answer an analyst can
defend in a ticket: it does not say which observation carried it, what argues
against it, or what would change it. An analyst asked "is this an AI agent or
a scanner?" had to open the signals, the attack stories, the indicator store
and the authorised tests and weigh them by hand.

This weighs them, the same way every time, and shows its working:

* **Reasoning** is the one thing that separates an AI agent from a script. A
  blocked payload that came back in a different form, or bursts of requests
  separated by model-length pauses, are the observations of it. Either is
  ``strong`` evidence.
* **Automation** (a machine request rate, breadth, rotating addresses, a
  client switch, machine-speed attack stories, several stories at once) says
  a machine is driving. Each is ``supporting``: a scanner does all of them.
* **Known agentic-framework infrastructure** (an indicator in this tenant's
  store tagged as such, or naming a framework) is ``strong`` corroboration
  from outside our own telemetry.
* A **signed, active authorised test** whose networks hold the source and
  whose targets hold what it touched makes the answer "your own test",
  whatever else is true. A test whose signature no longer verifies covers
  nothing, as it does for containment.

The answer is one of ``ai_agent``, ``likely_ai_agent``, ``automated``,
``inconclusive`` or ``authorised_test``, with a confidence, the evidence for
and against, and what would change it. It never reads more into the data than
the rules above: an actor with no reasoning signal is never called an agent on
tempo alone, which is the line the scorer holds too.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import agentic_containment
from app.services.agentic_actors import AgenticActor, list_actors

#: Signals that show the source changed what it did because of what it saw.
REASONING = frozenset({"blocked_then_mutated", "burst_think_cycles"})

#: Signals that show a machine is driving, and nothing more.
AUTOMATION = frozenset(
    {
        "machine_rate",
        "path_breadth",
        "rotating_addresses",
        "client_shift",
        "random_marker_names",
        "api_fallback_after_blocks",
        "anonymizer_egress",
    }
)

#: Fewer requests than this, with no reasoning signal, is too little to judge.
MIN_REQUESTS = 20

VERDICTS = ("ai_agent", "likely_ai_agent", "automated", "inconclusive", "authorised_test")

_HEADLINES = {
    "ai_agent": "Yes. It changed what it did after it was blocked or paused to think between bursts, which a script does not do.",
    "likely_ai_agent": "Probably. A machine is driving it and outside intelligence ties it to agentic attack frameworks, "
    "but nothing it did here shows it reasoning yet.",
    "automated": "A machine, but nothing shows it reasoning. A scanner or a script looks exactly like this.",
    "inconclusive": "Cannot tell from what was seen.",
    "authorised_test": "It is your own test: a signed, active authorised test covers its source and what it touched.",
}

_ALERT_SQL = text("""
    SELECT id::text AS id, created_at, affected_hosts,
           enrichment_data -> 'agentic_actor' ->> 'actor_key' AS actor_key
      FROM alerts
     WHERE tenant_id = :t AND id = CAST(:id AS uuid)
""")


class UnknownActor(LookupError):
    pass


class UnknownAlert(LookupError):
    pass


def _line(kind: str, strength: str, detail: str) -> dict[str, str]:
    return {"kind": kind, "strength": strength, "detail": detail}


def _host_names(value: Any) -> list[str]:
    out: list[str] = []
    for item in value or []:
        if isinstance(item, dict):
            name = item.get("name") or item.get("hostname")
            if name:
                out.append(str(name))
        elif isinstance(item, str) and item:
            out.append(item)
    return out


async def authorised_test_for(
    db: AsyncSession, tenant_id: uuid.UUID, actor: AgenticActor, hosts: list[str] | None = None
) -> dict[str, Any] | None:
    """The signed, active authorised test that covers this actor, if any."""
    targets = [h for h in [actor.host, *(hosts or [])] if h]
    if not targets or not actor.addresses:
        return None
    tests = await agentic_containment.active_tests(db, tenant_id)
    if not tests:
        return None
    for address in actor.addresses:
        for target in targets:
            covering = agentic_containment.covering_test(str(tenant_id), tests, {"src_ip": address, "host": target})
            if covering is not None:
                return covering
    return None


def judge(actor: AgenticActor, *, authorised_test: dict[str, Any] | None = None) -> dict[str, Any]:
    """The verdict for one actor from what is already known about it."""
    kinds = {str(s.get("kind")): s for s in actor.signals}
    evidence_for: list[dict[str, str]] = []
    evidence_against: list[dict[str, str]] = []

    for kind in sorted(kinds.keys() & REASONING):
        evidence_for.append(_line(kind, "strong", str(kinds[kind].get("detail") or kinds[kind].get("label") or kind)))
    for kind in sorted(kinds.keys() & AUTOMATION):
        evidence_for.append(_line(kind, "supporting", str(kinds[kind].get("detail") or kinds[kind].get("label") or kind)))
    if actor.machine_speed_stories:
        evidence_for.append(
            _line(
                "machine_speed_chain",
                "supporting",
                f"{actor.machine_speed_stories} attack stor{'y' if actor.machine_speed_stories == 1 else 'ies'} "
                "moved between kill-chain stages faster than a person works",
            )
        )
    if actor.parallel_chains >= 2:
        evidence_for.append(_line("parallel_chains", "supporting", f"{actor.parallel_chains} attack stories running at once"))
    agentic_infra = [k for k in actor.known_infrastructure if k.get("agentic_framework")]
    if agentic_infra:
        first = agentic_infra[0]
        named = first.get("framework") or first.get("source") or "a feed"
        evidence_for.append(
            _line(
                "known_agentic_infrastructure",
                "strong",
                f"{first.get('value')} is tagged as agentic attack framework infrastructure ({named})",
            )
        )

    reasoning = bool(kinds.keys() & REASONING)
    automation = bool(kinds.keys() & AUTOMATION) or actor.machine_speed_stories > 0 or actor.parallel_chains >= 2
    if not reasoning:
        evidence_against.append(
            _line("no_adaptation", "strong", "Nothing it did changed after a block, and its requests show no think-then-act pauses")
        )
    if len(actor.addresses) <= 1 and "rotating_addresses" not in kinds:
        evidence_against.append(_line("single_address", "weak", "One source address, no rotation behind a shared fingerprint"))
    if actor.requests_in_window and actor.requests_in_window < MIN_REQUESTS:
        evidence_against.append(_line("little_traffic", "weak", f"Only {actor.requests_in_window} requests were seen"))

    would_change: list[str] = []
    if authorised_test is not None:
        verdict, confidence = "authorised_test", "high"
        would_change.append("Revoking the test, or the test window ending, puts this back to being judged on its behaviour.")
    elif reasoning:
        corroborated = bool(agentic_infra) or sum(1 for e in evidence_for if e["strength"] == "supporting") >= 2
        verdict, confidence = "ai_agent", "high" if corroborated else "medium"
        would_change.append("A signed authorised test registered for its addresses and targets would mark it as your own test.")
        if not corroborated:
            would_change.append(
                "Machine-speed attack stories, rotating addresses or a matching agentic-framework indicator would raise confidence."
            )
    elif agentic_infra and automation:
        verdict, confidence = "likely_ai_agent", "medium"
        would_change.append("A blocked payload retried in a new form, or bursts separated by model-length pauses, would confirm it.")
    elif agentic_infra:
        verdict, confidence = "likely_ai_agent", "low"
        would_change.append("Any sign of a machine driving it, or of it adapting to blocks, would firm this up.")
    elif automation and not (actor.requests_in_window and actor.requests_in_window < MIN_REQUESTS):
        verdict, confidence = "automated", "medium"
        would_change.append(
            "A blocked payload retried in a new form, or bursts separated by model-length pauses, would make this an AI agent."
        )
        would_change.append("An indicator tagging one of its addresses as agentic-framework infrastructure would make it likely.")
    else:
        verdict, confidence = "inconclusive", "low"
        would_change.append("More of its traffic through the WAF, CDN or edge logs the tempo scorer reads.")

    return {
        "question": "Is this an AI agent?",
        "verdict": verdict,
        "confidence": confidence,
        "headline": _HEADLINES[verdict],
        "actor_key": actor.actor_key,
        "mode": actor.mode,
        "score": actor.score,
        "threshold": actor.threshold,
        "evidence_for": evidence_for,
        "evidence_against": evidence_against,
        "would_change": would_change,
        "authorised_test": authorised_test,
    }


async def for_actor(
    db: AsyncSession, tenant_id: uuid.UUID, actor_key: str, *, hours: int = 72, hosts: list[str] | None = None
) -> dict[str, Any]:
    overview = await list_actors(db, tenant_id, hours=hours)
    actor = next((a for a in overview.actors if a.actor_key == actor_key), None)
    if actor is None:
        raise UnknownActor(actor_key)
    covering = await authorised_test_for(db, tenant_id, actor, hosts)
    return {**judge(actor, authorised_test=covering), "window_hours": hours}


async def for_alert(db: AsyncSession, tenant_id: uuid.UUID, alert_id: str) -> dict[str, Any]:
    try:
        uuid.UUID(alert_id)
    except ValueError as exc:
        raise UnknownAlert(alert_id) from exc
    row = (await db.execute(_ALERT_SQL, {"t": str(tenant_id), "id": alert_id})).mappings().first()
    if row is None:
        raise UnknownAlert(alert_id)
    if not row["actor_key"]:
        return {
            "question": "Is this an AI agent?",
            "verdict": "inconclusive",
            "confidence": "low",
            "headline": "This alert did not come from traffic the agent scorer reads, so there is no behaviour to judge it by.",
            "actor_key": None,
            "alert_id": row["id"],
            "mode": None,
            "score": None,
            "threshold": None,
            "evidence_for": [],
            "evidence_against": [],
            "would_change": [
                "Send the WAF, CDN, load balancer or API gateway logs for the targets in this alert; "
                "the agent scorer reads those to tell an AI agent from a person or a script."
            ],
            "authorised_test": None,
        }
    created = row["created_at"] or datetime.now(UTC)
    age_hours = int((datetime.now(UTC) - created) / timedelta(hours=1)) + 1
    hours = min(max(age_hours, 72), 720)
    try:
        body = await for_actor(db, tenant_id, row["actor_key"], hours=hours, hosts=_host_names(row["affected_hosts"]))
    except UnknownActor as exc:
        raise UnknownAlert(alert_id) from exc
    return {**body, "alert_id": row["id"]}
