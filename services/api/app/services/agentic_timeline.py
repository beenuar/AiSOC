"""One AI attack agent's intrusion and our response, on one clock.

The actor view says an agent is there; its alerts say what it did; the
containment records, blocks and edge rules say what we did; the decoys say
where it went looking. Each lives in its own table, so the question an
incident review asks first ("were we ahead of it at any point?") meant
reading five places and lining the times up by hand.

This lines them up. Every entry is one thing that happened, on the attacker's
side or ours, at the time it happened: an alert at its event time (the
vendor's clock, which is when the agent acted, not when fusion promoted it),
a containment run when it finished, a block when it was released, an edge
rule when it was placed, a decoy touch when the decoy answered.

The summary says when the agent first acted, when we first contained, how
long that took, how far along the kill chain it had got by then, and whether
it went further after. "Not contained" is said when nothing was; a timeline
with no defender entries is a finding, not an empty section.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.agentic_actors import list_actors

#: Kill-chain stages in order, as attack stories record them.
STAGES = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)
_ORDER = {s: i for i, s in enumerate(STAGES)}
MAX_ENTRIES = 500

_ALERTS_SQL = text("""
    SELECT id, title, severity, rule_id, chain_stage, event_time, created_at,
           coalesce((enrichment_data -> 'attack_chain' ->> 'machine_speed')::boolean, false) AS machine_speed
      FROM alerts
     WHERE tenant_id = :t
       AND created_at >= :since
       AND enrichment_data -> 'agentic_actor' ->> 'actor_key' = :actor
     ORDER BY event_time
     LIMIT :limit
""")
_RECORDS_SQL = text("""
    SELECT id, alert_id, scenario, run_id, status, actions, contained, finished_at
      FROM agentic_containment_records
     WHERE tenant_id = :t AND alert_id = ANY(CAST(:alerts AS uuid[]))
     ORDER BY finished_at
""")
_EXPIRIES_SQL = text("""
    SELECT record_id, vendor_id, target, state, expires_at, settled_at
      FROM agentic_block_expiries
     WHERE tenant_id = :t AND record_id = ANY(CAST(:records AS uuid[]))
""")
_EDGE_SQL = text("""
    SELECT id, kind, target, state, created_at, removed_at
      FROM agentic_edge_rules
     WHERE tenant_id = :t AND kind = 'fingerprint' AND target = :fingerprint AND created_at >= :since
""")
_DECOY_TABLES_SQL = text("SELECT to_regclass('public.honeytoken_triggers') IS NOT NULL")
_TOUCHES_SQL = text("""
    SELECT honeytoken_id::text AS decoy, source_ip, triggered_at
      FROM honeytoken_triggers
     WHERE tenant_id = :t
       AND triggered_at >= :since
       AND source_ip = ANY(CAST(:addresses AS text[]))
     ORDER BY triggered_at
     LIMIT :limit
""")


class UnknownActor(LookupError):
    pass


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    return str(value)


def _at(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return None


async def build(db: AsyncSession, tenant_id: uuid.UUID, actor_key: str, *, hours: int = 72, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    since = now - timedelta(hours=hours)
    overview = await list_actors(db, tenant_id, hours=hours)
    actor = next((a for a in overview.actors if a.actor_key == actor_key), None)
    if actor is None:
        raise UnknownActor(actor_key)

    t = str(tenant_id)
    entries: list[dict[str, Any]] = []
    alerts = (await db.execute(_ALERTS_SQL, {"t": t, "since": since, "actor": actor_key, "limit": MAX_ENTRIES})).mappings().all()
    for a in alerts:
        entries.append(
            {
                "at": _at(a["event_time"]) or _at(a["created_at"]),
                "side": "attacker",
                "kind": "alert",
                "title": a["title"],
                "stage": a["chain_stage"],
                "severity": a["severity"],
                "rule_id": a["rule_id"],
                "alert_id": str(a["id"]),
                "machine_speed": bool(a["machine_speed"]),
            }
        )

    alert_ids = [str(a["id"]) for a in alerts]
    records = (await db.execute(_RECORDS_SQL, {"t": t, "alerts": alert_ids})).mappings().all() if alert_ids else []
    for r in records:
        entries.append(
            {
                "at": _at(r["finished_at"]),
                "side": "defender",
                "kind": "containment",
                "title": f"Containment run for {r['scenario'].replace('_', ' ')}: "
                + ("contained" if r["contained"] else f"not contained ({r['status']})"),
                "scenario": r["scenario"],
                "contained": bool(r["contained"]),
                "actions": r["actions"],
                "alert_id": str(r["alert_id"]),
                "run_id": r["run_id"],
            }
        )
    record_ids = [str(r["id"]) for r in records]
    if record_ids:
        for e in (await db.execute(_EXPIRIES_SQL, {"t": t, "records": record_ids})).mappings().all():
            if e["settled_at"] is not None and e["state"] == "released":
                entries.append(
                    {
                        "at": _at(e["settled_at"]),
                        "side": "defender",
                        "kind": "block_released",
                        "title": f"Block on {e['target']} released at {e['vendor_id']}, as its policy said",
                        "target": e["target"],
                    }
                )

    if actor.tls_fingerprint:
        for rule in (await db.execute(_EDGE_SQL, {"t": t, "fingerprint": actor.tls_fingerprint, "since": since})).mappings().all():
            entries.append(
                {
                    "at": _at(rule["created_at"]),
                    "side": "defender",
                    "kind": "edge_rule",
                    "title": f"Fingerprint blocked at the edge ({rule['state']})",
                    "state": rule["state"],
                    "edge_rule_id": str(rule["id"]),
                }
            )

    decoys_read = bool((await db.execute(_DECOY_TABLES_SQL)).scalar())
    if decoys_read and actor.addresses:
        touches = await db.execute(_TOUCHES_SQL, {"t": t, "since": since, "addresses": list(actor.addresses), "limit": MAX_ENTRIES})
        for touch in touches.mappings().all():
            entries.append(
                {
                    "at": _at(touch["triggered_at"]),
                    "side": "attacker",
                    "kind": "decoy_touch",
                    "title": f"Touched a decoy from {touch['source_ip']}",
                    "decoy_id": touch["decoy"],
                }
            )

    entries = [e for e in entries if e["at"] is not None]
    entries.sort(key=lambda e: (e["at"], 0 if e["side"] == "attacker" else 1))
    entries = entries[:MAX_ENTRIES]

    attacker = [e for e in entries if e["side"] == "attacker"]
    contained = [e for e in entries if e["kind"] == "containment" and e["contained"]]
    first_act = attacker[0]["at"] if attacker else None
    first_contained = contained[0]["at"] if contained else None

    def furthest(items: list[dict[str, Any]]) -> str | None:
        staged = [e["stage"] for e in items if e.get("stage") in _ORDER]
        return max(staged, key=lambda s: _ORDER[s]) if staged else None

    summary: dict[str, Any] = {
        "first_attacker_action_at": _iso(first_act),
        "first_contained_at": _iso(first_contained),
        "time_to_contain_seconds": int((first_contained - first_act).total_seconds()) if first_act and first_contained else None,
        "stage_reached_before_containment": furthest([e for e in attacker if not first_contained or e["at"] <= first_contained]),
        "furthest_stage": furthest(attacker),
        "acted_after_containment": bool(first_contained and any(e["at"] > first_contained for e in attacker)),
        "machine_speed": any(e.get("machine_speed") for e in attacker),
        "decoys_read": decoys_read,
    }
    if first_contained is None:
        summary["verdict"] = "not_contained"
    elif summary["acted_after_containment"]:
        summary["verdict"] = "contained_but_kept_acting"
    else:
        summary["verdict"] = "contained"
    return {
        "actor_key": actor_key,
        "mode": actor.mode,
        "window_hours": hours,
        "summary": summary,
        "entries": [{**e, "at": _iso(e["at"])} for e in entries],
    }
