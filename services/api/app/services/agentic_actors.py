"""Agentic actors: who has been running an AI attack agent's loop against us.

Fusion's tempo tracker (services/fusion/app/services/agentic_tempo.py)
measures each source's requests and stamps the actor it found onto every
alert from that source, under ``enrichment_data.agentic_actor``. The attack
story the alert joined carries whether the story moved at machine speed and
how many stories the actor runs at once, under ``enrichment_data.attack_chain``.
This module reads those stamps back, grouped by actor.

It computes nothing fusion did not measure. An actor appears here only once
an alert names it, and every figure is either the tracker's own state at the
most recent alert or a count over the tenant's alert rows.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

__all__ = ["BEHAVIOURS", "AgenticActor", "AgenticOverview", "actor_alerts", "list_actors", "list_behaviours"]

_SEVERITY_NAMES = ("info", "low", "medium", "high", "critical")
_MODES = ("agentic", "automated", "unknown")

_LIST_SQL = text("""
    WITH stamped AS (
        SELECT id, rule_id, severity, created_at, chain_id,
               enrichment_data -> 'agentic_actor' AS actor,
               enrichment_data -> 'agentic_actor' ->> 'actor_key' AS actor_key,
               coalesce((enrichment_data -> 'attack_chain' ->> 'machine_speed')::boolean, false) AS machine_speed,
               coalesce((enrichment_data -> 'attack_chain' ->> 'parallel_chains')::int, 0) AS parallel_chains
          FROM alerts
         WHERE tenant_id = :t
           AND created_at >= now() - make_interval(hours => :hours)
           AND enrichment_data ? 'agentic_actor'
    )
    SELECT actor_key,
           (array_agg(actor ORDER BY created_at DESC))[1] AS latest,
           count(*) AS alerts,
           count(*) FILTER (WHERE rule_id = 'agentic-tempo') AS tempo_alerts,
           count(DISTINCT chain_id) AS stories,
           count(DISTINCT chain_id) FILTER (WHERE machine_speed) AS machine_speed_stories,
           max(parallel_chains) AS parallel_chains,
           min(created_at) AS first_alert_at,
           max(created_at) AS last_alert_at,
           (array_agg(id::text ORDER BY created_at DESC))[1:5] AS recent_alert_ids,
           max(CASE lower(severity)
                   WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                   WHEN 'low' THEN 1 ELSE 0 END) AS severity_rank
      FROM stamped
     WHERE actor_key IS NOT NULL
     GROUP BY actor_key
""")

_ALERTS_SQL = text("""
    SELECT id::text AS id, title, severity, status, rule_id, created_at, chain_id, chain_stage,
           coalesce((enrichment_data -> 'attack_chain' ->> 'machine_speed')::boolean, false) AS machine_speed
      FROM alerts
     WHERE tenant_id = :t
       AND created_at >= now() - make_interval(hours => :hours)
       AND enrichment_data -> 'agentic_actor' ->> 'actor_key' = :actor
     ORDER BY created_at DESC
     LIMIT :limit
""")


@dataclass(frozen=True)
class AgenticActor:
    actor_key: str
    key_kind: str
    mode: str
    score: float
    threshold: float
    signals: list[dict[str, Any]]
    addresses: list[str]
    requests_in_window: int
    think_cycles: int
    mutations: int
    distinct_paths: int
    user_agent_family: str
    tls_kind: str
    host: str
    mutation_examples: list[dict[str, Any]]
    alerts: int
    tempo_alerts: int
    stories: int
    machine_speed_stories: int
    parallel_chains: int
    highest_severity: str
    first_alert_at: datetime
    last_alert_at: datetime
    recent_alert_ids: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["first_alert_at"] = self.first_alert_at.isoformat()
        out["last_alert_at"] = self.last_alert_at.isoformat()
        return out


@dataclass(frozen=True)
class AgenticOverview:
    window_hours: int
    actors: list[AgenticActor]

    def as_dict(self) -> dict[str, Any]:
        by_mode = {mode: sum(1 for a in self.actors if a.mode == mode) for mode in _MODES}
        return {
            "window_hours": self.window_hours,
            "totals": {
                "actors": len(self.actors),
                **by_mode,
                "tempo_alerts": sum(a.tempo_alerts for a in self.actors),
                "machine_speed_stories": sum(a.machine_speed_stories for a in self.actors),
                "rotating_actors": sum(1 for a in self.actors if any(s.get("kind") == "rotating_addresses" for s in a.signals)),
            },
            "actors": [a.as_dict() for a in self.actors],
        }


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _float(value: Any) -> float:
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _actor(row: Any) -> AgenticActor:
    latest = row.latest if isinstance(row.latest, dict) else {}
    mode = str(latest.get("mode") or "unknown")
    return AgenticActor(
        actor_key=str(row.actor_key),
        key_kind=str(latest.get("key_kind") or ""),
        mode=mode if mode in _MODES else "unknown",
        score=_float(latest.get("score")),
        threshold=_float(latest.get("threshold")),
        signals=[s for s in latest.get("signals") or [] if isinstance(s, dict)],
        addresses=[str(a) for a in latest.get("addresses") or []],
        requests_in_window=_int(latest.get("requests_in_window")),
        think_cycles=_int(latest.get("think_cycles")),
        mutations=_int(latest.get("mutations")),
        distinct_paths=_int(latest.get("distinct_paths")),
        user_agent_family=str(latest.get("user_agent_family") or ""),
        tls_kind=str(latest.get("tls_kind") or ""),
        host=str(latest.get("host") or ""),
        mutation_examples=[m for m in latest.get("mutation_examples") or [] if isinstance(m, dict)],
        alerts=_int(row.alerts),
        tempo_alerts=_int(row.tempo_alerts),
        stories=_int(row.stories),
        machine_speed_stories=_int(row.machine_speed_stories),
        parallel_chains=_int(row.parallel_chains),
        highest_severity=_SEVERITY_NAMES[min(max(_int(row.severity_rank), 0), 4)],
        first_alert_at=row.first_alert_at,
        last_alert_at=row.last_alert_at,
        recent_alert_ids=[str(i) for i in row.recent_alert_ids or []],
    )


def _order(actor: AgenticActor) -> tuple[int, int, float]:
    """Agentic first, then by severity, then most recent."""
    return (_MODES.index(actor.mode), -_SEVERITY_NAMES.index(actor.highest_severity), -actor.last_alert_at.timestamp())


async def list_actors(
    db: AsyncSession, tenant_id: uuid.UUID, *, hours: int = 24, mode: str | None = None, limit: int = 200
) -> AgenticOverview:
    rows = (await db.execute(_LIST_SQL, {"t": tenant_id, "hours": hours})).all()
    actors = sorted((_actor(r) for r in rows), key=_order)
    if mode:
        actors = [a for a in actors if a.mode == mode]
    return AgenticOverview(window_hours=hours, actors=actors[:limit])


async def actor_alerts(
    db: AsyncSession, tenant_id: uuid.UUID, actor_key: str, *, hours: int = 24, limit: int = 200
) -> list[dict[str, Any]]:
    rows = (await db.execute(_ALERTS_SQL, {"t": tenant_id, "hours": hours, "actor": actor_key, "limit": limit})).mappings().all()
    return [{**dict(r), "created_at": r["created_at"].isoformat()} for r in rows]


#: What an agent does once it is in, by the rule that raises it. Each is
#: raised by fusion (app/services/agentic_behaviours.py and weak_signals.py)
#: or, for the runtime install, by the corpus rule
#: `endpoint/win-web-server-installs-tooling`.
BEHAVIOURS: dict[str, dict[str, str]] = {
    "agentic-web-shell-chain": {
        "label": "Web shell upgrade chain",
        "meaning": "A web server wrote a script, then ran a shell, then fetched tooling, on one host and in that order.",
    },
    "det-endpoint-297": {
        "label": "Tooling installed by a web server",
        "meaning": "A web server's own worker process ran a package manager or a downloader.",
    },
    "agentic-callback-rotation": {
        "label": "Rotating webhook and callback endpoints",
        "meaning": "One source reached three or more capture or out-of-band endpoints within fifteen minutes.",
    },
    "agentic-llm-egress-first": {
        "label": "First call to a model API",
        "meaning": "A source fusion has watched for a day reached a model provider's API it never called before.",
    },
    "weak-signal-credential-and-privilege": {
        "label": "Credentials and privileges in a burst",
        "meaning": "One identity changed or minted credentials and granted privileges within the hour.",
    },
}

_BEHAVIOURS_SQL = text("""
    SELECT id::text AS id, rule_id, title, severity, status, created_at, affected_hosts, affected_ips
      FROM (
            SELECT id, rule_id, title, severity, status, created_at, affected_hosts, affected_ips,
                   row_number() OVER (PARTITION BY rule_id ORDER BY created_at DESC) AS n
              FROM alerts
             WHERE tenant_id = :t
               AND created_at >= now() - make_interval(hours => :hours)
               AND rule_id = ANY(:rules)
           ) ranked
     WHERE n <= :per_kind
     ORDER BY created_at DESC
""")

_BEHAVIOUR_COUNTS_SQL = text("""
    SELECT rule_id, count(*) AS n
      FROM alerts
     WHERE tenant_id = :t
       AND created_at >= now() - make_interval(hours => :hours)
       AND rule_id = ANY(:rules)
     GROUP BY rule_id
""")


def _names(value: Any) -> list[str]:
    """Entity names from a JSONB list that may hold strings or objects."""
    out: list[str] = []
    for item in value or []:
        if isinstance(item, dict):
            item = item.get("name") or item.get("hostname") or item.get("value") or item.get("ip")
        if isinstance(item, str) and item.strip() and item.strip() not in out:
            out.append(item.strip())
    return out


async def list_behaviours(db: AsyncSession, tenant_id: uuid.UUID, *, hours: int = 24, per_kind: int = 20) -> dict[str, Any]:
    """Each post-entry behaviour with its count and most recent alerts."""
    rules = list(BEHAVIOURS)
    counts = {
        r.rule_id: int(r.n) for r in (await db.execute(_BEHAVIOUR_COUNTS_SQL, {"t": tenant_id, "hours": hours, "rules": rules})).all()
    }
    rows = (await db.execute(_BEHAVIOURS_SQL, {"t": tenant_id, "hours": hours, "rules": rules, "per_kind": per_kind})).mappings().all()
    recent: dict[str, list[dict[str, Any]]] = {rule: [] for rule in rules}
    for r in rows:
        recent[r["rule_id"]].append(
            {
                "id": r["id"],
                "title": r["title"],
                "severity": r["severity"],
                "status": r["status"],
                "created_at": r["created_at"].isoformat(),
                "hosts": _names(r["affected_hosts"]),
                "ips": _names(r["affected_ips"]),
            }
        )
    return {
        "window_hours": hours,
        "behaviours": [{"rule_id": rule, **BEHAVIOURS[rule], "alerts": counts.get(rule, 0), "recent": recent[rule]} for rule in rules],
    }
