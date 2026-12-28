"""One AI attack agent across a managed portfolio.

An agent run against a provider's customers does not stop at the first one.
Each customer's tenant sees an actor; only the provider can see that it is the
same actor, and in what order it reached them. That order is the thing worth
knowing: the customers it has not reached yet are the ones to warn and harden
now, before it gets there.

Actors from different customers are the same agent when they share a TLS
fingerprint (the same client stack, whatever addresses it rotates through) or
a source address. Linking is transitive, so an agent that changed fingerprint
in one customer but reused an address from another is still one agent.

This module reads more than one tenant on purpose, under the same rules as
:mod:`app.services.mssp_portfolio`: the scope is a resolved
:class:`~app.services.org_scope.PortfolioScope` passed in, never read from the
request; the tenant list is bound, never interpolated; and nothing outside the
scope is named, counted or used to link. Seeded demo rows never join a real
cluster.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.org_scope import PortfolioScope, require_scope

_SEVERITY = ("info", "low", "medium", "high", "critical")
_MODES = ("unknown", "automated", "agentic")
MAX_ADDRESSES = 20
MAX_NOT_YET_HIT = 50

_SQL = text("""
    SELECT a.tenant_id, t.name AS tenant_name, a.severity,
           coalesce(a.event_time, a.created_at) AS at,
           a.enrichment_data -> 'agentic_actor' AS actor
      FROM alerts a JOIN tenants t ON t.id = a.tenant_id
     WHERE a.tenant_id = ANY(CAST(:ids AS uuid[]))
       AND a.created_at >= now() - make_interval(hours => :hours)
       AND a.enrichment_data ? 'agentic_actor'
       AND NOT coalesce(a.is_synthetic, false)
""")

_NAMES_SQL = text("SELECT id, name FROM tenants WHERE id = ANY(CAST(:ids AS uuid[]))")


@dataclass
class _Sighting:
    """One actor in one customer."""

    tenant_id: str
    tenant_name: str
    actor_key: str
    fingerprint: str
    addresses: set[str] = field(default_factory=set)
    signals: set[str] = field(default_factory=set)
    mode: str = "unknown"
    severity: int = 0
    alerts: int = 0
    first: datetime | None = None
    last: datetime | None = None


class _Links:
    def __init__(self) -> None:
        self.parent: dict[int, int] = {}

    def find(self, i: int) -> int:
        self.parent.setdefault(i, i)
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def join(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _cluster_id(sightings: list[_Sighting]) -> str:
    keys = sorted({s.fingerprint for s in sightings if s.fingerprint} or {s.actor_key for s in sightings})
    return hashlib.sha256("|".join(keys).encode()).hexdigest()[:12]


async def portfolio_clusters(db: AsyncSession, scope: PortfolioScope, *, hours: int = 168, min_tenants: int = 2) -> dict[str, Any]:
    tenant_ids = require_scope(scope)
    ids = [str(t) for t in tenant_ids]
    rows = (await db.execute(_SQL, {"ids": ids, "hours": hours})).mappings().all()

    sightings: dict[tuple[str, str], _Sighting] = {}
    for row in rows:
        actor = row["actor"] if isinstance(row["actor"], dict) else {}
        key = str(actor.get("actor_key") or "")
        if not key:
            continue
        tenant = str(row["tenant_id"])
        s = sightings.get((tenant, key))
        if s is None:
            s = _Sighting(tenant, str(row["tenant_name"]), key, str(actor.get("tls_fingerprint") or ""))
            sightings[(tenant, key)] = s
        s.addresses.update(str(a) for a in actor.get("addresses") or [] if a)
        s.signals.update(str(x.get("kind")) for x in actor.get("signals") or [] if isinstance(x, dict) and x.get("kind"))
        mode = str(actor.get("mode") or "unknown")
        if mode in _MODES and _MODES.index(mode) > _MODES.index(s.mode):
            s.mode = mode
        severity = str(row["severity"] or "").lower()
        if severity in _SEVERITY:
            s.severity = max(s.severity, _SEVERITY.index(severity))
        s.alerts += 1
        at = row["at"]
        if at is not None:
            s.first = at if s.first is None or at < s.first else s.first
            s.last = at if s.last is None or at > s.last else s.last

    items = list(sightings.values())
    links = _Links()
    by_fingerprint: dict[str, int] = {}
    by_address: dict[str, int] = {}
    by_key: dict[str, int] = {}
    for i, s in enumerate(items):
        links.find(i)
        for index, value in ((by_key, s.actor_key), (by_fingerprint, s.fingerprint)):
            if value:
                if value in index:
                    links.join(i, index[value])
                else:
                    index[value] = i
        for address in s.addresses:
            if address in by_address:
                links.join(i, by_address[address])
            else:
                by_address[address] = i

    groups: dict[int, list[_Sighting]] = {}
    for i, s in enumerate(items):
        groups.setdefault(links.find(i), []).append(s)

    names = {str(r.id): str(r.name) for r in (await db.execute(_NAMES_SQL, {"ids": ids})).all()}
    clusters: list[dict[str, Any]] = []
    for members in groups.values():
        per_tenant: dict[str, list[_Sighting]] = {}
        for s in members:
            per_tenant.setdefault(s.tenant_id, []).append(s)
        if len(per_tenant) < max(1, min_tenants):
            continue
        tenants = []
        for tenant, own in per_tenant.items():
            firsts = [s.first for s in own if s.first]
            lasts = [s.last for s in own if s.last]
            tenants.append(
                {
                    "tenant_id": tenant,
                    "tenant_name": own[0].tenant_name,
                    "first_seen": _iso(min(firsts) if firsts else None),
                    "last_seen": _iso(max(lasts) if lasts else None),
                    "alerts": sum(s.alerts for s in own),
                    "actor_keys": sorted({s.actor_key for s in own}),
                }
            )
        tenants.sort(key=lambda x: x["first_seen"] or "")
        starts = [min(s.first for s in own if s.first) for own in per_tenant.values() if any(s.first for s in own)]
        spread = int((max(starts) - min(starts)).total_seconds() // 60) if len(starts) > 1 else 0
        hit = set(per_tenant)
        not_yet = sorted(({"tenant_id": t, "tenant_name": names.get(t, "")} for t in ids if t not in hit), key=lambda x: x["tenant_name"])
        addresses = sorted({a for s in members for a in s.addresses})
        clusters.append(
            {
                "cluster_id": _cluster_id(members),
                "mode": max((s.mode for s in members), key=_MODES.index),
                "highest_severity": _SEVERITY[max(s.severity for s in members)],
                "actor_keys": sorted({s.actor_key for s in members}),
                "fingerprints": sorted({s.fingerprint for s in members if s.fingerprint}),
                "addresses": addresses[:MAX_ADDRESSES],
                "addresses_total": len(addresses),
                "signals": sorted({k for s in members for k in s.signals}),
                "alerts": sum(s.alerts for s in members),
                "tenants": tenants,
                "first_tenant": tenants[0],
                "spread_minutes": spread,
                "not_yet_hit": not_yet[:MAX_NOT_YET_HIT],
                "not_yet_hit_total": len(not_yet),
            }
        )

    clusters.sort(key=lambda c: (-len(c["tenants"]), -_MODES.index(c["mode"]), -_SEVERITY.index(c["highest_severity"])))
    return {
        "window_hours": hours,
        "min_tenants": min_tenants,
        "totals": {
            "clusters": len(clusters),
            "tenants_affected": len({t["tenant_id"] for c in clusters for t in c["tenants"]}),
            "tenants_in_scope": len(ids),
        },
        "clusters": clusters,
    }


__all__ = ["portfolio_clusters"]
