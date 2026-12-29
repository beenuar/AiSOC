"""Which important assets have a decoy beside them, and which decoys work.

Decoys for AI attack agents live in the honeytokens service's tables
(``honeytokens``, ``honeytoken_triggers``) in the same Postgres. This reads
them per tenant, beside the tenant's own inventory:

* **important assets**: inventory assets marked critical or high, and
  everything external attack-surface discovery found facing the internet
  (domains, subdomains, web services, API endpoints);
* **coverage**: for each, the live decoys planted on that host;
* **hit rates**: for each decoy, its touches, distinct sources and fake wins
  in the window, and when it was last rotated. A decoy nobody touches in a
  month is not proof of safety, and one touched daily by the same scanner is
  noise; the numbers are what tell those apart.

The honeytokens service is optional (the ``extras`` profile). Without its
tables there are no decoys, and the answer says "not deployed" rather than
reporting every asset as uncovered by a capability that is not running.

Column names read here are held equal to the honeytokens models by
``tests/test_decoy_coverage_live.py``.
"""

from __future__ import annotations

import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_TABLES_SQL = text("SELECT to_regclass('public.honeytokens') IS NOT NULL AND to_regclass('public.honeytoken_triggers') IS NOT NULL")

_DECOYS_SQL = text("""
    SELECT id::text AS id, status, metadata->'decoy' AS decoy, created_at
      FROM honeytokens
     WHERE tenant_id = :t
       AND token_type = 'decoy'
       AND status IN ('active', 'triggered')
       AND (expires_at IS NULL OR expires_at > now())
""")

_TOUCHES_SQL = text("""
    SELECT honeytoken_id::text AS id,
           count(*) AS touches,
           count(DISTINCT source_ip) AS sources,
           count(*) FILTER (WHERE (request_body->>'fake_win')::boolean) AS fake_wins,
           max(triggered_at) AS last_touch
      FROM honeytoken_triggers
     WHERE tenant_id = :t
       AND triggered_at >= now() - make_interval(days => :days)
     GROUP BY honeytoken_id
""")

_ASSETS_SQL = text("""
    SELECT name, fqdn, criticality, asset_type
      FROM assets
     WHERE tenant_id = :t
       AND criticality IN ('critical', 'high')
""")

_EXTERNAL_SQL = text("""
    SELECT value, asset_type::text AS asset_type
      FROM external_assets
     WHERE tenant_id = :t
       AND asset_type::text IN ('domain', 'subdomain', 'web_service', 'api_endpoint')
""")


def _host(value: str | None) -> str:
    """A bare lower-case host from a hostname, URL or host:port."""
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    return raw.split("/")[0].split(":")[0].rstrip(".")


async def decoy_coverage(db: AsyncSession, tenant_id: uuid.UUID, *, days: int = 30) -> dict[str, Any]:
    deployed = bool((await db.execute(_TABLES_SQL)).scalar())
    params = {"t": tenant_id, "days": days}

    important: dict[str, dict[str, Any]] = {}
    for row in (await db.execute(_ASSETS_SQL, params)).mappings():
        host = _host(row["fqdn"]) or _host(row["name"])
        if host:
            important.setdefault(host, {"host": host, "criticality": row["criticality"], "internet_facing": False, "sources": []})
            important[host]["sources"].append("inventory")
    for row in (await db.execute(_EXTERNAL_SQL, params)).mappings():
        host = _host(row["value"])
        if host:
            entry = important.setdefault(host, {"host": host, "criticality": None, "internet_facing": True, "sources": []})
            entry["internet_facing"] = True
            if "attack surface" not in entry["sources"]:
                entry["sources"].append("attack surface")

    if not deployed:
        return {
            "window_days": days,
            "deployed": False,
            "note": (
                "The honeytokens service's tables are not in this database, so no decoy can exist. Enable the extras profile to plant them."
            ),
            "totals": {"important": len(important), "covered": None, "decoys": None},
            "assets": sorted(important.values(), key=lambda a: a["host"]),
            "decoys": [],
        }

    touches = {r["id"]: r for r in (await db.execute(_TOUCHES_SQL, params)).mappings()}
    decoys: list[dict[str, Any]] = []
    by_host: dict[str, list[str]] = {}
    for row in (await db.execute(_DECOYS_SQL, params)).mappings():
        decoy = row["decoy"] or {}
        host = _host(decoy.get("host"))
        kind = str(decoy.get("kind") or "")
        hits = touches.get(row["id"])
        decoys.append(
            {
                "id": row["id"],
                "kind": kind,
                "host": host,
                "path": decoy.get("path"),
                "status": row["status"],
                "touches": int(hits["touches"]) if hits else 0,
                "sources": int(hits["sources"]) if hits else 0,
                "fake_wins": int(hits["fake_wins"]) if hits else 0,
                "last_touch": hits["last_touch"].isoformat() if hits and hits["last_touch"] else None,
                "rotations": int(decoy.get("rotations") or 0),
                "rotated_at": decoy.get("rotated_at"),
                "planted_at": row["created_at"].isoformat() if row["created_at"] else None,
                "on_important_asset": host in important,
            }
        )
        by_host.setdefault(host, []).append(kind)

    assets = []
    for host, entry in sorted(important.items()):
        kinds = sorted(by_host.get(host, []))
        assets.append({**entry, "decoys": kinds, "covered": bool(kinds)})
    decoys.sort(key=lambda d: (-d["touches"], d["host"], d["kind"]))
    return {
        "window_days": days,
        "deployed": True,
        "totals": {
            "important": len(assets),
            "covered": sum(1 for a in assets if a["covered"]),
            "decoys": len(decoys),
            "touched": sum(1 for d in decoys if d["touches"]),
            "fake_wins": sum(d["fake_wins"] for d in decoys),
        },
        "assets": assets,
        "decoys": decoys,
    }
