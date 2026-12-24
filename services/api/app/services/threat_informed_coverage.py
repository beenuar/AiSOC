"""Coverage gaps ranked by the threat actors that target this tenant.

``detection_coverage_gaps`` ranks what a tenant's *connected sources* are
not covered for. This ranks the other way round: start from who attacks
organisations like this one (MITRE ATT&CK groups, with the sectors and
countries the MISP galaxy records them targeting), take the techniques
those groups use, and order the ones with no executable rule by how many
relevant groups use them.

The tenant says who it is with a threat profile (sectors from a fixed
vocabulary, countries as ISO codes), stored on the tenant row under
``settings.threat_profile``. Without one there is no ranking, and the
answer says so rather than returning an empty list that reads as "nothing
missing".

What a score is
---------------
Each relevant group contributes 1 for a sector match and 1 for a country
match (2 when both), and a technique's score is the sum over the relevant
groups that use it. It orders work; it is not a likelihood. Groups with no
recorded sector or country are never relevant to anyone, and the answer
counts them so that the reader knows the ranking does not see them.

Artefacts: ``app/data/threat_actor_profiles.json`` (pinned sources) and
``app/data/threat_informed_coverage.json`` (executable rules per technique),
both from ``scripts/build_threat_informed_coverage.py``.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.models.tenant import Tenant

_DATA = Path(__file__).resolve().parents[1] / "data"
SETTINGS_KEY = "threat_profile"


@lru_cache(maxsize=1)
def profiles() -> dict[str, Any]:
    return json.loads((_DATA / "threat_actor_profiles.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def coverage() -> dict[str, list[str]]:
    return json.loads((_DATA / "threat_informed_coverage.json").read_text(encoding="utf-8"))["executable_rules"]


class ProfileError(ValueError):
    """A sector or country the vocabulary does not know."""


def vocabulary() -> dict[str, Any]:
    data = profiles()
    return {
        "sectors": data["sector_vocabulary"],
        "countries": [{"code": code, **meta} for code, meta in sorted(data["countries"].items(), key=lambda kv: kv[1]["name"])],
    }


def validate_profile(sectors: list[str], countries: list[str]) -> dict[str, list[str]]:
    data = profiles()
    s = sorted({x.strip().lower() for x in sectors if x and x.strip()})
    c = sorted({x.strip().upper() for x in countries if x and x.strip()})
    bad_s = [x for x in s if x not in data["sector_vocabulary"]]
    bad_c = [x for x in c if x not in data["countries"]]
    if bad_s or bad_c:
        parts = []
        if bad_s:
            parts.append(f"unknown sector(s): {', '.join(bad_s)}")
        if bad_c:
            parts.append(f"country code(s) no profiled group is recorded targeting, or not ISO codes: {', '.join(bad_c)}")
        raise ProfileError("; ".join(parts))
    return {"sectors": s, "countries": c}


async def load_profile(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any] | None:
    raw = (await db.execute(select(Tenant.settings).where(Tenant.id == tenant_id))).scalar_one_or_none() or {}
    value = raw.get(SETTINGS_KEY) if isinstance(raw, dict) else None
    return value if isinstance(value, dict) else None


async def save_profile(db: AsyncSession, tenant_id: uuid.UUID, profile: dict[str, list[str]], actor: str) -> dict[str, Any]:
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalar_one_or_none()
    if tenant is None:
        raise ProfileError("tenant not found")
    stored = {**profile, "updated_at": datetime.now(UTC).isoformat(), "updated_by": actor}
    settings = dict(tenant.settings or {})
    settings[SETTINGS_KEY] = stored
    tenant.settings = settings
    tenant.updated_at = datetime.now(UTC)
    flag_modified(tenant, "settings")
    await db.commit()
    return stored


def rank(profile: dict[str, Any] | None, *, limit: int = 50, include_covered: bool = False) -> dict[str, Any]:
    data = profiles()
    cov = coverage()
    unprofiled = sum(1 for a in data["actors"] if not a["sectors"] and not a["countries"])
    base = {
        "sources": data["sources"],
        "groups_total": len(data["actors"]),
        "groups_without_sector_or_country": unprofiled,
    }
    sectors = set((profile or {}).get("sectors") or [])
    countries = set((profile or {}).get("countries") or [])
    if not sectors and not countries:
        return {
            **base,
            "profile": None,
            "relevant_groups": [],
            "techniques": [],
            "note": "No threat profile is set for this tenant, so nothing is ranked. Set its sectors and countries.",
        }

    relevant = []
    for actor in data["actors"]:
        s_hit = sorted(sectors.intersection(actor["sectors"]))
        c_hit = sorted(countries.intersection(actor["countries"]))
        weight = (1 if s_hit else 0) + (1 if c_hit else 0)
        if weight:
            relevant.append(
                {"id": actor["id"], "name": actor["name"], "weight": weight, "sectors": s_hit, "countries": c_hit, "actor": actor}
            )

    techniques: dict[str, dict[str, Any]] = {}
    for r in relevant:
        for tid in r["actor"]["techniques"]:
            t = techniques.setdefault(
                tid,
                {
                    "id": tid,
                    "name": data["techniques"].get(tid, {}).get("name", tid),
                    "tactics": data["techniques"].get(tid, {}).get("tactics", []),
                    "score": 0,
                    "groups": [],
                    "executable_rules": len(cov.get(tid, [])),
                },
            )
            t["score"] += r["weight"]
            t["groups"].append(r["name"])

    rows = sorted(techniques.values(), key=lambda t: (t["executable_rules"] > 0, -t["score"], t["id"]))
    gaps = [t for t in rows if t["executable_rules"] == 0]
    shown = rows if include_covered else gaps
    for t in shown:
        t["groups"] = sorted(t["groups"])
    total_weight = sum(t["score"] for t in rows) or 1
    return {
        **base,
        "profile": {"sectors": sorted(sectors), "countries": sorted(countries)},
        "relevant_groups": [
            {"id": r["id"], "name": r["name"], "weight": r["weight"], "sectors": r["sectors"], "countries": r["countries"]}
            for r in sorted(relevant, key=lambda r: (-r["weight"], r["name"]))
        ],
        "summary": {
            "techniques_used": len(rows),
            "techniques_with_executable_rule": len(rows) - len(gaps),
            "gaps": len(gaps),
            # Each technique weighted by its score: the share of what the
            # relevant groups do, by this ranking's own weighting, that has
            # at least one executable rule.
            "weighted_coverage": round(sum(t["score"] for t in rows if t["executable_rules"]) / total_weight, 3),
        },
        "techniques": shown[:limit],
        "note": (
            "A technique's score is the sum, over relevant groups using it, of 1 for a sector match plus 1 for a "
            "country match. It orders the work and is not a likelihood. An executable rule mapped to a technique "
            "is not proof the technique is detected in every form."
        ),
    }
