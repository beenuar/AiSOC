"""Readiness against AI attack agents, measured, with the next step for each part.

"How ready are we for AI-driven attacks?" gets answered with a questionnaire
when it is answered at all, and a questionnaire scores what people believe is
switched on. This scores what is: the edge telemetry that is connected and
syncing, the containment that is configured and what it did, the decoys that
are planted, what the exposure work covers, the AI tools nobody reviewed, and
whether anyone has practised.

Seven dimensions, each at a level from 0 to 3, each with the evidence that
put it there and the one step that would raise it:

* **see**: edge telemetry the agent scorer reads (WAF, CDN, web access logs),
  connected and healthy, and sources actually scored;
* **detect**: the share of AI attack frameworks' ATT&CK techniques the product
  covers, from the committed coverage artefact (the same for every tenant);
* **deceive**: decoys planted, and how many important assets they cover;
* **contain**: containment off, in preview, or live, and whether a live run
  contained an agent within fifteen minutes;
* **reduce_exposure**: assets scored, the attacker's-eye view switched on, and
  no critical exposure left;
* **govern_own_ai**: AI tools nobody reviewed or that were refused and still
  run;
* **practise**: people working the training lab and authorised tests run.

A dimension whose absence means "not set up" is a measured 0. One where an
empty answer cannot be told from "nothing there" (an AI inventory with no
entries: no AI tools, or no discovery source?) is ``None``, says "Not
measured" and is left out of the score, which is taken over the dimensions
that were measured and says how many that was.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import agentic_containment, agentic_exposure, attacker_view
from app.services.agentic_actors import coverage, list_actors
from app.services.decoy_coverage import decoy_coverage

#: Connectors that carry the web request telemetry the agent scorer reads.
EDGE_CONNECTORS = ("cloudflare", "imperva", "zeek_suricata")
#: A connector that has not synced in this long is not feeding anything.
STALE_AFTER = timedelta(hours=1)
#: A live run that contained within this is machine-speed containment.
FAST_CONTAIN_SECONDS = 15 * 60
STAGES = ((25, "initial"), (50, "developing"), (75, "defined"), (101, "leading"))

_EDGE_SQL = text("""
    SELECT connector_type, is_enabled, health_status, last_sync
      FROM connectors
     WHERE tenant_id = :t AND connector_type = ANY(:types)
""")
_ASSETS_SQL = text("""
    SELECT count(*) AS total,
           count(*) FILTER (WHERE sanctioned IS NULL) AS unreviewed,
           count(*) FILTER (WHERE sanctioned IS FALSE AND last_seen_at >= now() - interval '30 days') AS refused_running
      FROM aisoc_ai_assets
     WHERE tenant_id = :t
""")
_LAB_SQL = text("""
    SELECT count(DISTINCT user_id) AS people, count(*) AS attempts
      FROM agentic_lab_attempts
     WHERE tenant_id = CAST(:t AS uuid) AND created_at >= now() - interval '90 days'
""")
_TESTS_SQL = text("""
    SELECT count(*) FILTER (WHERE starts_at >= now() - interval '90 days') AS recent,
           count(*) FILTER (WHERE starts_at >= now() - interval '30 days') AS last_month
      FROM authorised_tests
     WHERE tenant_id = CAST(:t AS uuid)
""")


def _dimension(key: str, label: str, level: int | None, evidence: list[str], next_step: str | None) -> dict[str, Any]:
    return {"key": key, "label": label, "level": level, "of": 3, "evidence": evidence, "next_step": next_step if level != 3 else None}


async def _see(db: AsyncSession, tenant_id: uuid.UUID, now: datetime) -> dict[str, Any]:
    rows = (await db.execute(_EDGE_SQL, {"t": tenant_id, "types": list(EDGE_CONNECTORS)})).mappings().all()
    enabled = [r for r in rows if r["is_enabled"]]
    healthy = [
        r
        for r in enabled
        if str(r["health_status"] or "").lower() == "healthy" and r["last_sync"] is not None and now - r["last_sync"] <= STALE_AFTER
    ]
    scored = len((await list_actors(db, tenant_id, hours=30 * 24)).actors)
    evidence = [
        f"{len(enabled)} edge connector(s) enabled ({', '.join(sorted({r['connector_type'] for r in enabled})) or 'none'}), "
        f"{len(healthy)} healthy and synced in the last hour",
        f"{scored} source(s) scored by the agent scorer in the last 30 days",
    ]
    if not enabled:
        return _dimension(
            "see",
            "See AI agents",
            0,
            evidence,
            "Connect WAF, CDN or web access logs (Cloudflare, Imperva, Zeek HTTP): AI agents are told apart from that telemetry.",
        )
    if not healthy:
        return _dimension(
            "see", "See AI agents", 1, evidence, "An edge connector is enabled but not syncing; fix its credentials or reachability."
        )
    if not scored:
        return _dimension(
            "see",
            "See AI agents",
            2,
            evidence,
            "Edge telemetry arrives but no source has been scored yet; check the requests carry source address and TLS fingerprint.",
        )
    return _dimension("see", "See AI agents", 3, evidence, None)


def _detect() -> dict[str, Any]:
    frameworks = coverage().get("frameworks", [])
    if not frameworks:
        return _dimension(
            "detect", "Detect their techniques", None, ["Not measured: no coverage artefact"], "Rebuild agentic_coverage.json."
        )
    shares = [f["totals"]["covered"] / f["totals"]["techniques"] for f in frameworks if f["totals"].get("techniques")]
    share = sum(shares) / len(shares) if shares else 0.0
    level = 3 if share >= 0.8 else 2 if share >= 0.5 else 1 if share > 0 else 0
    names = ", ".join(f"{f['name']} {f['totals']['covered']}/{f['totals']['techniques']}" for f in frameworks)
    return _dimension(
        "detect",
        "Detect their techniques",
        level,
        [f"{round(share * 100)}% of AI attack frameworks' techniques covered by a detection ({names})"],
        "Close the framework gaps listed under detection coverage; each gap names its technique.",
    )


async def _deceive(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    data = await decoy_coverage(db, tenant_id)
    if not data.get("deployed"):
        return _dimension(
            "deceive",
            "Deceive them",
            0,
            ["Decoys are not deployed in this installation"],
            "Enable the extras profile and plant decoys on important assets.",
        )
    totals = data["totals"]
    decoys, important, covered = int(totals.get("decoys") or 0), int(totals.get("important") or 0), int(totals.get("covered") or 0)
    evidence = [f"{decoys} decoy(s) planted; {covered} of {important} important asset(s) have one"]
    if decoys == 0:
        return _dimension("deceive", "Deceive them", 1, evidence, "Plant a decoy credential or file on your most important asset.")
    if important and covered / important < 0.5:
        return _dimension("deceive", "Deceive them", 2, evidence, "Cover at least half of your important assets with a decoy.")
    return _dimension("deceive", "Deceive them", 3, evidence, None)


async def _contain(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    policies = (await agentic_containment.list_policies(db, tenant_id))["scenarios"]
    modes = [p["mode"] for p in policies]
    totals = (await agentic_containment.tempo(db, tenant_id, days=90))["totals"]
    median = totals["median_time_to_contain_seconds"]
    evidence = [
        f"{modes.count('live')} scenario(s) live, {modes.count('preview')} in preview, {modes.count('off')} off",
        f"{totals['contained']} of {totals['runs']} containment run(s) contained in 90 days; median time to contain "
        + ("not measured" if median is None else f"{round(median)} seconds"),
    ]
    if "live" not in modes and "preview" not in modes:
        return _dimension("contain", "Contain at machine speed", 0, evidence, "Turn containment on in preview for the tempo scenario.")
    if "live" not in modes:
        return _dimension("contain", "Contain at machine speed", 1, evidence, "Move a scenario you have watched in preview to live.")
    if median is None or median > FAST_CONTAIN_SECONDS:
        return _dimension(
            "contain", "Contain at machine speed", 2, evidence, "Shorten approvals until live containment lands within fifteen minutes."
        )
    return _dimension("contain", "Contain at machine speed", 3, evidence, None)


async def _reduce_exposure(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    score = await agentic_exposure.score(db, tenant_id, limit=0)
    scored = int(score["summary"]["assets_scored"])
    critical = int(score["summary"]["by_band"].get("critical", 0))
    enabled = bool((await attacker_view.get_settings(db, tenant_id)).get("enabled"))
    evidence = [
        f"{scored} exposed asset(s) scored, {critical} critical",
        "attacker's-eye view " + ("on" if enabled else "off"),
    ]
    if not scored:
        return _dimension(
            "reduce_exposure", "Shrink what they reach", 0, evidence, "Run attack surface discovery or import your external assets."
        )
    if not enabled:
        return _dimension(
            "reduce_exposure", "Shrink what they reach", 1, evidence, "Turn on the attacker's-eye view so new exposure raises an alert."
        )
    if critical:
        return _dimension("reduce_exposure", "Shrink what they reach", 2, evidence, "Close the reasons on the critical assets first.")
    return _dimension("reduce_exposure", "Shrink what they reach", 3, evidence, None)


async def _govern_own_ai(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    row = (await db.execute(_ASSETS_SQL, {"t": tenant_id})).mappings().one()
    total, unreviewed, refused = int(row["total"]), int(row["unreviewed"]), int(row["refused_running"])
    if total == 0:
        return _dimension(
            "govern_own_ai",
            "Govern our own AI",
            None,
            ["Not measured: the AI inventory is empty, which cannot be told apart from no discovery source"],
            "Connect an AI discovery source (provider audit, endpoint, OAuth audit) so the inventory fills.",
        )
    evidence = [f"{total} AI tool(s) in the inventory, {unreviewed} unreviewed, {refused} refused but still running"]
    if refused or unreviewed / total >= 0.5:
        return _dimension("govern_own_ai", "Govern our own AI", 1, evidence, "Review the unreviewed AI tools and remove refused ones.")
    if unreviewed:
        return _dimension("govern_own_ai", "Govern our own AI", 2, evidence, "Review the remaining unreviewed AI tools.")
    return _dimension("govern_own_ai", "Govern our own AI", 3, evidence, None)


async def _practise(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    lab = (await db.execute(_LAB_SQL, {"t": str(tenant_id)})).mappings().one()
    tests = (await db.execute(_TESTS_SQL, {"t": str(tenant_id)})).mappings().one()
    people, recent_tests, last_month = int(lab["people"]), int(tests["recent"]), int(tests["last_month"])
    evidence = [
        f"{people} person(s) practised in the training lab in 90 days ({int(lab['attempts'])} attempt(s))",
        f"{recent_tests} authorised test(s) in 90 days",
    ]
    if not people and not recent_tests:
        return _dimension("practise", "Practise", 0, evidence, "Have the team work the training lab, and register an authorised test.")
    if not (people and recent_tests):
        step = "Register and run an authorised test against your own estate." if people else "Have the team work the training lab."
        return _dimension("practise", "Practise", 1, evidence, step)
    if people < 3 or not last_month:
        return _dimension("practise", "Practise", 2, evidence, "Get three or more people through the lab and run a test each month.")
    return _dimension("practise", "Practise", 3, evidence, None)


async def assess(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    dimensions = [
        await _see(db, tenant_id, now),
        _detect(),
        await _deceive(db, tenant_id),
        await _contain(db, tenant_id),
        await _reduce_exposure(db, tenant_id),
        await _govern_own_ai(db, tenant_id),
        await _practise(db, tenant_id),
    ]
    measured = [d for d in dimensions if d["level"] is not None]
    score = round(100 * sum(d["level"] for d in measured) / (3 * len(measured))) if measured else 0
    stage = next(name for bound, name in STAGES if score < bound)
    weakest = sorted(measured, key=lambda d: d["level"])[:3]
    return {
        "score": score,
        "stage": stage,
        "measured": len(measured),
        "of": len(dimensions),
        "dimensions": dimensions,
        "next_steps": [{"key": d["key"], "label": d["label"], "step": d["next_step"]} for d in weakest if d["next_step"]],
        "assessed_at": now.isoformat(),
    }
