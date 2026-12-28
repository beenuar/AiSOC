"""The executive briefing on AI attack agents: one page for leadership.

A board or a CISO asks four things about AI-driven attacks, and none of them
is "show me the alerts": were we attacked by AI agents, did we stop them and
how fast, what would an agent reach first, and are our own AI tools a way in.
Each answer already exists in the product, in a different place. This reads
them for one tenant and one period and writes them in one page, with the
decisions the facts support.

Every figure comes from rows in this tenant. Where a figure could not be
measured (no containment ran, nothing was scored for exposure) the briefing
says "not measured" rather than printing a zero that reads as good news. The
decisions are derived from the facts, never from a template: there is no
"enable containment" ask unless an AI agent went uncontained in a scenario
whose containment is off.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import agentic_containment, agentic_exposure, agentic_maturity, agentic_timeline, agentic_verdict
from app.services.agentic_actors import list_actors

#: Timelines are read for at most this many AI agents; the rest are counted.
MAX_TIMELINES = 25

_ORDER = {s: i for i, s in enumerate(agentic_timeline.STAGES)}

_UNREVIEWED_SQL = text("""
    SELECT count(*) FROM aisoc_ai_assets
     WHERE tenant_id = :t AND sanctioned IS NULL AND first_seen_at >= :since
""")
_REFUSED_RUNNING_SQL = text("""
    SELECT count(*) FROM aisoc_ai_assets
     WHERE tenant_id = :t AND sanctioned IS FALSE AND last_seen_at >= :since
""")
_INFECTIONS_SQL = text("""
    SELECT count(*) FROM alerts
     WHERE tenant_id = :t AND created_at >= :since AND coalesce(tags, '[]'::jsonb) ? 'prompt-infection'
""")


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return "Not measured"
    if seconds < 120:
        return f"{int(seconds)} seconds"
    if seconds < 7200:
        return f"{round(seconds / 60)} minutes"
    return f"{seconds / 3600:.1f} hours"


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _n(value: int | None) -> str:
    return "Not measured" if value is None else str(value)


async def build(db: AsyncSession, tenant_id: uuid.UUID, *, days: int = 7, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    since = now - timedelta(days=days)
    hours = days * 24
    t = str(tenant_id)

    # Were we attacked by AI agents?
    overview = await list_actors(db, tenant_id, hours=hours)
    verdicts: dict[str, dict[str, Any]] = {}
    for actor in overview.actors:
        covering = await agentic_verdict.authorised_test_for(db, tenant_id, actor)
        verdicts[actor.actor_key] = agentic_verdict.judge(actor, authorised_test=covering)
    counts = {v: sum(1 for x in verdicts.values() if x["verdict"] == v) for v in agentic_verdict.VERDICTS}
    agents: dict[str, Any] = {
        "sources": len(overview.actors),
        "ai_agents": counts["ai_agent"] + counts["likely_ai_agent"],
        "confirmed": counts["ai_agent"],
        "likely": counts["likely_ai_agent"],
        "automated": counts["automated"],
        "inconclusive": counts["inconclusive"],
        "authorised_tests": counts["authorised_test"],
    }

    # Did we stop them, and how fast?
    ai_keys = [k for k, v in verdicts.items() if v["verdict"] in ("ai_agent", "likely_ai_agent")]
    contained = kept_acting = not_contained = 0
    furthest_uncontained: str | None = None
    uncontained_scenarios: dict[str, int] = {}
    for key in ai_keys[:MAX_TIMELINES]:
        try:
            timeline = await agentic_timeline.build(db, tenant_id, key, hours=hours, now=now)
        except agentic_timeline.UnknownActor:
            continue
        verdict = timeline["summary"]["verdict"]
        if verdict == "not_contained":
            not_contained += 1
            stage = timeline["summary"]["furthest_stage"]
            if stage in _ORDER and (furthest_uncontained is None or _ORDER[stage] > _ORDER[furthest_uncontained]):
                furthest_uncontained = stage
            for scenario in {
                s.key
                for e in timeline["entries"]
                if e["kind"] == "alert" and (s := agentic_containment.scenario_for(e.get("rule_id"))) is not None
            }:
                uncontained_scenarios[scenario] = uncontained_scenarios.get(scenario, 0) + 1
        else:
            contained += 1
            kept_acting += verdict == "contained_but_kept_acting"
    tempo = (await agentic_containment.tempo(db, tenant_id, days=days))["totals"]
    response: dict[str, Any] = {
        "ai_agents_contained": contained,
        "ai_agents_kept_acting_after_containment": kept_acting,
        "ai_agents_not_contained": not_contained,
        "ai_agents_not_read": max(0, len(ai_keys) - MAX_TIMELINES),
        "containment_runs": tempo["runs"],
        "median_time_to_contain_seconds": tempo["median_time_to_contain_seconds"],
        "ahead_of_attacker_rate": tempo["ahead_rate"],
        "furthest_stage_uncontained": furthest_uncontained,
    }

    # What would an agent reach first?
    exposure_raw = await agentic_exposure.score(db, tenant_id, limit=3)
    scored = int(exposure_raw["summary"]["assets_scored"])
    bands = exposure_raw["summary"]["by_band"]
    exposure: dict[str, Any] = {
        "measured": scored > 0,
        "assets_scored": scored,
        "critical": int(bands.get("critical", 0)) if scored else None,
        "high": int(bands.get("high", 0)) if scored else None,
        "top": [
            {"name": (a.get("matched_asset") or {}).get("name") or a.get("host") or a.get("value"), "band": a.get("band")}
            for a in exposure_raw["assets"][:3]
        ]
        if scored
        else [],
    }

    # Are our own AI tools a way in?
    own_ai: dict[str, Any] = {
        "unreviewed_ai_assets": int((await db.execute(_UNREVIEWED_SQL, {"t": t, "since": since})).scalar() or 0),
        "refused_still_running": int((await db.execute(_REFUSED_RUNNING_SQL, {"t": t, "since": since})).scalar() or 0),
        "prompt_infections": int((await db.execute(_INFECTIONS_SQL, {"t": t, "since": since})).scalar() or 0),
    }

    policies = {p["scenario"]: p for p in (await agentic_containment.list_policies(db, tenant_id))["scenarios"]}
    decisions: list[dict[str, Any]] = []
    off = {k: n for k, n in uncontained_scenarios.items() if policies.get(k, {}).get("mode") == "off"}
    if off:
        labels = "; ".join(f"{policies[k]['label']} ({k})" for k in sorted(off))
        decisions.append(
            {
                "kind": "turn_on_containment",
                "title": "Turn on containment, in preview, where AI agents went uncontained",
                "detail": f"{_count(sum(off.values()), 'AI agent')} went uncontained in scenarios whose containment is off: {labels}. "
                "Preview attaches the plan to each alert for approval; nothing acts until someone approves it.",
                "count": sum(off.values()),
            }
        )
    if exposure["measured"] and (exposure["critical"] or exposure["high"]):
        decisions.append(
            {
                "kind": "harden_exposure",
                "title": "Fix what an AI agent would reach first",
                "detail": f"{exposure['critical']} critical and {_count(int(exposure['high'] or 0), 'high exposure asset')}: "
                + ", ".join(str(a["name"]) for a in exposure["top"] if a["name"]),
                "count": int(exposure["critical"] or 0) + int(exposure["high"] or 0),
            }
        )
    if own_ai["unreviewed_ai_assets"]:
        decisions.append(
            {
                "kind": "review_ai_assets",
                "title": "Review the AI tools nobody approved",
                "detail": f"{_count(own_ai['unreviewed_ai_assets'], 'AI tool')} appeared this period without a review.",
                "count": own_ai["unreviewed_ai_assets"],
            }
        )
    if own_ai["refused_still_running"]:
        decisions.append(
            {
                "kind": "refused_ai_running",
                "title": "Remove AI tools that were refused but still run",
                "detail": f"{_count(own_ai['refused_still_running'], 'refused AI tool')} still seen this period.",
                "count": own_ai["refused_still_running"],
            }
        )
    if own_ai["prompt_infections"]:
        decisions.append(
            {
                "kind": "prompt_infection",
                "title": "Note attempts to instruct our triage agent",
                "detail": f"{_count(own_ai['prompt_infections'], 'alert')} carried text that tried to instruct the triage agent. "
                "Those verdicts were quarantined for a person, not acted on.",
                "count": own_ai["prompt_infections"],
            }
        )
    if not overview.actors:
        decisions.append(
            {
                "kind": "connect_edge_logs",
                "title": "Make sure AI agents can be seen",
                "detail": "No source was scored this period. AI agents are recognised from WAF, CDN, load balancer "
                "and API gateway logs; check those are connected before reading this as a quiet period.",
                "count": 0,
            }
        )

    if agents["ai_agents"]:
        headline = (
            f"{_count(agents['ai_agents'], 'AI attack agent')} in the last {days} days: {contained} contained, "
            f"{not_contained} not contained. Median time to contain: {_duration(response['median_time_to_contain_seconds'])}."
        )
    elif overview.actors:
        headline = f"No AI attack agent in the last {days} days; {_count(agents['automated'], 'automated source')}, none shown to reason."
    else:
        headline = f"No source was scored in the last {days} days, so AI attack agents could not be seen."

    maturity = await agentic_maturity.assess(db, tenant_id, now=now)
    body = {
        "tenant_id": t,
        "period": {"from": since.isoformat(), "to": now.isoformat(), "days": days},
        "headline": headline,
        "agents": agents,
        "response": response,
        "exposure": exposure,
        "own_ai": own_ai,
        "decisions": decisions,
        "readiness": {
            "score": maturity["score"],
            "stage": maturity["stage"],
            "measured": maturity["measured"],
            "of": maturity["of"],
            "next_steps": maturity["next_steps"],
        },
    }
    body["markdown"] = _markdown(body)
    return body


def _markdown(b: dict[str, Any]) -> str:
    a, r, e, o = b["agents"], b["response"], b["exposure"], b["own_ai"]
    lines = [
        "# AI attack agents: executive briefing",
        "",
        f"{b['period']['from'][:10]} to {b['period']['to'][:10]} ({b['period']['days']} days)",
        "",
        f"**{b['headline']}**",
        "",
        "## Were we attacked by AI agents?",
        "",
        f"- AI attack agents: {a['ai_agents']} ({a['confirmed']} confirmed by their behaviour, {a['likely']} likely from intelligence)",
        f"- Automated sources not shown to reason: {a['automated']}",
        f"- Our own authorised tests: {a['authorised_tests']}",
        "",
        "## Did we stop them, and how fast?",
        "",
        f"- Contained: {r['ai_agents_contained']} (of which kept acting afterwards: {r['ai_agents_kept_acting_after_containment']})",
        f"- Not contained: {r['ai_agents_not_contained']}"
        + (f", the furthest reaching {r['furthest_stage_uncontained']}" if r["furthest_stage_uncontained"] else ""),
        f"- Median time to contain: {_duration(r['median_time_to_contain_seconds'])}",
        "- Faster than the attacker's own pace: "
        + ("Not measured" if r["ahead_of_attacker_rate"] is None else f"{round(r['ahead_of_attacker_rate'] * 100)}% of measured runs"),
        "",
        "## What would an AI agent reach first?",
        "",
    ]
    if e["measured"]:
        lines.append(f"- Critical: {e['critical']}, high: {e['high']}, of {e['assets_scored']} exposed assets scored")
        lines.extend(f"- {x['name']} ({x['band']})" for x in e["top"] if x["name"])
    else:
        lines.append("- Not measured: no exposed asset has been discovered and scored")
    lines += [
        "",
        "## Are our own AI tools a way in?",
        "",
        f"- AI tools nobody has reviewed: {_n(o['unreviewed_ai_assets'])}",
        f"- Refused AI tools still running: {_n(o['refused_still_running'])}",
        f"- Alerts that tried to instruct our triage agent: {_n(o['prompt_infections'])}",
        "",
        "## How ready are we?",
        "",
        f"- Readiness: {b['readiness']['score']}/100 ({b['readiness']['stage']}), over {b['readiness']['measured']} of "
        f"{b['readiness']['of']} dimensions measured",
        *(f"- Next: {s['label']}: {s['step']}" for s in b["readiness"]["next_steps"]),
        "",
        "## Decisions",
        "",
    ]
    if b["decisions"]:
        lines.extend(f"{i}. **{d['title']}.** {d['detail']}" for i, d in enumerate(b["decisions"], start=1))
    else:
        lines.append("None this period.")
    return "\n".join(lines) + "\n"
