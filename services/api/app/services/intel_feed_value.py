"""How much each intelligence feed is worth in this deployment.

Feeds cost money and add noise, and almost nobody measures them. This
answers, per feed, three questions an analyst can check:

* how many indicators it put in the tenant's store, and how many of those
  an analyst has since marked false positive;
* how many alerts in the window matched one of its indicators;
* of those alerts, how analysts decided them.

Where the evidence comes from
-----------------------------
Fusion matches each alert against `threat_intel_iocs` and stores the matches,
each carrying the indicator's `source`, in `alerts.enrichment_data` under
`ti_hits` (or `tenant_ioc_hits` when an external enrichment answered too).
So "this feed matched this alert" is read from what fusion recorded at the
time, not re-derived from today's indicator list, which has changed since.

External enrichment hits (the `full` profile's lookups) carry no per-indicator
feed, so they are not attributed to any feed here rather than guessed at.

What the suggestion is, and is not
----------------------------------
A suggestion appears only when there is evidence for it. A feed whose
indicators matched nothing in the window is a retire candidate: it is cost
with no observed return. A feed whose matches analysts decided is scored on
precision once at least `MIN_DECIDED` of them were decided; below that the
precision is `None` with the reason, never a number from three alerts.
Nothing is retired automatically.

Freshness
---------
A feed that stopped delivering looks the same as one with nothing to say
until someone checks the dates. Each feed reports when its newest indicator
was added or last refreshed (the latest of `created_at`, `updated_at` and
`last_seen` across its indicators), how many whole days ago that was, and
`stale` once that passes the caller's threshold. A feed with no indicators
reads `no_indicators`, never a date. The feed row's own `last_polled_at` is
passed through as recorded, including when nothing has recorded it.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.alert_disposition import DECIDED_DISPOSITIONS

__all__ = ["CONFIRMED", "MIN_DECIDED", "NOISE", "STALE_AFTER_DAYS", "FeedValue", "feed_value_report"]

#: A feed whose newest indicator is older than this many days reads stale.
STALE_AFTER_DAYS = 7

#: Fewer decided alerts than this and precision is not reported.
MIN_DECIDED = 5

#: The match pointed at real malicious activity.
CONFIRMED: tuple[str, ...] = ("true_positive",)

#: The match fired but the activity was not malicious. `benign_true_positive`
#: counts as noise for a feed: the indicator matched, and acting on it would
#: still have been wasted effort. `duplicate` is neither and is excluded.
NOISE: tuple[str, ...] = ("false_positive", "benign", "benign_true_positive")

#: Precision at or above this is worth keeping; below `_RETIRE_BELOW` the
#: feed costs more analyst time than it returns.
_KEEP_AT = 0.5
_RETIRE_BELOW = 0.1


@dataclass(frozen=True)
class FeedValue:
    source: str
    subscribed: bool
    indicators: int
    indicators_marked_false_positive: int
    alerts_matched: int
    alerts_decided: int
    alerts_confirmed: int
    alerts_noise: int
    precision: float | None
    precision_note: str
    suggestion: str
    reason: str
    last_indicator_at: datetime | None
    days_since_last_indicator: int | None
    freshness: str
    last_polled_at: datetime | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


_INDICATORS_SQL = text("""
    SELECT source,
           count(*) FILTER (WHERE is_active AND NOT false_positive) AS indicators,
           count(*) FILTER (WHERE false_positive) AS marked_fp,
           max(GREATEST(created_at, updated_at, last_seen)) AS last_at,
           floor(extract(epoch FROM now() - max(GREATEST(created_at, updated_at, last_seen))) / 86400)::int AS age_days
      FROM threat_intel_iocs
     WHERE tenant_id = :t
     GROUP BY source
""")

_FEEDS_SQL = text("SELECT name, max(last_polled_at) AS last_polled_at FROM threat_intel_feeds WHERE tenant_id = :t GROUP BY name")

# One row per (feed, alert): an alert matching three indicators from one feed
# is one match for that feed, not three.
_MATCHES_SQL = text("""
    WITH hits AS (
        SELECT DISTINCT h ->> 'source' AS source, a.id, a.disposition
          FROM alerts a
          CROSS JOIN LATERAL jsonb_array_elements(
              CASE
                  WHEN jsonb_typeof(a.enrichment_data -> 'tenant_ioc_hits') = 'array'
                      THEN a.enrichment_data -> 'tenant_ioc_hits'
                  WHEN jsonb_typeof(a.enrichment_data -> 'ti_hits') = 'array'
                      THEN a.enrichment_data -> 'ti_hits'
                  ELSE '[]'::jsonb
              END
          ) AS h
         WHERE a.tenant_id = :t
           AND a.created_at >= now() - make_interval(days => :days)
           AND jsonb_typeof(h) = 'object'
           AND coalesce(h ->> 'source', '') <> ''
    )
    SELECT source,
           count(*) AS matched,
           count(*) FILTER (WHERE disposition = ANY(:decided)) AS decided,
           count(*) FILTER (WHERE disposition = ANY(:confirmed)) AS confirmed,
           count(*) FILTER (WHERE disposition = ANY(:noise)) AS noise
      FROM hits
     GROUP BY source
""")


def _judge(*, indicators: int, matched: int, decided: int, confirmed: int, noise: int, days: int) -> tuple[float | None, str, str, str]:
    """`(precision, precision_note, suggestion, reason)` for one feed."""
    graded = confirmed + noise
    if graded >= MIN_DECIDED:
        precision: float | None = round(confirmed / graded, 3)
        note = f"{confirmed} of {graded} decided matches were true positives"
    else:
        precision = None
        note = f"not measured: {graded} decided matches, {MIN_DECIDED} needed"

    if matched == 0:
        if indicators == 0:
            return precision, note, "check_ingest", "subscribed but no indicators from it are in the store"
        return (
            precision,
            note,
            "retire_candidate",
            f"{indicators} indicators matched no alert in {days} days",
        )
    if precision is None:
        return precision, note, "watch", f"{matched} matched alerts, too few decided to score"
    if precision < _RETIRE_BELOW:
        return precision, note, "retire_candidate", f"precision {precision:.0%} over {graded} decided matches"
    if precision >= _KEEP_AT:
        return precision, note, "keep", f"precision {precision:.0%} over {graded} decided matches"
    return precision, note, "watch", f"precision {precision:.0%} over {graded} decided matches"


def _freshness(age_days: int | None, stale_after_days: int) -> str:
    if age_days is None:
        return "no_indicators"
    return "stale" if age_days > stale_after_days else "fresh"


async def feed_value_report(
    db: AsyncSession, tenant_id: uuid.UUID, *, days: int = 30, stale_after_days: int = STALE_AFTER_DAYS
) -> list[FeedValue]:
    """Every feed the tenant subscribes to or holds indicators from, scored."""
    params = {"t": tenant_id}
    indicator_rows = {r.source: r for r in (await db.execute(_INDICATORS_SQL, params)).all()}
    polled = {r.name: r.last_polled_at for r in (await db.execute(_FEEDS_SQL, params)).all()}
    subscribed = set(polled)
    match_rows = {
        r.source: r
        for r in (
            await db.execute(
                _MATCHES_SQL,
                {
                    "t": tenant_id,
                    "days": days,
                    "decided": list(DECIDED_DISPOSITIONS),
                    "confirmed": list(CONFIRMED),
                    "noise": list(NOISE),
                },
            )
        ).all()
    }

    out: list[FeedValue] = []
    for source in sorted(set(indicator_rows) | subscribed | set(match_rows)):
        ind = indicator_rows.get(source)
        m = match_rows.get(source)
        indicators = int(ind.indicators) if ind else 0
        matched = int(m.matched) if m else 0
        decided = int(m.decided) if m else 0
        confirmed = int(m.confirmed) if m else 0
        noise = int(m.noise) if m else 0
        precision, note, suggestion, reason = _judge(
            indicators=indicators, matched=matched, decided=decided, confirmed=confirmed, noise=noise, days=days
        )
        out.append(
            FeedValue(
                source=source,
                subscribed=source in subscribed,
                indicators=indicators,
                indicators_marked_false_positive=int(ind.marked_fp) if ind else 0,
                alerts_matched=matched,
                alerts_decided=decided,
                alerts_confirmed=confirmed,
                alerts_noise=noise,
                precision=precision,
                precision_note=note,
                suggestion=suggestion,
                reason=reason,
                last_indicator_at=ind.last_at if ind else None,
                days_since_last_indicator=int(ind.age_days) if ind and ind.age_days is not None else None,
                freshness=_freshness(int(ind.age_days) if ind and ind.age_days is not None else None, stale_after_days),
                last_polled_at=polled.get(source),
            )
        )
    return out
