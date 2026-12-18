"""Per-rule outcomes measured from the alerts a rule actually raised.

The tuning workbench classified rules on ``DetectionRule.fp_rate`` and
``total_hits``, and nothing in the platform ever wrote either: both are set to
zero when a rule is created and only a test endpoint bumped the hit count. So
every rule read as quiet and clean, and the false-positive lanes of the
workbench (disable, add a suppression, raise the threshold) could not fire.
The detection truth table says the same from the other side: there was no
per-rule false-positive measurement anywhere.

This module measures it, per tenant, from ``alerts``: how often each rule
fired in a window, how many of those alerts an analyst (or the AI) decided,
how many of the decided ones were false positives, and when it last fired.

Why it is computed per tenant and never written back
----------------------------------------------------
Platform rules (``tenant_id IS NULL``) are one row shared by every tenant.
Writing one tenant's false-positive rate onto that row would show it to every
other tenant, which is a cross-tenant disclosure, and the next tenant's
refresh would overwrite it. So the figures are an overlay on the workbench,
computed for the caller's tenant on each read. The query is one aggregate over
an indexed window, which is what the workbench was trying to avoid paying and
is cheap at the scale it runs.

Semantics match :mod:`app.services.detection_tuner` so the two never disagree:
only ``false_positive`` counts against a rule; ``true_positive`` and
``benign_true_positive`` are valid detections; ``benign`` is decided but is
neither. Undecided alerts are excluded from the denominator, and a rule with no
decided alerts has no rate (``None``), not a rate of zero.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

FALSE_POSITIVE: frozenset[str] = frozenset({"false_positive"})
VALID_DETECTION: frozenset[str] = frozenset({"true_positive", "benign_true_positive"})
DECIDED: frozenset[str] = FALSE_POSITIVE | VALID_DETECTION | frozenset({"benign"})

#: Measurement window when the caller does not name one.
DEFAULT_WINDOW_DAYS = 30

#: A rule is a suppression candidate only on this much evidence. Matches the
#: tuner's ``min_samples`` so a rule cannot be a candidate here and below the
#: tuner's floor there.
SUPPRESSION_MIN_DECIDED = 10

#: And only at this false-positive rate with no valid detection at all: a rule
#: that caught one real intrusion in the window is not noise, whatever its rate.
SUPPRESSION_MIN_FP_RATE = 0.9


@dataclass(frozen=True)
class RuleOutcome:
    """What one rule did for one tenant over the window."""

    rule_id: str
    rule_name: str | None
    fires: int
    decided: int
    false_positives: int
    valid_detections: int
    last_fired: datetime | None

    @property
    def fp_rate(self) -> float | None:
        """False positives over decided alerts; ``None`` when nothing was decided."""
        return round(self.false_positives / self.decided, 4) if self.decided else None

    @property
    def suppression_candidate(self) -> bool:
        rate = self.fp_rate
        return (
            self.decided >= SUPPRESSION_MIN_DECIDED and rate is not None and rate >= SUPPRESSION_MIN_FP_RATE and self.valid_detections == 0
        )

    def as_dict(self) -> dict[str, Any]:
        body = asdict(self)
        body["last_fired"] = self.last_fired.isoformat() if self.last_fired else None
        body["fp_rate"] = self.fp_rate
        body["suppression_candidate"] = self.suppression_candidate
        return body


_OUTCOMES_SQL = text(
    """
    SELECT rule_id,
           max(rule_name) AS rule_name,
           count(*) AS fires,
           count(*) FILTER (WHERE disposition = ANY(:decided)) AS decided,
           count(*) FILTER (WHERE disposition = ANY(:fp)) AS false_positives,
           count(*) FILTER (WHERE disposition = ANY(:valid)) AS valid_detections,
           max(created_at) AS last_fired
      FROM alerts
     WHERE tenant_id = :tenant_id
       AND rule_id IS NOT NULL
       AND rule_id <> ''
       AND created_at > now() - make_interval(days => :days)
     GROUP BY rule_id
     ORDER BY fires DESC, rule_id
     LIMIT :limit
    """
)


async def measure_rule_outcomes(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    window_days: int = DEFAULT_WINDOW_DAYS,
    limit: int = 5000,
) -> dict[str, RuleOutcome]:
    """Per-rule outcomes for ``tenant_id`` over the last ``window_days`` days, keyed by ``alerts.rule_id``."""
    rows = (
        await db.execute(
            _OUTCOMES_SQL,
            {
                "tenant_id": tenant_id,
                "days": int(window_days),
                "limit": int(limit),
                "decided": sorted(DECIDED),
                "fp": sorted(FALSE_POSITIVE),
                "valid": sorted(VALID_DETECTION),
            },
        )
    ).fetchall()
    return {
        str(row.rule_id): RuleOutcome(
            rule_id=str(row.rule_id),
            rule_name=row.rule_name,
            fires=int(row.fires),
            decided=int(row.decided),
            false_positives=int(row.false_positives),
            valid_detections=int(row.valid_detections),
            last_fired=row.last_fired,
        )
        for row in rows
    }
