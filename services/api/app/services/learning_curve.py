"""Whether this tenant's feedback is changing what the agent gets wrong.

Every AI SOC claims to learn the environment. This shows the evidence a
tenant can check for itself, month by month:

* **replaced share**: of the alerts the agent triaged that month, the share
  whose verdict an analyst replaced (`disposition_source = 'analyst'` on an
  alert the agent triaged). Falling is what learning looks like.
* **memory written**: organisation memory produced from analyst feedback
  that month, i.e. corroborated context statements and verdict overrides the
  agent consults on later alerts.

What the number is, precisely
-----------------------------
"Replaced" means an analyst set the verdict after the agent did. It includes
an analyst deciding an alert the agent abstained on (`needs_review`), because
the alert row keeps only the latest verdict and so cannot tell a correction
from a completion. The note on the response says so. It is therefore an upper
bound on the agent's error rate, and its trend is the useful part.

A month with fewer than `MIN_TRIAGED` triaged alerts has no rate: a share of
four alerts moves by 25 points on one click.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import date
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

__all__ = ["MIN_TRIAGED", "NOTE", "MonthPoint", "learning_curve"]

MIN_TRIAGED = 20

NOTE = (
    "Replaced share: of the alerts the agent triaged in the month, the share whose verdict an analyst "
    "later set. It includes alerts the agent declined to decide, so it is an upper bound on the agent's "
    "error rate; the trend is what shows learning."
)


@dataclass(frozen=True)
class MonthPoint:
    month: date
    ai_triaged: int
    analyst_replaced: int
    replaced_share: float | None
    context_statements_written: int
    overrides_remembered: int

    def as_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["month"] = self.month.isoformat()
        return out


_SQL = text("""
    WITH months AS (
        SELECT generate_series(
                   date_trunc('month', now()) - make_interval(months => :months - 1),
                   date_trunc('month', now()),
                   interval '1 month'
               )::date AS month
    ),
    triage AS (
        SELECT date_trunc('month', created_at)::date AS month,
               count(*) AS ai_triaged,
               count(*) FILTER (WHERE disposition_source = 'analyst') AS replaced
          FROM alerts
         WHERE tenant_id = :t
           AND created_at >= (SELECT min(month) FROM months)
           AND (ai_summary IS NOT NULL OR ai_score IS NOT NULL)
         GROUP BY 1
    ),
    statements AS (
        SELECT date_trunc('month', created_at)::date AS month, count(*) AS n
          FROM aisoc_context_statements
         WHERE tenant_id = :t AND created_at >= (SELECT min(month) FROM months)
         GROUP BY 1
    ),
    overrides AS (
        SELECT date_trunc('month', created_at)::date AS month, count(*) AS n
          FROM aisoc_institutional_memory
         WHERE tenant_id = :t_text AND analyst_override
           AND created_at >= (SELECT min(month) FROM months)
         GROUP BY 1
    )
    SELECT m.month,
           coalesce(tr.ai_triaged, 0) AS ai_triaged,
           coalesce(tr.replaced, 0) AS replaced,
           coalesce(st.n, 0) AS statements,
           coalesce(ov.n, 0) AS overrides
      FROM months m
      LEFT JOIN triage tr ON tr.month = m.month
      LEFT JOIN statements st ON st.month = m.month
      LEFT JOIN overrides ov ON ov.month = m.month
     ORDER BY m.month
""")


async def learning_curve(db: AsyncSession, tenant_id: uuid.UUID, *, months: int = 6) -> list[MonthPoint]:
    """One point per calendar month, oldest first, the current month last."""
    rows = (await db.execute(_SQL, {"t": tenant_id, "t_text": str(tenant_id), "months": months})).all()
    out: list[MonthPoint] = []
    for r in rows:
        triaged = int(r.ai_triaged)
        replaced = int(r.replaced)
        out.append(
            MonthPoint(
                month=r.month,
                ai_triaged=triaged,
                analyst_replaced=replaced,
                replaced_share=round(replaced / triaged, 3) if triaged >= MIN_TRIAGED else None,
                context_statements_written=int(r.statements),
                overrides_remembered=int(r.overrides),
            )
        )
    return out
