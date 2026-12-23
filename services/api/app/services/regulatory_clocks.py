"""Regulatory reporting clocks on a case, and a draft each report can start from.

When an incident triggers a reporting duty, the deadline runs from a moment
the regulator defines and it is short. Nothing on a case recorded which duties
applied, when each clock started, or whether the report went, so the only
timer was whoever remembered.

What this does and does not decide
----------------------------------
It does **not** decide whether a duty applies. That is a legal judgement
(is the entity in scope, is the incident "significant", is it "material"),
and a tool that made it would be giving legal advice it cannot stand behind.
An analyst or the reporting officer starts the clocks that apply and says
from when.

It does compute each deadline from that start, keep it visible, record when
the report was filed and by whom, and produce a draft that carries every fact
the case already holds and marks every fact it does not as a blank to fill.
It never writes a figure the case does not contain.

The rules, and where each comes from (checked 2026-12-21)
---------------------------------------------------------
* ``cert_in``: India, CERT-In directions of 28 April 2022: report within six
  hours of noticing the incident or being told of it.
* ``nis2_early_warning`` / ``nis2_notification`` / ``nis2_final_report``:
  EU Directive 2022/2555 Article 23: early warning within 24 hours of
  becoming aware of a significant incident, incident notification within
  72 hours, final report within one month (of the notification; this module
  measures it from the same awareness time, which is the earlier and safer
  reading, and says so in the draft).
* ``gdpr_art33``: GDPR Article 33(1): without undue delay and, where
  feasible, not later than 72 hours after becoming aware of a personal data
  breach.
* ``sec_8k_item_105``: US SEC Form 8-K Item 1.05: within four business days
  of determining the incident is material. Business days here are Monday to
  Friday; US federal holidays are **not** subtracted, so the computed
  deadline can be a day earlier than the legal one and never later.

All times are UTC.
"""

from __future__ import annotations

import calendar
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

Regime = Literal["cert_in", "nis2_early_warning", "nis2_notification", "nis2_final_report", "gdpr_art33", "sec_8k_item_105"]

#: Written where the case holds no fact. Never a guess.
BLANK: Final[str] = "[to be completed by the reporting officer]"

#: The draft's closing line, saying where its facts came from.
_PROVENANCE: Final[str] = (
    "Facts in sections 2 and 3 are drawn from the case and its linked alerts. "
    "Every field marked as to be completed is something AiSOC does not hold; it has not been estimated."
)


@dataclass(frozen=True)
class RegimeRule:
    key: str
    label: str
    authority: str
    starts_from: str
    hours: int = 0
    months: int = 0
    business_days: int = 0
    note: str = ""


RULES: Final[dict[str, RegimeRule]] = {
    "cert_in": RegimeRule(
        key="cert_in",
        label="CERT-In incident report",
        authority="CERT-In (Indian Computer Emergency Response Team)",
        starts_from="when the incident was noticed or brought to notice",
        hours=6,
    ),
    "nis2_early_warning": RegimeRule(
        key="nis2_early_warning",
        label="NIS2 early warning (Article 23)",
        authority="the national CSIRT or competent authority",
        starts_from="when the entity became aware of the significant incident",
        hours=24,
    ),
    "nis2_notification": RegimeRule(
        key="nis2_notification",
        label="NIS2 incident notification (Article 23)",
        authority="the national CSIRT or competent authority",
        starts_from="when the entity became aware of the significant incident",
        hours=72,
    ),
    "nis2_final_report": RegimeRule(
        key="nis2_final_report",
        label="NIS2 final report (Article 23)",
        authority="the national CSIRT or competent authority",
        starts_from="when the entity became aware of the significant incident",
        months=1,
        note=("Article 23 counts the month from the incident notification; this clock counts it from awareness, which is never later."),
    ),
    "gdpr_art33": RegimeRule(
        key="gdpr_art33",
        label="GDPR Article 33 breach notification",
        authority="the competent data protection supervisory authority",
        starts_from="when the controller became aware of the personal data breach",
        hours=72,
        note="A notification made after 72 hours must give the reasons for the delay.",
    ),
    "sec_8k_item_105": RegimeRule(
        key="sec_8k_item_105",
        label="SEC Form 8-K Item 1.05",
        authority="the US Securities and Exchange Commission",
        starts_from="when the registrant determined the incident is material",
        business_days=4,
        note="Business days are Monday to Friday; federal holidays are not subtracted, so this is never later than the legal deadline.",
    ),
}


def _add_months(start: datetime, months: int) -> datetime:
    month_index = start.month - 1 + months
    year = start.year + month_index // 12
    month = month_index % 12 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    return start.replace(year=year, month=month, day=day)


def _add_business_days(start: datetime, days: int) -> datetime:
    current = start
    added = 0
    while added < days:
        current += timedelta(days=1)
        if current.weekday() < 5:
            added += 1
    return current


def due_at(regime: str, started_at: datetime) -> datetime:
    """The deadline for ``regime`` started at ``started_at`` (UTC)."""
    rule = RULES[regime]
    start = started_at.astimezone(UTC)
    if rule.hours:
        return start + timedelta(hours=rule.hours)
    if rule.months:
        return _add_months(start, rule.months)
    return _add_business_days(start, rule.business_days)


class UnknownRegime(ValueError):
    pass


class CaseNotFound(LookupError):
    pass


async def _case_exists(db: AsyncSession, tenant_id: uuid.UUID, case_id: uuid.UUID) -> bool:
    row = await db.execute(text("SELECT 1 FROM aisoc_cases WHERE id = :c AND tenant_id = :t"), {"c": case_id, "t": tenant_id})
    return row.first() is not None


async def start_clocks(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    regimes: list[str],
    started_at: datetime,
    user_id: uuid.UUID | None,
) -> dict[str, str]:
    """Return the new clock IDs by regime. An existing clock keeps its original start."""
    unknown = [r for r in regimes if r not in RULES]
    if unknown:
        raise UnknownRegime(f"unknown regime(s): {', '.join(unknown)}; known: {', '.join(RULES)}")
    if not await _case_exists(db, tenant_id, case_id):
        raise CaseNotFound(str(case_id))
    started: dict[str, str] = {}
    for regime in dict.fromkeys(regimes):
        result = await db.execute(
            text(
                """
                INSERT INTO case_regulatory_clocks (tenant_id, case_id, regime, started_at, due_at, created_by)
                VALUES (:t, :c, :r, :s, :d, :u)
                ON CONFLICT (tenant_id, case_id, regime) DO NOTHING
                RETURNING id
                """
            ),
            {"t": tenant_id, "c": case_id, "r": regime, "s": started_at, "d": due_at(regime, started_at), "u": user_id},
        )
        clock_id = result.scalar_one_or_none()
        if clock_id is not None:
            started[regime] = str(clock_id)
    return started


def _state(status: str, due: datetime, filed_at: datetime | None, now: datetime) -> str:
    if status == "not_required":
        return "not_required"
    if status == "filed":
        return "filed_late" if filed_at is not None and filed_at > due else "filed_on_time"
    return "overdue" if now > due else "open"


async def list_clocks(db: AsyncSession, *, tenant_id: uuid.UUID, case_id: uuid.UUID, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(UTC)
    rows = await db.execute(
        text(
            """
            SELECT id, regime, started_at, due_at, status, filed_at, filed_by, reference, note
            FROM case_regulatory_clocks
            WHERE tenant_id = :t AND case_id = :c
            ORDER BY due_at
            """
        ),
        {"t": tenant_id, "c": case_id},
    )
    out: list[dict[str, Any]] = []
    for r in rows.mappings():
        rule = RULES.get(r["regime"])
        out.append(
            {
                "id": r["id"],
                "regime": r["regime"],
                "label": rule.label if rule else r["regime"],
                "authority": rule.authority if rule else None,
                "starts_from": rule.starts_from if rule else None,
                "rule_note": rule.note if rule else "",
                "started_at": r["started_at"],
                "due_at": r["due_at"],
                "status": r["status"],
                "state": _state(r["status"], r["due_at"], r["filed_at"], now),
                "seconds_remaining": int((r["due_at"] - now).total_seconds()) if r["status"] == "open" else None,
                "filed_at": r["filed_at"],
                "filed_by": r["filed_by"],
                "reference": r["reference"],
                "note": r["note"],
            }
        )
    return out


async def close_clock(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    clock_id: uuid.UUID,
    status: Literal["filed", "not_required"],
    user_id: uuid.UUID | None,
    reference: str | None,
    note: str | None,
    filed_at: datetime | None = None,
) -> bool:
    """Mark a clock filed (with when and a reference) or not required (with a reason)."""
    result = await db.execute(
        text(
            """
            UPDATE case_regulatory_clocks
            SET status = :s,
                filed_at = CASE WHEN :s = 'filed' THEN COALESCE(:fa, NOW()) ELSE NULL END,
                filed_by = :u, reference = :ref, note = :note, updated_at = NOW()
            WHERE id = :id AND tenant_id = :t AND case_id = :c
            """
        ),
        {"s": status, "fa": filed_at, "u": user_id, "ref": reference, "note": note, "id": clock_id, "t": tenant_id, "c": case_id},
    )
    return bool(result.rowcount)


async def draft(db: AsyncSession, *, tenant_id: uuid.UUID, case_id: uuid.UUID, regime: str) -> str:
    """A report draft built only from what the case holds; every unknown is a marked blank."""
    if regime not in RULES:
        raise UnknownRegime(regime)
    rule = RULES[regime]
    case = (
        (
            await db.execute(
                text(
                    "SELECT case_number, title, description, severity, status, created_at FROM aisoc_cases WHERE id = :c AND tenant_id = :t"
                ),
                {"c": case_id, "t": tenant_id},
            )
        )
        .mappings()
        .first()
    )
    if case is None:
        raise CaseNotFound(str(case_id))
    alerts = (
        (
            await db.execute(
                text(
                    """
                    SELECT count(*) AS n, min(event_time) AS first_seen, max(event_time) AS last_seen,
                           (SELECT array_agg(DISTINCT h) FROM alerts a2,
                                   jsonb_array_elements_text(CASE WHEN jsonb_typeof(a2.affected_hosts) = 'array'
                                                                  THEN a2.affected_hosts ELSE '[]'::jsonb END) AS h
                             WHERE a2.tenant_id = :t AND a2.case_id = :c) AS hosts,
                           (SELECT array_agg(DISTINCT t) FROM alerts a3,
                                   jsonb_array_elements_text(CASE WHEN jsonb_typeof(a3.mitre_techniques) = 'array'
                                                                  THEN a3.mitre_techniques ELSE '[]'::jsonb END) AS t
                             WHERE a3.tenant_id = :t AND a3.case_id = :c) AS techniques
                    FROM alerts WHERE tenant_id = :t AND case_id = :c
                    """
                ),
                {"t": tenant_id, "c": case_id},
            )
        )
        .mappings()
        .first()
    )
    clock = (
        (
            await db.execute(
                text("SELECT started_at, due_at FROM case_regulatory_clocks WHERE tenant_id = :t AND case_id = :c AND regime = :r"),
                {"t": tenant_id, "c": case_id, "r": regime},
            )
        )
        .mappings()
        .first()
    )

    def fmt(value: Any) -> str:
        if value is None or value == [] or value == "":
            return BLANK
        if isinstance(value, datetime):
            return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        if isinstance(value, list):
            return ", ".join(str(v) for v in sorted(value))
        return str(value)

    hosts = list(alerts["hosts"] or []) if alerts else []
    techniques = list(alerts["techniques"] or []) if alerts else []
    lines = [
        f"{rule.label}",
        f"To: {rule.authority}",
        f"Deadline: {fmt(clock['due_at']) if clock else BLANK} (clock starts {rule.starts_from})",
        "",
        "1. Reporting entity",
        f"   Name, sector and contact: {BLANK}",
        "",
        "2. Incident",
        f"   Internal reference: {fmt(case['case_number'])}",
        f"   Summary: {fmt(case['title'])}",
        f"   Description: {fmt(case['description'])}",
        f"   Severity assessed by the SOC: {fmt(case['severity'])}",
        f"   Current status: {fmt(case['status'])}",
        f"   Clock started (awareness or determination): {fmt(clock['started_at']) if clock else BLANK}",
        f"   First related activity observed: {fmt(alerts['first_seen'] if alerts else None)}",
        f"   Most recent related activity observed: {fmt(alerts['last_seen'] if alerts else None)}",
        "",
        "3. Systems and techniques",
        f"   Affected systems recorded on linked alerts ({len(hosts)}): {fmt(hosts)}",
        f"   ATT&CK techniques recorded on linked alerts: {fmt(techniques)}",
        f"   Linked alerts: {alerts['n'] if alerts else 0}",
        "",
        "4. Impact",
        f"   Services or operations affected: {BLANK}",
        f"   Persons or records affected: {BLANK}",
        f"   Cross-border impact: {BLANK}",
        "",
        "5. Response",
        f"   Containment and mitigation taken: {BLANK}",
        f"   Suspected cause (malicious, accidental, other): {BLANK}",
        "",
        _PROVENANCE,
    ]
    if rule.note:
        lines += ["", f"Note on the deadline: {rule.note}"]
    return "\n".join(lines)
