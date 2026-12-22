"""Training mode: work a closed incident again, blind, and be scored.

A scenario is one of the tenant's own cases that was resolved or closed with
its outcome recorded. The analyst sees what the first responder saw at the
start (the alerts, their entities and raw evidence) and nothing that gives the
ending away: no dispositions, no agent verdicts, no case summary, resolution,
comments or recorded techniques. They answer four questions and are scored
against what the case actually recorded.

The answer key is read from the case, never written by hand:

* **verdict**: ``true_positive`` when any linked alert was dispositioned a true
  positive, ``false_positive`` when every decided alert was a false positive,
  benign or a duplicate. A case with no decided alert is not a scenario.
* **severity**: the case's severity.
* **techniques**: the ATT&CK techniques recorded on the case.
* **actions**: the response verbs whose approvals on the case were approved.

A part of the key the case did not record is not scored, and the score is
taken over the parts that were, so an analyst is never marked down against an
answer nobody wrote. The breakdown says which parts counted.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("true_positive", "false_positive")
WEIGHTS = {"verdict": 40, "severity": 20, "techniques": 25, "actions": 15}
_TRUE = {"true_positive", "benign_true_positive"}
_FALSE = {"false_positive", "benign", "duplicate"}
_CLOSED = ("resolved", "closed")
_MAX_ALERTS = 50
_RAW_CHARS = 2000


@dataclass(frozen=True)
class AnswerKey:
    verdict: str | None
    severity: str | None
    techniques: list[str]
    actions: list[str]

    @property
    def usable(self) -> bool:
        return self.verdict is not None

    def as_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "severity": self.severity, "techniques": self.techniques, "actions": self.actions}


def _norm_techniques(values: Any) -> list[str]:
    out: set[str] = set()
    for v in values or []:
        if isinstance(v, dict):
            v = v.get("id") or v.get("technique_id")
        if isinstance(v, str) and v.strip():
            out.add(v.strip().upper())
    return sorted(out)


async def answer_key(db: AsyncSession, tenant_id: uuid.UUID, case_id: uuid.UUID) -> AnswerKey | None:
    """The recorded outcome of a closed case, or None if the case is not one."""
    case = (
        await db.execute(
            text("SELECT status, severity, mitre_techniques, alert_ids FROM aisoc_cases WHERE id = :id AND tenant_id = :t"),
            {"id": case_id, "t": tenant_id},
        )
    ).first()
    if case is None or case.status not in _CLOSED:
        return None
    alert_ids = [str(a) for a in (case.alert_ids or [])]
    dispositions: list[str] = []
    if alert_ids:
        dispositions = [
            (r.disposition or "").strip().lower()
            for r in (
                await db.execute(
                    text("SELECT disposition FROM alerts WHERE tenant_id = :t AND id::text = ANY(:ids)"), {"t": tenant_id, "ids": alert_ids}
                )
            ).all()
        ]
    decided = [d for d in dispositions if d in _TRUE | _FALSE]
    verdict = "true_positive" if any(d in _TRUE for d in decided) else ("false_positive" if decided else None)
    actions = sorted(
        {
            str(r.verb)
            for r in (
                await db.execute(
                    text(
                        "SELECT COALESCE(action->>'capability', action->>'type') AS verb FROM agent_approvals "
                        "WHERE tenant_id = :t AND case_id = :c AND status = 'approved'"
                    ),
                    {"t": tenant_id, "c": str(case_id)},
                )
            ).all()
            if r.verb
        }
    )
    severity = (case.severity or "").strip().lower() or None
    return AnswerKey(
        verdict=verdict,
        severity=severity if severity in SEVERITIES else None,
        techniques=_norm_techniques(case.mitre_techniques),
        actions=actions,
    )


async def scenarios(db: AsyncSession, tenant_id: uuid.UUID, *, limit: int = 100) -> list[dict[str, Any]]:
    """Closed cases with a decided outcome, newest first."""
    rows = (
        await db.execute(
            text(
                "SELECT c.id, c.case_number, c.title, c.updated_at, COALESCE(array_length(c.alert_ids, 1), 0) AS alert_count "
                "FROM aisoc_cases c WHERE c.tenant_id = :t AND c.status IN ('resolved', 'closed') "
                "AND EXISTS (SELECT 1 FROM alerts a WHERE a.tenant_id = :t AND a.id = ANY(c.alert_ids) "
                "AND a.disposition IN ('true_positive', 'benign_true_positive', 'false_positive', 'benign', 'duplicate')) "
                "ORDER BY c.updated_at DESC NULLS LAST LIMIT :n"
            ),
            {"t": tenant_id, "n": limit},
        )
    ).all()
    return [
        {
            "caseId": str(r.id),
            "caseNumber": r.case_number,
            "title": r.title,
            "alertCount": int(r.alert_count),
            "closedAt": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in rows
    ]


async def scenario(db: AsyncSession, tenant_id: uuid.UUID, case_id: uuid.UUID) -> dict[str, Any]:
    """What the first responder saw, and nothing that gives the ending away."""
    case = (
        await db.execute(
            text("SELECT case_number, title, alert_ids, created_at FROM aisoc_cases WHERE id = :id AND tenant_id = :t"),
            {"id": case_id, "t": tenant_id},
        )
    ).first()
    if case is None:
        return {}
    alert_ids = [str(a) for a in (case.alert_ids or [])][:_MAX_ALERTS]
    alerts = []
    if alert_ids:
        rows = (
            await db.execute(
                text(
                    "SELECT title, description, severity, connector_type, event_time, entities, affected_hosts, "
                    "affected_users, affected_ips, raw_event FROM alerts WHERE tenant_id = :t AND id::text = ANY(:ids) "
                    "ORDER BY event_time NULLS LAST"
                ),
                {"t": tenant_id, "ids": alert_ids},
            )
        ).all()
        for r in rows:
            raw = r.raw_event if isinstance(r.raw_event, dict) else {}
            alerts.append(
                {
                    "title": r.title,
                    "description": (r.description or "")[:1000],
                    "severity": r.severity,
                    "source": r.connector_type,
                    "eventTime": r.event_time.isoformat() if r.event_time else None,
                    "entities": list(r.entities or [])[:50],
                    "hosts": list(r.affected_hosts or [])[:50],
                    "users": list(r.affected_users or [])[:50],
                    "ips": list(r.affected_ips or [])[:50],
                    "evidence": str(raw.get("full_log") or raw.get("message") or "")[:_RAW_CHARS],
                }
            )
    return {
        "caseNumber": case.case_number,
        "title": case.title,
        "openedAt": case.created_at.isoformat() if case.created_at else None,
        "alerts": alerts,
        "questions": {
            "verdict": list(VERDICTS),
            "severity": list(SEVERITIES),
            "techniques": "ATT&CK technique ids, e.g. T1071.001",
            "actions": "response verbs you would have run, e.g. isolate_host, disable_user",
        },
    }


def _jaccard(given: list[str], expected: list[str]) -> float:
    a, b = set(given), set(expected)
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def score(answers: dict[str, Any], key: AnswerKey) -> tuple[int, dict[str, Any]]:
    """The score out of 100 over the parts the case recorded, and why."""
    parts: dict[str, Any] = {}
    verdict = str(answers.get("verdict") or "").strip().lower()
    parts["verdict"] = {"scored": True, "earned": 1.0 if verdict == key.verdict else 0.0}
    if key.severity:
        given = str(answers.get("severity") or "").strip().lower()
        if given == key.severity:
            earned = 1.0
        elif given in SEVERITIES and abs(SEVERITIES.index(given) - SEVERITIES.index(key.severity)) == 1:
            earned = 0.5
        else:
            earned = 0.0
        parts["severity"] = {"scored": True, "earned": earned}
    else:
        parts["severity"] = {"scored": False, "reason": "the case recorded no severity"}
    if key.techniques:
        parts["techniques"] = {"scored": True, "earned": _jaccard(_norm_techniques(answers.get("techniques")), key.techniques)}
    else:
        parts["techniques"] = {"scored": False, "reason": "the case recorded no ATT&CK techniques"}
    if key.actions:
        given_actions = sorted({str(a).strip() for a in answers.get("actions") or [] if str(a).strip()})
        parts["actions"] = {"scored": True, "earned": _jaccard(given_actions, key.actions)}
    else:
        parts["actions"] = {"scored": False, "reason": "no response action was approved on the case"}
    available = sum(WEIGHTS[k] for k, v in parts.items() if v["scored"])
    earned = sum(WEIGHTS[k] * v["earned"] for k, v in parts.items() if v["scored"])
    for k, v in parts.items():
        if v["scored"]:
            v["weight"] = WEIGHTS[k]
            v["earned"] = round(v["earned"], 3)
    return round(100 * earned / available), {"parts": parts, "outOf": available}
