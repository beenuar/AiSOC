"""Threat intelligence turned into governed action.

Two signals, both read from what the pipeline already stores on an alert:

* **Leaked credentials.** The Entra sign-in rule for leaked credentials fired
  for a user, or the alert's enrichment carries dark-web context for an email
  address in a credential category (fusion copies it from the enrichment
  service, where Cyble Vision fills it). The response is a **proposed**
  password reset, queued as an approval: an analyst decides, and the actions
  service executes through the tenant's identity provider.
* **Brand impersonation.** The alert's enrichment carries brand-protection
  context for a domain that imitates one of the tenant's (``lookalike_of``) or
  is flagged phishing or defacement. The response is a **takedown case** with
  the evidence, which an analyst works with the registrar or the provider.

A signal for a user or domain that already led somewhere in the last seven
days is linked to that approval or case instead of making another. Each
tenant can switch either response off. Nothing here executes a response.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

LEAKED = "leaked_credential"
BRAND = "brand_impersonation"
DEDUPE_WINDOW = timedelta(days=7)
FIRST_SWEEP_LOOKBACK = timedelta(hours=24)
#: Rules whose firing means "this user's credentials are known to be leaked".
LEAKED_CREDENTIAL_RULE_SLUGS = frozenset({"entra-signin-leaked-credentials"})
_RULESET = Path(__file__).resolve().parents[1] / "data" / "detections" / "detection_ruleset.json"
_BATCH = 500


@lru_cache(maxsize=1)
def leaked_credential_rule_ids() -> frozenset[str]:
    """Rule ids are positional, so they are resolved from the slugs."""
    blob = json.loads(_RULESET.read_text())
    rules = blob["rules"] if isinstance(blob, dict) else blob
    return frozenset(str(r["id"]) for r in rules if r.get("slug") in LEAKED_CREDENTIAL_RULE_SLUGS)


@dataclass(frozen=True)
class Signal:
    kind: str
    subject: str
    source: str
    evidence: dict[str, Any] = field(default_factory=dict)


def signals(alert: Any) -> list[Signal]:
    """What in this alert calls for an intel action."""
    out: list[Signal] = []
    enrichment = alert.enrichment_data if isinstance(alert.enrichment_data, dict) else {}
    if str(alert.rule_id or "") in leaked_credential_rule_ids():
        for user in alert.affected_users or []:
            if isinstance(user, str) and user.strip():
                out.append(Signal(LEAKED, user.strip().lower(), f"rule:{alert.rule_id}", {"rule": alert.rule_name}))
    for entry in enrichment.get("dark_web") or []:
        if not isinstance(entry, dict):
            continue
        value = str(entry.get("value") or "").strip().lower()
        categories = [str(c).lower() for c in entry.get("categories") or []]
        if "@" in value and any("credential" in c for c in categories):
            providers = ", ".join(entry.get("providers") or []) or "dark-web enrichment"
            out.append(
                Signal(
                    LEAKED,
                    value,
                    providers,
                    {"mentions": entry.get("mentions"), "categories": categories, "sources": entry.get("sources") or []},
                )
            )
    for entry in enrichment.get("brand_risk") or []:
        if not isinstance(entry, dict):
            continue
        value = str(entry.get("value") or "").strip().lower()
        if value and (entry.get("lookalike_of") or entry.get("phishing") or entry.get("defacement")):
            providers = ", ".join(entry.get("providers") or []) or "brand-protection enrichment"
            out.append(
                Signal(
                    BRAND,
                    value,
                    providers,
                    {k: entry.get(k) for k in ("lookalike_of", "phishing", "defacement", "score")},
                )
            )
    seen: set[tuple[str, str]] = set()
    unique = []
    for s in out:
        if (s.kind, s.subject) not in seen:
            seen.add((s.kind, s.subject))
            unique.append(s)
    return unique


async def settings_for(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    await db.execute(
        text("INSERT INTO aisoc_intel_action_settings (tenant_id) VALUES (:t) ON CONFLICT (tenant_id) DO NOTHING"), {"t": tenant_id}
    )
    row = (
        await db.execute(
            text(
                "SELECT leaked_credentials, brand_impersonation, last_swept_at, updated_at "
                "FROM aisoc_intel_action_settings WHERE tenant_id = :t"
            ),
            {"t": tenant_id},
        )
    ).one()
    return {
        "leakedCredentials": row.leaked_credentials,
        "brandImpersonation": row.brand_impersonation,
        "lastSweptAt": row.last_swept_at.isoformat() if row.last_swept_at else None,
    }


async def _existing(db: AsyncSession, tenant_id: uuid.UUID, signal: Signal, now: datetime) -> Any:
    return (
        await db.execute(
            text(
                "SELECT approval_id, case_id FROM aisoc_intel_actions WHERE tenant_id = :t AND kind = :k AND subject = :s "
                "AND outcome IN ('approval_proposed', 'case_opened') AND created_at >= :since ORDER BY created_at DESC LIMIT 1"
            ),
            {"t": tenant_id, "k": signal.kind, "s": signal.subject, "since": now - DEDUPE_WINDOW},
        )
    ).first()


async def _propose_reset(db: AsyncSession, tenant_id: uuid.UUID, alert: Any, signal: Signal, now: datetime) -> uuid.UUID:
    approval_id = uuid.uuid4()
    await db.execute(
        text(
            "INSERT INTO agent_approvals "
            "(id, tenant_id, alert_id, requested_by, title, summary, risk_level, action, status, created_at, updated_at) "
            "VALUES (:id, :t, :a, 'intel-actions', :title, :summary, 'medium', CAST(:action AS jsonb), 'pending', :now, :now)"
        ),
        {
            "id": approval_id,
            "t": tenant_id,
            "a": alert.id,
            "title": f"Reset the password of {signal.subject}"[:200],
            "summary": (
                f"Threat intelligence ({signal.source}) indicates the credentials of {signal.subject} are exposed. "
                f"Alert: {alert.title}. Approve to force a password reset through the identity provider."
            )[:2000],
            "action": json.dumps(
                {
                    "action_type": "reset_password",
                    "target": signal.subject,
                    "parameters": {"user": signal.subject},
                    "intel": {"kind": signal.kind, "source": signal.source, "evidence": signal.evidence},
                }
            ),
            "now": now,
        },
    )
    return approval_id


async def _open_takedown(db: AsyncSession, tenant_id: uuid.UUID, alert: Any, signal: Signal, now: datetime) -> uuid.UUID:
    case_id = uuid.uuid4()
    imitates = signal.evidence.get("lookalike_of")
    what = "phishing" if signal.evidence.get("phishing") else ("defacement" if signal.evidence.get("defacement") else "impersonation")
    title = f"Takedown: {signal.subject}" + (f" imitating {imitates}" if imitates else "")
    description = (
        f"Brand-protection intelligence ({signal.source}) flags {signal.subject} for {what}"
        + (f", imitating {imitates}" if imitates else "")
        + f". Raised from alert '{alert.title}'.\n\nTo do: confirm the domain is not yours, collect evidence "
        "(screenshots, WHOIS, hosting), and file the takedown with the registrar and hosting provider."
    )
    await db.execute(
        text(
            "INSERT INTO aisoc_cases (id, tenant_id, title, description, severity, status, case_type, alert_ids, tags, created_by, "
            "opened_at, created_at, updated_at) VALUES (:id, :t, :title, :desc, :sev, 'new', 'takedown', ARRAY[:a]::uuid[], "
            "CAST(:tags AS jsonb), 'intel-actions', :now, :now, :now)"
        ),
        {
            "id": case_id,
            "t": tenant_id,
            "title": title[:500],
            "desc": description,
            "sev": "high" if signal.evidence.get("phishing") else "medium",
            "a": alert.id,
            "tags": json.dumps(["takedown", "brand-impersonation"]),
            "now": now,
        },
    )
    return case_id


async def act_on(
    db: AsyncSession, tenant_id: uuid.UUID, alert: Any, toggles: dict[str, Any], *, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Act on one alert's signals. Idempotent per (alert, kind, subject)."""
    now = now or datetime.now(UTC)
    done: list[dict[str, Any]] = []
    for signal in signals(alert):
        if (signal.kind == LEAKED and not toggles["leakedCredentials"]) or (signal.kind == BRAND and not toggles["brandImpersonation"]):
            continue
        already = (
            await db.execute(
                text("SELECT 1 FROM aisoc_intel_actions WHERE tenant_id = :t AND alert_id = :a AND kind = :k AND subject = :s"),
                {"t": tenant_id, "a": alert.id, "k": signal.kind, "s": signal.subject},
            )
        ).first()
        if already:
            continue
        prior = await _existing(db, tenant_id, signal, now)
        approval_id = case_id = None
        if prior is not None:
            outcome, approval_id, case_id = "linked_existing", prior.approval_id, prior.case_id
        elif signal.kind == LEAKED:
            outcome, approval_id = "approval_proposed", await _propose_reset(db, tenant_id, alert, signal, now)
        else:
            outcome, case_id = "case_opened", await _open_takedown(db, tenant_id, alert, signal, now)
        await db.execute(
            text(
                "INSERT INTO aisoc_intel_actions "
                "(tenant_id, alert_id, kind, subject, source, outcome, approval_id, case_id, evidence, created_at) "
                "VALUES (:t, :a, :k, :s, :src, :o, :ap, :c, CAST(:ev AS jsonb), :now)"
            ),
            {
                "t": tenant_id,
                "a": alert.id,
                "k": signal.kind,
                "s": signal.subject,
                "src": signal.source,
                "o": outcome,
                "ap": approval_id,
                "c": case_id,
                "ev": json.dumps(signal.evidence, default=str),
                "now": now,
            },
        )
        done.append({"kind": signal.kind, "subject": signal.subject, "outcome": outcome, "approvalId": approval_id, "caseId": case_id})
    return done


# Literal statements, not composed at runtime: the column list is spelled out
# in each so no part of the SQL text is built from a variable.
_SWEEP_SQL = text(
    "SELECT id, title, rule_id, rule_name, affected_users, enrichment_data, created_at FROM alerts "
    "WHERE tenant_id = :t AND created_at > :since AND created_at <= :now ORDER BY created_at LIMIT :n"
)
_ONE_ALERT_SQL = text(
    "SELECT id, title, rule_id, rule_name, affected_users, enrichment_data, created_at FROM alerts WHERE tenant_id = :t AND id = :a"
)


async def sweep_tenant(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None) -> int:
    """Act on the tenant's alerts created since the last sweep."""
    now = now or datetime.now(UTC)
    toggles = await settings_for(db, tenant_id)
    since = datetime.fromisoformat(toggles["lastSweptAt"]) if toggles["lastSweptAt"] else now - FIRST_SWEEP_LOOKBACK
    rows = (
        await db.execute(
            _SWEEP_SQL,
            {"t": tenant_id, "since": since, "now": now, "n": _BATCH},
        )
    ).all()
    acted = 0
    for alert in rows:
        acted += len(await act_on(db, tenant_id, alert, toggles, now=now))
    watermark = rows[-1].created_at if len(rows) == _BATCH else now
    await db.execute(
        text("UPDATE aisoc_intel_action_settings SET last_swept_at = :w WHERE tenant_id = :t"), {"w": watermark, "t": tenant_id}
    )
    return acted


async def evaluate_alert(db: AsyncSession, tenant_id: uuid.UUID, alert_id: uuid.UUID) -> list[dict[str, Any]] | None:
    row = (await db.execute(_ONE_ALERT_SQL, {"t": tenant_id, "a": alert_id})).first()
    if row is None:
        return None
    return await act_on(db, tenant_id, row, await settings_for(db, tenant_id))
