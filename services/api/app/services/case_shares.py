"""Sharing a case with outside responders: scoped, expiring, audited.

An analyst grants one named person (an incident-response firm, a partner's
SOC, a regulator) a link to one case. The grant says what of the case they
see, and ends at its expiry or when revoked. The recipient has no AiSOC
account: the link's token is the credential, so

* the token is 32 random bytes, shown once, and only its SHA-256 is stored;
* the console sends it in a header from the URL fragment, which browsers do
  not send to servers or record in access logs;
* every use is written to the audit log under the granting tenant, with the
  recipient named, and counted on the grant;
* every read is scoped by the grant's tenant and case, never by anything the
  caller sends.

What a grant can include is fixed here, not chosen per field, so a reviewer
can read the whole exposure in :data:`SCOPES`.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case_share import CaseShare

TOKEN_PREFIX = "aisoc_share_"
#: What a grant may add to the always-shown title, severity, status and description.
SCOPES: dict[str, str] = {
    "alerts": "the case's alerts: title, severity, time, and the hosts, users and IPs they name",
    "iocs": "the indicators recorded on the case's alerts",
    "comments": "the case's comment thread, including internal comments",
    "comment": "add comments to the case, marked as theirs",
}
MAX_HOURS = 30 * 24
DEFAULT_HOURS = 72
_MAX_ALERTS = 200


class ShareUnavailable(Exception):
    """The link does not grant access. One message for every reason."""


@dataclass(frozen=True)
class IssuedShare:
    share: CaseShare
    token: str


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_active(share: CaseShare, *, now: datetime | None = None) -> bool:
    return share.revoked_at is None and share.expires_at > (now or datetime.now(UTC))


async def issue(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    recipient_email: str,
    recipient_org: str | None,
    scopes: list[str],
    hours: int,
    created_by: uuid.UUID | None,
) -> IssuedShare:
    unknown = sorted(set(scopes) - set(SCOPES))
    if unknown:
        raise ValueError(f"unknown scope(s): {', '.join(unknown)}; known: {', '.join(SCOPES)}")
    if not 1 <= hours <= MAX_HOURS:
        raise ValueError(f"a share lasts between 1 and {MAX_HOURS} hours")
    # The tenant is part of the token so the lookup that resolves it is scoped
    # by tenant like every other read; the random half is the secret.
    token = f"{TOKEN_PREFIX}{tenant_id.hex}.{secrets.token_urlsafe(32)}"
    share = CaseShare(
        tenant_id=tenant_id,
        case_id=case_id,
        recipient_email=recipient_email.strip().lower(),
        recipient_org=(recipient_org or "").strip() or None,
        scopes=sorted(set(scopes)),
        token_sha256=_digest(token),
        token_prefix=token[: len(TOKEN_PREFIX) + 8],
        expires_at=datetime.now(UTC) + timedelta(hours=hours),
        created_by=created_by,
    )
    db.add(share)
    await db.flush()
    return IssuedShare(share, token)


async def resolve_share_token(db: AsyncSession, raw: str | None) -> CaseShare:
    """The grant a link's token stands for, if it is still in force.

    Unknown, malformed, expired and revoked all raise the same
    :class:`ShareUnavailable`, so the route is not an oracle for which tokens
    ever existed. The lookup is by digest; the token is never compared or
    logged in the clear.
    """
    token = (raw or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    if not token.startswith(TOKEN_PREFIX) or len(token) > 200:
        raise ShareUnavailable
    tenant_hex, _, secret = token[len(TOKEN_PREFIX) :].partition(".")
    try:
        tenant_id = uuid.UUID(hex=tenant_hex)
    except ValueError as exc:
        raise ShareUnavailable from exc
    if not secret:
        raise ShareUnavailable
    share = (
        await db.execute(select(CaseShare).where(CaseShare.tenant_id == tenant_id, CaseShare.token_sha256 == _digest(token)))
    ).scalar_one_or_none()
    if share is None or not is_active(share):
        raise ShareUnavailable
    return share


async def record_use(db: AsyncSession, share: CaseShare) -> None:
    share.use_count = (share.use_count or 0) + 1
    share.last_used_at = datetime.now(UTC)


async def shared_view(db: AsyncSession, share: CaseShare) -> dict[str, Any]:
    """The case as this grant shows it."""
    row = (
        await db.execute(
            text(
                "SELECT id, case_number, title, description, severity, status, alert_ids, created_at, updated_at "
                "FROM aisoc_cases WHERE id = :id AND tenant_id = :t"
            ),
            {"id": share.case_id, "t": share.tenant_id},
        )
    ).first()
    if row is None:
        raise ShareUnavailable
    view: dict[str, Any] = {
        "case": {
            "caseNumber": row.case_number,
            "title": row.title,
            "description": row.description,
            "severity": row.severity,
            "status": row.status,
            "openedAt": row.created_at.isoformat() if row.created_at else None,
            "updatedAt": row.updated_at.isoformat() if row.updated_at else None,
        },
        "grant": {
            "recipient": share.recipient_email,
            "organisation": share.recipient_org,
            "scopes": list(share.scopes),
            "expiresAt": share.expires_at.isoformat(),
            "canComment": "comment" in share.scopes,
        },
    }
    alert_ids = [str(a) for a in (row.alert_ids or [])][:_MAX_ALERTS]
    if alert_ids and ({"alerts", "iocs"} & set(share.scopes)):
        alerts = (
            await db.execute(
                text(
                    "SELECT id, title, severity, event_time, affected_hosts, affected_users, affected_ips, iocs "
                    "FROM alerts WHERE tenant_id = :t AND id::text = ANY(:ids) ORDER BY event_time DESC NULLS LAST"
                ),
                {"t": share.tenant_id, "ids": alert_ids},
            )
        ).all()
        if "alerts" in share.scopes:
            view["alerts"] = [
                {
                    "title": a.title,
                    "severity": a.severity,
                    "eventTime": a.event_time.isoformat() if a.event_time else None,
                    "hosts": list(a.affected_hosts or [])[:50],
                    "users": list(a.affected_users or [])[:50],
                    "ips": list(a.affected_ips or [])[:50],
                }
                for a in alerts
            ]
        if "iocs" in share.scopes:
            seen: dict[str, dict[str, Any]] = {}
            for a in alerts:
                for ioc in a.iocs or []:
                    if isinstance(ioc, dict) and ioc.get("value"):
                        seen.setdefault(f"{ioc.get('type')}:{ioc['value']}", {"type": ioc.get("type"), "value": ioc["value"]})
                    elif isinstance(ioc, str):
                        seen.setdefault(ioc, {"type": None, "value": ioc})
            view["iocs"] = list(seen.values())[:1000]
    elif {"alerts", "iocs"} & set(share.scopes):
        if "alerts" in share.scopes:
            view["alerts"] = []
        if "iocs" in share.scopes:
            view["iocs"] = []
    if "comments" in share.scopes:
        comments = (
            await db.execute(
                text(
                    "SELECT author, body, is_system, created_at FROM aisoc_case_comments "
                    "WHERE tenant_id = :t AND case_id = :c ORDER BY created_at"
                ),
                {"t": share.tenant_id, "c": share.case_id},
            )
        ).all()
        view["comments"] = [
            {"author": c.author, "body": c.body, "system": c.is_system, "createdAt": c.created_at.isoformat()} for c in comments
        ]
    return view


async def add_comment(db: AsyncSession, share: CaseShare, body: str) -> dict[str, Any]:
    now = datetime.now(UTC)
    author = f"external:{share.recipient_email}"
    await db.execute(
        text(
            "INSERT INTO aisoc_case_comments (id, case_id, tenant_id, author, body, is_system, created_at) "
            "VALUES (:id, :c, :t, :a, :b, false, :now)"
        ),
        {"id": uuid.uuid4(), "c": share.case_id, "t": share.tenant_id, "a": author, "b": body, "now": now},
    )
    return {"author": author, "body": body, "createdAt": now.isoformat()}
