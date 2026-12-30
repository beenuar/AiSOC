"""Tenant settings for alert delivery to a Microsoft Teams channel (#2747).

One destination per tenant: a Teams Workflows webhook, a minimum severity,
and optionally the detection rules and connector types that may notify. An
empty list means any. The webhook URL is write-only: it is stored
vault-encrypted and the API answers only whether one is saved and which host
it points at.

``POST /test`` sends a clearly labelled synthetic card to the saved webhook
and reports the status code, so an operator can confirm the channel before a
real alert depends on it. It never touches an alert, a case or the queue.
"""

from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy import text

from app.api.v1.deps import CurrentUser, require_permission
from app.core.airgap import AirgapViolation
from app.db.rls import TenantDBSession
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services.audit import emit_audit
from app.services.teams_alerts import alert_card, post_card, webhook_host

router = APIRouter(prefix="/settings/notifications/teams", tags=["notifications"])
Severity = Literal["info", "low", "medium", "high", "critical"]

_IDENT = r"^[A-Za-z0-9._:\-]{1,128}$"


class TeamsSettings(BaseModel):
    enabled: bool = False
    minimum_severity: Severity = "critical"
    rule_ids: list[str] = Field(default_factory=list)
    connector_types: list[str] = Field(default_factory=list)
    webhook_configured: bool = False
    #: The host the saved webhook points at, so an operator can tell which
    #: environment it belongs to without the URL being readable.
    webhook_host: str | None = None
    last_attempt_at: datetime | None = None
    last_outcome: Literal["delivered", "retrying", "failed"] | None = None
    last_status_code: int | None = None
    last_error: str = ""
    pending: int = 0


class TeamsSettingsUpdate(BaseModel):
    enabled: bool
    minimum_severity: Severity
    rule_ids: list[Annotated[str, Field(pattern=_IDENT)]] = Field(default_factory=list, max_length=200)
    connector_types: list[Annotated[str, Field(pattern=_IDENT)]] = Field(default_factory=list, max_length=100)
    # Omitted keeps the stored URL; null removes it.
    webhook_url: SecretStr | None = None

    @field_validator("rule_ids", "connector_types")
    @classmethod
    def _distinct(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))


async def _read(db: TenantDBSession, tenant_id: UUID) -> TeamsSettings:
    row = (
        (
            await db.execute(
                text("""
                SELECT enabled, minimum_severity, rule_ids, connector_types, webhook_url_enc,
                    last_attempt_at, last_outcome, last_status_code, last_error,
                    (SELECT count(*) FROM teams_alert_deliveries d WHERE d.tenant_id = s.tenant_id) AS pending
                FROM teams_alert_settings s WHERE tenant_id = :tenant
            """),
                {"tenant": tenant_id},
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        return TeamsSettings()
    host = None
    if row.webhook_url_enc is not None:
        try:
            host = webhook_host(get_vault().decrypt(row.webhook_url_enc))
        except CredentialVaultError:
            host = None
    return TeamsSettings(
        enabled=row.enabled,
        minimum_severity=row.minimum_severity,
        rule_ids=list(row.rule_ids or []),
        connector_types=list(row.connector_types or []),
        webhook_configured=row.webhook_url_enc is not None,
        webhook_host=host,
        last_attempt_at=row.last_attempt_at,
        last_outcome=row.last_outcome,
        last_status_code=row.last_status_code,
        last_error=row.last_error or "",
        pending=row.pending,
    )


@router.get("")
async def get_teams_settings(
    user: Annotated[CurrentUser, Depends(require_permission("settings:read"))], db: TenantDBSession
) -> TeamsSettings:
    return await _read(db, user.tenant_id)


@router.put("")
async def put_teams_settings(
    body: TeamsSettingsUpdate,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
    db: TenantDBSession,
) -> TeamsSettings:
    replace_url = "webhook_url" in body.model_fields_set
    encrypted = None
    if body.webhook_url is not None:
        url = body.webhook_url.get_secret_value().strip()
        if webhook_host(url) is None:
            raise HTTPException(status_code=422, detail="Enter the HTTPS webhook URL from a Teams Workflows webhook trigger.")
        try:
            encrypted = get_vault().encrypt(url)
        except CredentialVaultError:
            raise HTTPException(status_code=503, detail="The credential vault is unavailable.") from None

    params = {"tenant": user.tenant_id}
    await db.execute(text("INSERT INTO teams_alert_settings (tenant_id) VALUES (:tenant) ON CONFLICT DO NOTHING"), params)
    # The row lock keeps the stored URL on edits that omit it.
    stored = await db.scalar(text("SELECT webhook_url_enc FROM teams_alert_settings WHERE tenant_id = :tenant FOR UPDATE"), params)
    if not replace_url:
        encrypted = stored
    if body.enabled and encrypted is None:
        raise HTTPException(status_code=422, detail="Add a Teams webhook URL before enabling notifications.")

    await db.execute(
        text("""
            UPDATE teams_alert_settings
            SET enabled = :enabled, minimum_severity = :severity, rule_ids = :rules,
                connector_types = :sources, webhook_url_enc = :encrypted,
                revision = CASE
                    WHEN (enabled, minimum_severity, rule_ids, connector_types, webhook_url_enc)
                         IS DISTINCT FROM (:enabled, :severity, CAST(:rules AS TEXT[]), CAST(:sources AS TEXT[]), :encrypted)
                    THEN gen_random_uuid() ELSE revision END,
                last_attempt_at = CASE WHEN webhook_url_enc IS DISTINCT FROM :encrypted THEN NULL ELSE last_attempt_at END,
                last_outcome = CASE WHEN webhook_url_enc IS DISTINCT FROM :encrypted THEN NULL ELSE last_outcome END,
                last_status_code = CASE WHEN webhook_url_enc IS DISTINCT FROM :encrypted THEN NULL ELSE last_status_code END,
                last_error = CASE WHEN webhook_url_enc IS DISTINCT FROM :encrypted THEN '' ELSE last_error END
            WHERE tenant_id = :tenant
        """),
        {
            **params,
            "enabled": body.enabled,
            "severity": body.minimum_severity,
            "rules": body.rule_ids,
            "sources": body.connector_types,
            "encrypted": encrypted,
        },
    )
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        action="teams_alert_settings.update",
        resource="teams_alert_settings",
        resource_id=str(user.tenant_id),
        changes={
            "enabled": body.enabled,
            "minimum_severity": body.minimum_severity,
            "rule_ids": body.rule_ids,
            "connector_types": body.connector_types,
            "webhook_configured": encrypted is not None,
            "webhook_changed": replace_url,
        },
        request=request,
        api_key_prefix=getattr(user, "api_key_prefix", None),
    )
    await db.commit()
    return await _read(db, user.tenant_id)


class TeamsTestResult(BaseModel):
    delivered: bool
    status_code: int | None = None
    error: str = ""


@router.post("/test")
async def send_teams_test(
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
    db: TenantDBSession,
) -> TeamsTestResult:
    """Send a synthetic card to the saved webhook and report what came back."""
    row = (
        (
            await db.execute(
                text("""
                SELECT s.webhook_url_enc, t.name AS tenant_name
                FROM teams_alert_settings s JOIN tenants t ON t.id = s.tenant_id
                WHERE s.tenant_id = :tenant
            """),
                {"tenant": user.tenant_id},
            )
        )
        .mappings()
        .first()
    )
    if row is None or row.webhook_url_enc is None:
        raise HTTPException(status_code=409, detail="Save a Teams webhook URL before sending a test.")
    message = alert_card(
        alert_id=uuid4(),
        severity="info",
        title="Test notification from AiSOC",
        tenant_label=row.tenant_name,
        source="AiSOC settings",
        affected_hosts=[],
        raised_at=datetime.now(UTC),
        test=True,
    )
    result = TeamsTestResult(delivered=False)
    try:
        url = get_vault().decrypt(row.webhook_url_enc)
        async with httpx.AsyncHTTPTransport() as transport:
            code = await post_card(transport, url, message)
        result = TeamsTestResult(delivered=200 <= code < 300, status_code=code, error="" if 200 <= code < 300 else f"HTTP {code}")
    except (TimeoutError, httpx.TransportError) as exc:
        result = TeamsTestResult(delivered=False, error=type(exc).__name__)
    except (AirgapViolation, CredentialVaultError, ValueError) as exc:
        result = TeamsTestResult(delivered=False, error=type(exc).__name__)

    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        action="teams_alert_settings.test",
        resource="teams_alert_settings",
        resource_id=str(user.tenant_id),
        changes=result.model_dump(),
        request=request,
        api_key_prefix=getattr(user, "api_key_prefix", None),
    )
    await db.commit()
    return result
