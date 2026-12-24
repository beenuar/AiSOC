"""Tenant settings for alert delivery to a Slack incoming webhook."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, SecretStr
from sqlalchemy import text

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services.audit import emit_audit
from app.services.slack_alerts import webhook_origin

router = APIRouter(prefix="/settings/notifications/slack", tags=["notifications"])
Severity = Literal["info", "low", "medium", "high", "critical"]


class SlackSettings(BaseModel):
    enabled: bool = False
    minimum_severity: Severity = "high"
    webhook_configured: bool = False


class SlackSettingsUpdate(BaseModel):
    enabled: bool
    minimum_severity: Severity
    # Omitted keeps the stored URL; null removes it.
    webhook_url: SecretStr | None = None


@router.get("")
async def get_slack_settings(
    user: Annotated[CurrentUser, Depends(require_permission("settings:read"))], db: TenantDBSession
) -> SlackSettings:
    row = (
        (
            await db.execute(
                text("""
                SELECT enabled, minimum_severity, webhook_url_enc IS NOT NULL AS webhook_configured
                FROM slack_alert_settings WHERE tenant_id = :tenant
            """),
                {"tenant": user.tenant_id},
            )
        )
        .mappings()
        .first()
    )
    return SlackSettings.model_validate(row) if row is not None else SlackSettings()


@router.put("")
async def put_slack_settings(
    body: SlackSettingsUpdate,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
    db: TenantDBSession,
) -> SlackSettings:
    replace_url = "webhook_url" in body.model_fields_set
    encrypted = None
    if body.webhook_url is not None:
        url = body.webhook_url.get_secret_value().strip()
        if webhook_origin(url) is None:
            raise HTTPException(status_code=422, detail="Enter a valid HTTPS Slack incoming webhook URL.")
        try:
            encrypted = get_vault().encrypt(url)
        except CredentialVaultError:
            raise HTTPException(status_code=503, detail="The credential vault is unavailable.") from None

    # A row-level lock preserves the current secret on edits that omit it.
    params = {"tenant": user.tenant_id}
    await db.execute(text("INSERT INTO slack_alert_settings (tenant_id) VALUES (:tenant) ON CONFLICT DO NOTHING"), params)
    if not replace_url:
        encrypted = await db.scalar(text("SELECT webhook_url_enc FROM slack_alert_settings WHERE tenant_id = :tenant FOR UPDATE"), params)
    if body.enabled and encrypted is None:
        raise HTTPException(status_code=422, detail="Add a Slack webhook URL before enabling notifications.")

    await db.execute(
        text("""
            UPDATE slack_alert_settings
            SET enabled = :enabled, minimum_severity = :severity, webhook_url_enc = :encrypted,
                revision = CASE
                    WHEN (enabled, minimum_severity, webhook_url_enc) IS DISTINCT FROM (:enabled, :severity, :encrypted)
                    THEN gen_random_uuid() ELSE revision END
            WHERE tenant_id = :tenant
        """),
        {**params, "enabled": body.enabled, "severity": body.minimum_severity, "encrypted": encrypted},
    )
    result = SlackSettings(enabled=body.enabled, minimum_severity=body.minimum_severity, webhook_configured=encrypted is not None)
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        action="slack_alert_settings.update",
        resource="slack_alert_settings",
        resource_id=str(user.tenant_id),
        changes={**result.model_dump(), "webhook_changed": replace_url},
        request=request,
        api_key_prefix=getattr(user, "api_key_prefix", None),
    )
    await db.commit()
    return result
