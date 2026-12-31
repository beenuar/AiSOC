"""Manage outbound event webhooks, and see the ones that failed.

The dead-letter view is the half worth defending. A retry queue nobody can
read is indistinguishable from one that is empty, and the failure mode of a
silent one is a tenant who believes their SIEM has every alert when a month
of them went to a receiver that has been answering 410 since a migration.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app._vendor.ssrf_guard import SSRFError, validate_outbound_url
from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.models.outbound_webhook import OutboundDelivery, OutboundWebhook
from app.security.credential_vault import get_vault
from app.services.audit import emit_audit
from app.services.outbound_webhooks import attempt_delivery

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/outbound-webhooks", tags=["integrations"])


def _refuse_internal(url: str) -> str:
    """Refuse destinations inside the deployment, as ``destinations.py`` does.

    The delivery worker POSTs the alert payload to this URL and records the
    status code and error text, so an internal URL (169.254.169.254, the
    compose service names, loopback, RFC 1918) made the API a request proxy
    into its own network with a response oracle (GHSA-898c-wxrw-hx6c).
    Private ranges stay refused unless ``AISOC_SSRF_ALLOW_PRIVATE`` says
    otherwise, for an on-prem receiver.
    """
    try:
        return validate_outbound_url(url)
    except SSRFError as exc:
        raise ValueError(f"destination refused: {exc}") from exc


class WebhookCreate(BaseModel):
    name: str = Field(max_length=255)
    url: str = Field(max_length=2048)
    event_types: list[str] = Field(default_factory=list, max_length=64)

    #: FALSE on creation, and not settable here. A destination that starts
    #: sending the moment somebody pastes a URL is the shape this whole
    #: wave ships off by default.
    @field_validator("url")
    @classmethod
    def _http_only(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("url must be http or https")
        return _refuse_internal(value)


class WebhookUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    url: str | None = Field(default=None, max_length=2048)
    event_types: list[str] | None = Field(default=None, max_length=64)
    enabled: bool | None = None

    # The create model checked the scheme and nothing else, and this one
    # checked nothing at all, so a destination saved as https://partner could
    # be edited to file:// or to 169.254.169.254 afterwards.
    @field_validator("url")
    @classmethod
    def _http_only(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not value.startswith(("http://", "https://")):
            raise ValueError("url must be http or https")
        return _refuse_internal(value)


class WebhookOut(BaseModel):
    """The public projection. ``secret`` is never in it.

    Not even decrypted, and not even to the operator who set it: rotation
    issues a new secret rather than showing the old one, the same rule the
    connector wizard follows. ``has_secret`` answers the only question a
    console needs.
    """

    id: uuid.UUID
    name: str
    url: str
    event_types: list[str]
    enabled: bool
    has_secret: bool
    created_at: datetime

    @classmethod
    def of(cls, row: OutboundWebhook) -> WebhookOut:
        return cls(
            id=row.id,
            name=row.name,
            url=row.url,
            event_types=list(row.event_types or []),
            enabled=row.enabled,
            has_secret=bool(row.secret),
            created_at=row.created_at,
        )


class DeliveryOut(BaseModel):
    id: uuid.UUID
    webhook_id: uuid.UUID
    event_type: str
    status: str
    attempts: int
    last_status_code: int | None
    last_error: str
    created_at: datetime
    delivered_at: datetime | None


async def _owned(db: AsyncSession, webhook_id: uuid.UUID, tenant_id: uuid.UUID, *, for_update: bool = False) -> OutboundWebhook:
    query = select(OutboundWebhook).where(OutboundWebhook.id == webhook_id, OutboundWebhook.tenant_id == tenant_id)
    if for_update:
        # Compare settings against the last saved version even when two operators edit at once.
        query = query.with_for_update()
    row = (await db.execute(query)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="webhook not found")
    return row


async def _audit_settings(
    db: AsyncSession,
    user: CurrentUser,
    request: Request,
    row: OutboundWebhook,
    action: Literal["outbound_webhook.create", "outbound_webhook.update", "outbound_webhook.rotate_secret", "outbound_webhook.delete"],
    *,
    changed_fields: list[str] | None = None,
) -> None:
    """Record configuration flags only. Deletion captures the last saved settings."""
    changes: dict[str, Any] = {
        "enabled": row.enabled,
        "event_type_count": len(row.event_types),
        "all_events": not row.event_types,
    }
    if changed_fields is not None:
        changes["changed_fields"] = changed_fields
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        action=action,
        resource="outbound_webhook",
        resource_id=str(row.id),
        changes=changes,
        request=request,
    )


@router.get("", response_model=list[WebhookOut])
async def list_webhooks(
    user: Annotated[CurrentUser, Depends(require_permission("integrations:read"))],
    db: TenantDBSession,
) -> list[WebhookOut]:
    rows = (
        (await db.execute(select(OutboundWebhook).where(OutboundWebhook.tenant_id == user.tenant_id).order_by(OutboundWebhook.name)))
        .scalars()
        .all()
    )
    return [WebhookOut.of(row) for row in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_webhook(
    body: WebhookCreate,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("integrations:write"))],
    db: TenantDBSession,
) -> dict[str, Any]:
    """Create a destination and mint its signing secret.

    The secret is returned **once**, here, and never again — it is stored
    vault-encrypted and the read projection carries only ``has_secret``.
    Returning it on every read would put a live credential in every console
    response and every browser cache that held one.
    """
    plaintext = secrets.token_urlsafe(32)
    row = OutboundWebhook(
        tenant_id=user.tenant_id,
        name=body.name,
        url=body.url,
        event_types=body.event_types,
        secret=get_vault().encrypt_dict({"secret": plaintext})["secret"],
        enabled=False,
        created_by=str(user.user_id),
    )
    db.add(row)
    await db.flush()
    await _audit_settings(db, user, request, row, "outbound_webhook.create")
    await db.commit()
    await db.refresh(row)
    return {
        **WebhookOut.of(row).model_dump(mode="json"),
        "secret": plaintext,
        "signature_header": "X-AiSOC-Signature",
        "signature_scheme": "t=<unix>,v1=HMAC-SHA256(secret, '<t>.' + raw body)",
        "note": "This secret is shown once. Rotate it to get a new one; it cannot be read back.",
    }


@router.patch("/{webhook_id}", response_model=WebhookOut)
async def update_webhook(
    webhook_id: uuid.UUID,
    body: WebhookUpdate,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("integrations:write"))],
    db: TenantDBSession,
) -> WebhookOut:
    row = await _owned(db, webhook_id, user.tenant_id, for_update=True)
    changed_fields = []
    for field_name in ("name", "url", "event_types", "enabled"):
        value = getattr(body, field_name)
        if value is not None and value != getattr(row, field_name):
            changed_fields.append(field_name)
            setattr(row, field_name, value)
    row.updated_at = datetime.now(UTC)
    await _audit_settings(db, user, request, row, "outbound_webhook.update", changed_fields=changed_fields)
    await db.commit()
    await db.refresh(row)
    return WebhookOut.of(row)


@router.delete("/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_webhook(
    webhook_id: uuid.UUID,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("integrations:write"))],
    db: TenantDBSession,
) -> None:
    row = await _owned(db, webhook_id, user.tenant_id, for_update=True)
    await db.delete(row)
    await _audit_settings(db, user, request, row, "outbound_webhook.delete")
    await db.commit()


@router.post("/{webhook_id}/rotate-secret")
async def rotate_secret(
    webhook_id: uuid.UUID,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("integrations:write"))],
    db: TenantDBSession,
) -> dict[str, Any]:
    row = await _owned(db, webhook_id, user.tenant_id, for_update=True)
    plaintext = secrets.token_urlsafe(32)
    row.secret = get_vault().encrypt_dict({"secret": plaintext})["secret"]
    row.updated_at = datetime.now(UTC)
    await _audit_settings(db, user, request, row, "outbound_webhook.rotate_secret")
    await db.commit()
    return {"id": str(row.id), "secret": plaintext, "note": "Shown once. Deliveries signed with the previous secret will now fail."}


@router.get("/deliveries", response_model=list[DeliveryOut])
async def list_deliveries(
    user: Annotated[CurrentUser, Depends(require_permission("integrations:read"))],
    db: TenantDBSession,
    status_filter: Annotated[str | None, Query(alias="status", pattern="^(pending|delivered|failed|dead)$")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[DeliveryOut]:
    query = select(OutboundDelivery).where(OutboundDelivery.tenant_id == user.tenant_id)
    if status_filter:
        query = query.where(OutboundDelivery.status == status_filter)
    rows = (await db.execute(query.order_by(OutboundDelivery.created_at.desc()).limit(limit))).scalars().all()
    return [DeliveryOut.model_validate(row, from_attributes=True) for row in rows]


@router.get("/dead-letters", response_model=list[DeliveryOut])
async def list_dead_letters(
    user: Annotated[CurrentUser, Depends(require_permission("integrations:read"))],
    db: TenantDBSession,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[DeliveryOut]:
    """Deliveries that exhausted their retries or were refused outright.

    A named route rather than ``?status=dead`` on the list above, because
    this is the one an operator is told to check and a filter nobody
    applies is a filter nobody sees.
    """
    rows = (
        (
            await db.execute(
                select(OutboundDelivery)
                .where(OutboundDelivery.tenant_id == user.tenant_id)
                .where(OutboundDelivery.status == "dead")
                .order_by(OutboundDelivery.created_at.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [DeliveryOut.model_validate(row, from_attributes=True) for row in rows]


@router.post("/deliveries/{delivery_id}/replay")
async def replay_delivery(
    delivery_id: uuid.UUID,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permission("integrations:write"))],
    db: TenantDBSession,
) -> DeliveryOut:
    """Send a dead letter again, with the body the first attempt sent.

    Synchronous and single-attempt: an operator replaying by hand has just
    fixed something and wants to know now whether it worked, not in thirty
    seconds. The attempt counter keeps climbing, so a replay cannot be used
    to loop past the ladder.
    """
    row = (
        await db.execute(
            # Two operators replaying the same row must not both record attempt N + 1.
            select(OutboundDelivery)
            .where(OutboundDelivery.id == delivery_id)
            .where(OutboundDelivery.tenant_id == user.tenant_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="delivery not found")
    webhook = await _owned(db, row.webhook_id, user.tenant_id)

    await attempt_delivery(row, webhook)
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=None if user.role == "api_service" else user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        action="outbound_webhook.replay",
        resource="outbound_delivery",
        resource_id=str(row.id),
        changes={
            "webhook_id": str(row.webhook_id),
            "attempt": row.attempts,
            "status": row.status,
            "status_code": row.last_status_code,
        },
        request=request,
    )
    # The lock ends at commit. A later replay can already own the row by the time we reply.
    response = DeliveryOut.model_validate(row, from_attributes=True)
    await db.commit()
    return response
