"""FastAPI routes for the Honeytokens service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AliasChoices, BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.decoys.catalog import DECOY_TOKEN_TYPE, new_decoy
from app.decoys.catalog import KINDS as DECOY_KINDS
from app.decoys.rotation import rotate_decoy
from app.models.honeytoken import Honeytoken, HoneytokenDecoyRoute, HoneytokenTrigger
from app.security.service_auth import require_service_auth
from app.security.tenant_scope import (
    TenantPrincipal,
    require_console_or_service_auth,
    scoped_tenant_or_403,
)
from app.services.delivery import Disposition, deliver
from app.services.generator import TOKEN_GENERATORS, generate_token
from app.services.outbox import record_attempt
from app.services.trips import record_trip

router = APIRouter(prefix="/api/v1/honeytokens", tags=["honeytokens"], dependencies=[Depends(require_service_auth)])

#: Every token route resolves a tenant from the caller's credential. The
#: router-level ``require_service_auth`` above proves the caller is a trusted
#: service; it says nothing about *which tenant* that service is acting for,
#: and a tenant read out of the query string is a tenant the caller chose.
ScopedPrincipal = Annotated[TenantPrincipal, Depends(require_console_or_service_auth)]

# ---------------------------------------------------------------------------
# DB dependency
# ---------------------------------------------------------------------------
_engine = create_async_engine(settings.database_url)
_session_factory = async_sessionmaker(_engine, expire_on_commit=False)


async def get_db() -> AsyncSession:  # type: ignore[return]
    async with _session_factory() as session:
        yield session


DB = Annotated[AsyncSession, Depends(get_db)]


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class CreateTokenRequest(BaseModel):
    tenant_id: uuid.UUID
    name: str = Field(..., min_length=1, max_length=256)
    description: str | None = None
    token_type: str = Field(..., description=f"One of: {list(TOKEN_GENERATORS)}")
    metadata: dict[str, Any] = Field(default_factory=dict)
    ttl_days: int | None = None
    created_by: str | None = None


class TokenOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str | None
    token_type: str
    token_value: str
    # Read from the ORM column (`metadata_`) and written as `metadata`. A plain
    # `alias="metadata"` read the model's `.metadata` attribute, which on a
    # SQLAlchemy model is the declarative `MetaData`, so every route returning
    # a token answered 500 for any real row.
    metadata_: dict = Field(validation_alias=AliasChoices("metadata_", "metadata"), serialization_alias="metadata")
    status: str
    expires_at: datetime | None
    created_at: datetime
    updated_at: datetime
    created_by: str | None

    model_config = {"from_attributes": True, "populate_by_name": True}


class TriggerOut(BaseModel):
    id: uuid.UUID
    honeytoken_id: uuid.UUID
    tenant_id: uuid.UUID
    source_ip: str | None
    user_agent: str | None
    threat_score: float | None
    alert_sent: bool
    triggered_at: datetime

    model_config = {"from_attributes": True}


class WebhookTriggerPayload(BaseModel):
    token_id: uuid.UUID
    source_ip: str | None = None
    user_agent: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("", response_model=TokenOut, status_code=201)
async def create_token(body: CreateTokenRequest, db: DB, principal: ScopedPrincipal) -> TokenOut:
    """Generate and store a new honeytoken."""
    tenant_id = scoped_tenant_or_403(principal, body.tenant_id)
    data = generate_token(
        token_type=body.token_type,
        name=body.name,
        description=body.description,
        tenant_id=tenant_id,
        created_by=body.created_by,
        metadata=body.metadata,
        ttl_days=body.ttl_days,
    )
    token = Honeytoken(**data)
    db.add(token)
    await db.commit()
    await db.refresh(token)
    return TokenOut.model_validate(token)


@router.get("", response_model=list[TokenOut])
async def list_tokens(
    db: DB,
    principal: ScopedPrincipal,
    tenant_id: uuid.UUID | None = Query(None),
    status: str | None = Query(None),
    token_type: str | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
) -> list[TokenOut]:
    scoped = scoped_tenant_or_403(principal, tenant_id)
    q = select(Honeytoken).where(Honeytoken.tenant_id == scoped).order_by(desc(Honeytoken.created_at)).limit(limit)
    if status:
        q = q.where(Honeytoken.status == status)
    if token_type:
        q = q.where(Honeytoken.token_type == token_type)
    result = await db.execute(q)
    return [TokenOut.model_validate(row) for row in result.scalars().all()]


# ---------------------------------------------------------------------------
# Decoys for AI attack agents (app/decoys). Created only here, never through
# the generic create route, because a decoy's metadata is what the responder
# routes on and has to be generated whole.
# ---------------------------------------------------------------------------


class CreateDecoyRequest(BaseModel):
    tenant_id: uuid.UUID | None = None
    kind: str = Field(..., description=f"One of: {list(DECOY_KINDS)}")
    host: str = Field(..., min_length=1, max_length=253, description="The site the decoy answers on, e.g. shop.example.com")
    name: str | None = Field(None, max_length=256)
    ttl_days: int | None = Field(None, ge=1, le=3650)
    created_by: str | None = None


def deployment(decoy: dict[str, Any]) -> dict[str, Any]:
    """How the customer sends this decoy's traffic to the responder."""
    location = f"{decoy['prefix']}/" if decoy.get("prefix") else decoy["path"]
    exact = "" if decoy.get("prefix") else "= "
    return {
        "host": decoy["host"],
        "paths": [location],
        "nginx": (
            f"location {exact}{location} {{\n"
            f"    proxy_pass {settings.decoy_upstream};\n"
            "    proxy_set_header Host $host;\n"
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            "}"
        ),
        "robots_lines": [] if decoy["kind"] == "robots" else [f"Disallow: {location}"],
        "note": "Route only this path to the responder. Link to it from nowhere a person would follow.",
    }


@router.get("/decoys/kinds")
async def decoy_kinds(principal: ScopedPrincipal) -> list[dict[str, str]]:
    return [{"kind": kind, "path": path, "description": description} for kind, (path, description) in DECOY_KINDS.items()]


@router.post("/decoys", status_code=201)
async def create_decoy(body: CreateDecoyRequest, db: DB, principal: ScopedPrincipal) -> dict[str, Any]:
    """Plant one decoy. Refused where another decoy already answers."""
    tenant_id = scoped_tenant_or_403(principal, body.tenant_id)
    try:
        decoy = new_decoy(body.kind, body.host, marker_domain=settings.decoy_marker_domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ttl = body.ttl_days if body.ttl_days is not None else settings.token_ttl_days
    token = Honeytoken(
        tenant_id=tenant_id,
        name=body.name or f"{body.kind} on {decoy['host']}",
        description=DECOY_KINDS[body.kind][1],
        token_type=DECOY_TOKEN_TYPE,
        token_value=f"{decoy['host']}{decoy['path']}",
        metadata_={"decoy": decoy},
        status="active",
        expires_at=datetime.now(UTC) + timedelta(days=ttl),
        created_by=body.created_by,
    )
    db.add(token)
    await db.flush()
    # The route is unique per host and path across tenants, by constraint
    # (alembic 0005): two plants racing for one path cannot both win, and a
    # refusal reads no other tenant's rows and names no one.
    db.add(
        HoneytokenDecoyRoute(
            honeytoken_id=token.id,
            host=decoy["host"],
            route=decoy.get("prefix") or decoy["path"],
            decoy=decoy,
            expires_at=token.expires_at,
        )
    )
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="A decoy already answers on that host and path.") from None
    await db.refresh(token)
    return {"token": TokenOut.model_validate(token).model_dump(by_alias=True, mode="json"), "deployment": deployment(decoy)}


@router.post("/decoys/{token_id}/rotate")
async def rotate_decoy_now(token_id: uuid.UUID, db: DB, principal: ScopedPrincipal) -> dict[str, Any]:
    """New credentials, markers and records on the same path. Earlier markers stay watched."""
    token = await _owned_token(db, token_id, scoped_tenant_or_403(principal))
    route = await db.get(HoneytokenDecoyRoute, token.id)
    if token.token_type != DECOY_TOKEN_TYPE or route is None:
        raise HTTPException(status_code=404, detail="Decoy not found")
    if token.status not in ("active", "triggered"):
        raise HTTPException(status_code=409, detail="Only a live decoy is rotated.")
    fresh = await rotate_decoy(db, token, route)
    return {"id": str(token.id), "path": fresh["path"], "rotations": fresh["rotations"], "rotated_at": fresh["rotated_at"]}


# The four by-id routes below took no tenant at all and matched on `id`
# alone, so a caller holding the service token could read, revoke or delete
# any tenant's honeytoken by guessing or replaying its UUID. A route that
# names no tenant is not tenant-agnostic; it is unscoped. Each now filters on
# the caller's tenant as well as the id, so a foreign token is a 404 — the
# same answer as a token that does not exist, which is what it is from this
# caller's point of view.


async def _owned_token(db: AsyncSession, token_id: uuid.UUID, tenant_id: uuid.UUID) -> Honeytoken:
    result = await db.execute(select(Honeytoken).where(Honeytoken.id == token_id, Honeytoken.tenant_id == tenant_id))
    token = result.scalar_one_or_none()
    if not token:
        raise HTTPException(status_code=404, detail="Token not found")
    return token


@router.get("/{token_id}", response_model=TokenOut)
async def get_token(token_id: uuid.UUID, db: DB, principal: ScopedPrincipal) -> TokenOut:
    token = await _owned_token(db, token_id, scoped_tenant_or_403(principal))
    return TokenOut.model_validate(token)


@router.patch("/{token_id}/revoke", response_model=TokenOut)
async def revoke_token(token_id: uuid.UUID, db: DB, principal: ScopedPrincipal) -> TokenOut:
    token = await _owned_token(db, token_id, scoped_tenant_or_403(principal))
    token.status = "revoked"
    await db.commit()
    await db.refresh(token)
    return TokenOut.model_validate(token)


@router.delete("/{token_id}", status_code=204, response_model=None)
async def delete_token(token_id: uuid.UUID, db: DB, principal: ScopedPrincipal) -> None:
    token = await _owned_token(db, token_id, scoped_tenant_or_403(principal))
    await db.delete(token)
    await db.commit()


# ---------------------------------------------------------------------------
# Webhook trigger endpoint — called by canary infrastructure or canarytools
# ---------------------------------------------------------------------------


@router.post("/webhook/trigger", status_code=200)
async def webhook_trigger(body: WebhookTriggerPayload, db: DB) -> dict:
    """
    First-touch handler — receives an inbound notification that a honeytoken
    was accessed.  Creates a trigger record and fires an alert.
    """
    result = await db.execute(select(Honeytoken).where(Honeytoken.id == body.token_id))
    token = result.scalar_one_or_none()
    if not token:
        raise HTTPException(status_code=404, detail="Token not found")

    # The journal row lands in the SAME transaction as the trigger, before
    # anything is delivered and before the caller is told the trip was
    # recorded (GHSA-9q6p-m345-h3hj, F58). Delivery used to be attempted
    # inline, once: a receiver that was restarting meant the signal was
    # simply gone, because nothing retried and nothing remembered.
    #
    # Committing the journal first means the worst case is a duplicate
    # delivery rather than a lost one, and the receiver can deduplicate on
    # `trigger_id`, which every payload carries. `record_trip` is the one
    # place that does it, shared with the decoy responder.
    recorded = await record_trip(
        db,
        token,
        source_ip=body.source_ip,
        user_agent=body.user_agent,
        headers=body.headers,
        body=body.body,
    )
    trigger, payload = recorded.trigger, recorded.payload
    assert payload is not None  # alert=True always journals

    # Now try to deliver. A failure here costs nothing: the row is durable
    # and the drain will pick it up. `alert_sent` therefore reports whether
    # this attempt reached the receiver, not whether the trip was recorded —
    # `queued_for_retry` is what tells a caller the difference.
    result = await deliver(payload)
    await record_attempt(db, trigger_id=trigger.id, result=result)

    if result.delivered:
        trigger.alert_sent = True
        trigger.alert_sent_at = datetime.now(UTC)
        await db.commit()

    return {
        "trigger_id": str(trigger.id),
        "alert_sent": result.delivered,
        # Honest about the three outcomes rather than collapsing two of them
        # into `false`: an operator needs to tell "it will be retried" from
        # "it will never arrive until you fix something".
        "delivery_status": result.disposition.value,
        "delivery_detail": result.detail,
        "queued_for_retry": result.disposition is Disposition.RETRY,
        "token_status": token.status,
    }


# ---------------------------------------------------------------------------
# Trigger history
# ---------------------------------------------------------------------------


@router.get("/{token_id}/triggers", response_model=list[TriggerOut])
async def list_triggers(
    token_id: uuid.UUID,
    db: DB,
    principal: ScopedPrincipal,
    limit: int = Query(50, ge=1, le=200),
) -> list[TriggerOut]:
    # Scoped on the trigger rows themselves, not only on the parent token:
    # filtering the parent alone would rely on the write path having stamped
    # every trigger with the token's tenant, and a read must not depend on a
    # write being correct.
    scoped = scoped_tenant_or_403(principal)
    result = await db.execute(
        select(HoneytokenTrigger)
        .where(
            HoneytokenTrigger.honeytoken_id == token_id,
            HoneytokenTrigger.tenant_id == scoped,
        )
        .order_by(desc(HoneytokenTrigger.triggered_at))
        .limit(limit)
    )
    return [TriggerOut.model_validate(row) for row in result.scalars().all()]
