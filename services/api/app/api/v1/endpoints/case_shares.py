"""Sharing a case with outside responders. Logic in :mod:`app.services.case_shares`.

Inside the tenant (``cases:write`` to grant and revoke, ``cases:read`` to
list): ``/api/v1/cases/{case_id}/shares``. The token is in the create
response and nowhere else, ever.

Outside it: ``GET /api/v1/shared/case`` and ``POST /api/v1/shared/case/comments``,
authenticated by the link's token in ``X-AiSOC-Share-Token``. Each use is
audited under the granting tenant with the recipient named.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, text

from app.api.v1.deps import CurrentUser, DBSession, require_permission
from app.core.config import console_base_url
from app.db.rls import TenantDBSession
from app.models.case_share import CaseShare
from app.services import case_shares
from app.services.audit import emit_audit

router = APIRouter(prefix="/cases", tags=["cases"])
shared_router = APIRouter(prefix="/shared", tags=["cases"])

_UNAVAILABLE = "This link does not give access to a case. It may have expired or been revoked; ask the sender for a new one."


class ShareIn(BaseModel):
    recipientEmail: EmailStr
    recipientOrg: str | None = Field(None, max_length=200)
    scopes: list[str] = Field(default_factory=list, description=f"Any of: {', '.join(case_shares.SCOPES)}.")
    expiresInHours: int = Field(case_shares.DEFAULT_HOURS, ge=1, le=case_shares.MAX_HOURS)


class ShareOut(BaseModel):
    id: str
    caseId: str
    recipientEmail: str
    recipientOrg: str | None
    scopes: list[str]
    tokenPrefix: str
    expiresAt: str
    revokedAt: str | None
    active: bool
    lastUsedAt: str | None
    useCount: int
    createdAt: str


class ShareCreated(ShareOut):
    url: str = Field(description="The link to send. Shown once; AiSOC keeps only a hash of its token.")


def _out(share: CaseShare) -> dict[str, Any]:
    return {
        "id": str(share.id),
        "caseId": str(share.case_id),
        "recipientEmail": share.recipient_email,
        "recipientOrg": share.recipient_org,
        "scopes": list(share.scopes),
        "tokenPrefix": share.token_prefix,
        "expiresAt": share.expires_at.isoformat(),
        "revokedAt": share.revoked_at.isoformat() if share.revoked_at else None,
        "active": case_shares.is_active(share),
        "lastUsedAt": share.last_used_at.isoformat() if share.last_used_at else None,
        "useCount": share.use_count,
        "createdAt": share.created_at.isoformat(),
    }


async def _case(db: TenantDBSession, user: CurrentUser, case_id: uuid.UUID) -> None:
    found = (
        await db.execute(text("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :t"), {"id": case_id, "t": user.tenant_id})
    ).first()
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")


@router.post(
    "/{case_id}/shares", response_model=ShareCreated, status_code=status.HTTP_201_CREATED, summary="Share a case outside the tenant"
)
async def create_share(
    case_id: uuid.UUID,
    body: ShareIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:write"))],
) -> ShareCreated:
    await _case(db, current_user, case_id)
    try:
        issued = await case_shares.issue(
            db,
            tenant_id=current_user.tenant_id,
            case_id=case_id,
            recipient_email=str(body.recipientEmail),
            recipient_org=body.recipientOrg,
            scopes=body.scopes,
            hours=body.expiresInHours,
            created_by=current_user.user_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="case_share.create",
        resource="case_share",
        resource_id=str(issued.share.id),
        changes={
            "case_id": str(case_id),
            "recipient": issued.share.recipient_email,
            "scopes": list(issued.share.scopes),
            "expires_at": issued.share.expires_at.isoformat(),
        },
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    # The token rides in the fragment: browsers do not send it to a server or
    # put it in a referrer, so it stays out of access logs.
    return ShareCreated(**_out(issued.share), url=f"{console_base_url()}/shared/case#{issued.token}")


@router.get("/{case_id}/shares", response_model=list[ShareOut], summary="List a case's outside shares")
async def list_shares(
    case_id: uuid.UUID,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))],
) -> list[dict[str, Any]]:
    rows = (
        (
            await db.execute(
                select(CaseShare)
                .where(CaseShare.tenant_id == current_user.tenant_id, CaseShare.case_id == case_id)
                .order_by(CaseShare.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [_out(r) for r in rows]


@router.delete("/{case_id}/shares/{share_id}", response_model=ShareOut, summary="Revoke an outside share")
async def revoke_share(
    case_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:write"))],
) -> dict[str, Any]:
    share = (
        await db.execute(
            select(CaseShare).where(CaseShare.id == share_id, CaseShare.case_id == case_id, CaseShare.tenant_id == current_user.tenant_id)
        )
    ).scalar_one_or_none()
    if share is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such share on this case.")
    if share.revoked_at is None:
        share.revoked_at = datetime.now(UTC)
        share.revoked_by = current_user.user_id
        await emit_audit(
            db=db,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            actor_email=current_user.email,
            action="case_share.revoke",
            resource="case_share",
            resource_id=str(share.id),
            changes={"case_id": str(case_id), "recipient": share.recipient_email},
            request=request,
            api_key_prefix=current_user.api_key_prefix,
        )
        await db.commit()
    return _out(share)


# ── the recipient's side ──────────────────────────────────────────────────


TokenHeader = Annotated[str | None, Header(alias="X-AiSOC-Share-Token")]


async def _resolve(db: DBSession, token: str | None) -> CaseShare:
    try:
        return await case_shares.resolve_share_token(db, token)
    except case_shares.ShareUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_UNAVAILABLE) from exc


async def _audit_use(db: DBSession, share: CaseShare, request: Request, action: str, changes: dict[str, Any]) -> None:
    await case_shares.record_use(db, share)
    await emit_audit(
        db=db,
        tenant_id=share.tenant_id,
        actor_id=None,
        actor_email=f"external:{share.recipient_email}",
        action=action,
        resource="case_share",
        resource_id=str(share.id),
        changes={"case_id": str(share.case_id), **changes},
        request=request,
        # The credential is the share link, recorded as the resource; there is no API key.
        api_key_prefix=None,
    )


@shared_router.get("/case", summary="A shared case, as its link allows")
async def read_shared_case(request: Request, db: DBSession, x_aisoc_share_token: TokenHeader = None) -> dict[str, Any]:
    share = await _resolve(db, x_aisoc_share_token)
    try:
        view = await case_shares.shared_view(db, share)
    except case_shares.ShareUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_UNAVAILABLE) from exc
    await _audit_use(db, share, request, "case_share.view", {"scopes": list(share.scopes)})
    await db.commit()
    return view


class SharedCommentIn(BaseModel):
    body: str = Field(..., min_length=1, max_length=10_000)


@shared_router.post("/case/comments", status_code=status.HTTP_201_CREATED, summary="Comment on a shared case")
async def comment_on_shared_case(
    body: SharedCommentIn, request: Request, db: DBSession, x_aisoc_share_token: TokenHeader = None
) -> dict[str, Any]:
    share = await _resolve(db, x_aisoc_share_token)
    if "comment" not in share.scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This link lets you read the case, not comment on it.")
    comment = await case_shares.add_comment(db, share, body.body)
    await _audit_use(db, share, request, "case_share.comment", {"length": len(body.body)})
    await db.commit()
    return comment
