"""Hosts that send telemetry, the collectors that relay them, and expected sources.

See :mod:`app.services.host_inventory` for what is counted and how a quiet
source is told apart from a stale one.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, require_permission
from app.db.clickhouse import LakeQueryError, LakeQueryNotConfiguredError
from app.db.rls import TenantDBSession
from app.services import host_inventory
from app.services.audit import emit_audit

router = APIRouter(prefix="/hosts", tags=["hosts"])


class ExpectedSourceIn(BaseModel):
    kind: Literal["host", "collector"]
    name: str = Field(min_length=1, max_length=255)
    stale_after_minutes: int = Field(default=60, ge=5, le=10080)
    note: str = Field(default="", max_length=500)


@router.get("/inventory", summary="Hosts that sent telemetry, the collectors that relayed it, and expected sources' status")
async def get_host_inventory(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("lake:query"))],
    hours: Annotated[int, Query(ge=1, le=24 * 30)] = 24,
    q: Annotated[str, Query(max_length=255)] = "",
    limit: Annotated[int, Query(ge=1, le=host_inventory.MAX_HOSTS)] = 200,
) -> dict[str, Any]:
    try:
        return await host_inventory.inventory(db, user.tenant_id, hours=hours, q=q, limit=limit)
    except LakeQueryNotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="lake backend not configured") from exc
    except LakeQueryError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="the event lake did not answer") from exc


@router.post("/expected", status_code=status.HTTP_201_CREATED, summary="Register a host or collector that should report")
async def post_expected_source(
    body: ExpectedSourceIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
) -> dict[str, Any]:
    try:
        new_id = await host_inventory.add_expected(
            db, user.tenant_id, user.user_id, kind=body.kind, name=body.name, stale_after_minutes=body.stale_after_minutes, note=body.note
        )
    except host_inventory.DuplicateExpected as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="already registered") from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="hosts:expected_source_added",
        resource="expected_telemetry_source",
        resource_id=new_id,
        changes={"kind": body.kind, "stale_after_minutes": body.stale_after_minutes},
    )
    await db.commit()
    return {"id": new_id}


@router.delete("/expected/{expected_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Stop expecting a host or collector")
async def delete_expected_source(
    expected_id: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
) -> Response:
    if not await host_inventory.remove_expected(db, user.tenant_id, expected_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such expected source")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="hosts:expected_source_removed",
        resource="expected_telemetry_source",
        resource_id=expected_id,
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
