"""Community rule precision. Logic: :mod:`app.services.community_precision`.

Tenant side, under ``/api/v1/community/precision``:

* ``GET``/``PUT /sharing``: whether this tenant's verdicts on shipped rules
  count towards the deployment's contribution, and the exchange state
  (``settings:read`` / ``settings:write``, audited).
* ``GET /preview``: exactly what this tenant adds, per rule key
  (``settings:read``).
* ``GET /rules``: this tenant's precision per rule beside the community
  figure, where one is published (``alerts:read``).
* ``POST /exchange``: publish and fetch now rather than at the next run
  (``settings:write``).

Collector side, answering 404 unless this deployment runs the collector
(``AISOC_COMMUNITY_PRECISION_COLLECTOR``), and 401 without a contributor token
it accepts (checked in the handler by ``contributor_token_valid``):

* ``POST /submissions``: one deployment's latest contribution. Only shipped
  rule keys and counts are accepted.
* ``GET ""``: the pooled figures, for rules with enough deployments.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel

from app.api.v1.deps import CurrentUser, DBSession, require_permission
from app.core.config import settings
from app.db.rls import TenantDBSession
from app.services import community_precision as cp
from app.services.audit import emit_audit
from app.services.rule_noise import measure_rule_outcomes

router = APIRouter(prefix="/community/precision", tags=["detections"])


class SharingIn(BaseModel):
    enabled: bool


async def _sharing_out(db: Any, tenant_id: Any) -> dict[str, Any]:
    state = await cp.exchange_state(db)
    state.pop("community", None)
    return {
        "enabled": await cp.sharing_enabled(db, tenant_id),
        "collectorUrl": cp.collector_url() or None,
        "minDecidedToShare": cp.MIN_DECIDED_TO_SHARE,
        **state,
    }


@router.get("/sharing", summary="Whether this tenant shares rule precision, and the exchange state")
async def get_sharing(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))]
) -> dict[str, Any]:
    return await _sharing_out(db, current_user.tenant_id)


@router.put("/sharing", summary="Opt this tenant in or out of sharing rule precision")
async def put_sharing(
    body: SharingIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    await cp.set_sharing(db, current_user.tenant_id, body.enabled, current_user.user_id)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="community_precision.sharing.update",
        resource="precision_sharing",
        resource_id=str(current_user.tenant_id),
        changes={"enabled": body.enabled},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return await _sharing_out(db, current_user.tenant_id)


@router.get("/preview", summary="Exactly what this tenant would add to the deployment's contribution")
async def preview(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))]
) -> dict[str, Any]:
    counts = await cp.tenant_counts(db, current_user.tenant_id)
    return {
        "enabled": await cp.sharing_enabled(db, current_user.tenant_id),
        "minDecidedToShare": cp.MIN_DECIDED_TO_SHARE,
        "note": "Counts are summed with other opted-in tenants of this deployment; a rule is sent only at the floor or above.",
        "rules": [{"rule": key, **c} for key, c in sorted(counts.items())],
    }


@router.get("/rules", summary="This tenant's rule precision beside the community figure")
async def rules(db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("alerts:read"))]) -> dict[str, Any]:
    keys = cp.rule_keys()
    state = await cp.exchange_state(db)
    community = {r["rule"]: r for r in ((state.get("community") or {}).get("rules") or [])}
    items = []
    for rule_id, outcome in (await measure_rule_outcomes(db, tenant_id=current_user.tenant_id)).items():
        key = keys.get(rule_id)
        pooled = community.get(key) if key else None
        items.append(
            {
                "ruleId": rule_id,
                "ruleName": outcome.rule_name,
                "communityKey": key,
                "decided": outcome.decided,
                "precision": cp.precision(outcome.valid_detections, outcome.false_positives),
                "community": None
                if pooled is None
                else {"precision": pooled["precision"], "deployments": pooled["deployments"], "decided": pooled["decided"]},
            }
        )
    return {"communityFetchedAt": state["lastFetchedAt"], "items": items}


@router.post("/exchange", summary="Publish this deployment's contribution and fetch community figures now")
async def exchange_now(
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    result = await cp.exchange(db)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="community_precision.exchange",
        resource="precision_sharing",
        resource_id=str(current_user.tenant_id),
        changes=result,
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return result


def _collector_on() -> None:
    if not settings.AISOC_COMMUNITY_PRECISION_COLLECTOR:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="this deployment does not run the community collector")


@router.post("/submissions", summary="Collector: accept one deployment's contribution", status_code=status.HTTP_202_ACCEPTED)
async def submit(db: DBSession, body: Annotated[Any, Body()], authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
    _collector_on()
    if not cp.contributor_token_valid(authorization):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="a contributor token this collector accepts is required")
    try:
        accepted = await cp.accept_submission(db, body)
    except cp.SubmissionRejected as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    await db.commit()
    return {"accepted": accepted}


@router.get("", summary="Collector: pooled rule precision across deployments")
async def pooled(db: DBSession, authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
    _collector_on()
    if not cp.contributor_token_valid(authorization):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="a contributor token this collector accepts is required")
    return await cp.community_figures(db)
