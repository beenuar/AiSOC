"""Agentic actors: sources running an AI attack agent's loop, read whole.

See `app.services.agentic_actors`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import AuthUser, require_permission
from app.api.v1.endpoints.alert_writeback import service_token_valid
from app.db.database import get_db
from app.db.rls import TenantDBSession, set_rls_context
from app.services import agentic_containment
from app.services.agentic_actors import actor_alerts, coverage, list_actors, list_behaviours, promote_to_indicators
from app.services.audit import emit_audit
from app.services.decoy_coverage import decoy_coverage

router = APIRouter(prefix="/agentic", tags=["agentic"])


@router.get("/actors", summary="Sources whose requests show an AI attack agent's tempo, agentic first")
async def get_agentic_actors(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    mode: Annotated[Literal["agentic", "automated", "unknown"] | None, Query()] = None,
) -> dict[str, Any]:
    overview = await list_actors(db, user.tenant_id, hours=hours, mode=mode)
    return overview.as_dict()


@router.get("/actors/{actor_key}/alerts", summary="Every alert in the window from one actor, newest first")
async def get_agentic_actor_alerts(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    alerts = await actor_alerts(db, user.tenant_id, actor_key, hours=hours)
    if not alerts:
        raise HTTPException(status_code=404, detail="No alert in this tenant names that actor inside the window.")
    return {"actor_key": actor_key, "window_hours": hours, "alerts": alerts}


@router.get(
    "/behaviours", summary="What agents did once in: web shell chains, tooling installs, callbacks, model API calls, credential bursts"
)
async def get_agentic_behaviours(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    return await list_behaviours(db, user.tenant_id, hours=hours)


@router.get("/coverage", summary="Which of each agentic framework's ATT&CK techniques a loaded rule or fusion detection names")
async def get_agentic_coverage(
    user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
) -> dict[str, Any]:
    return coverage()


@router.post("/actors/{actor_key}/indicators", summary="Record an actor's addresses as indicators, tagged agentic-offensive-framework")
async def post_agentic_actor_indicators(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    result = await promote_to_indicators(db, user.tenant_id, actor_key, hours=hours)
    if result is None:
        raise HTTPException(status_code=404, detail="No alert in this tenant names that actor inside the window.")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:promote_indicators",
        resource="agentic_actor",
        resource_id=actor_key,
        changes={"indicators": [i["value"] for i in result["indicators"]], "confidence": result["confidence"]},
    )
    await db.commit()
    return result


@router.get("/decoys", summary="Important assets with and without a decoy beside them, and each decoy's touches")
async def get_decoy_coverage(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    return await decoy_coverage(db, user.tenant_id, days=days)


# ── Containment ──────────────────────────────────────────────────────────────


class ContainmentPolicyIn(BaseModel):
    mode: Literal["off", "preview", "live"]
    actions: list[str] | None = Field(default=None, max_length=8, description="A subset of the scenario's allowed actions.")
    require_approval: bool = True
    approval_minutes: int = Field(default=15, ge=1, le=1440)
    escalate_after_minutes: int | None = Field(default=None, ge=1, le=1440)


class AuthorisedTestIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    tester: str = Field(..., min_length=1, max_length=200, description="Who runs the test, as the tenant knows them.")
    source_networks: list[str] = Field(..., min_length=1, max_length=50)
    target_patterns: list[str] = Field(..., min_length=1, max_length=50)
    starts_at: datetime
    ends_at: datetime


class ContainmentDecisionIn(BaseModel):
    rule_id: str | None = Field(default=None, max_length=200)
    src_ip: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=320)
    host: str | None = Field(default=None, max_length=320)
    dst_ip: str | None = Field(default=None, max_length=64)
    domain: str | None = Field(default=None, max_length=320)
    username: str | None = Field(default=None, max_length=320)
    user: str | None = Field(default=None, max_length=320)


@router.get("/containment", summary="Each agentic intrusion scenario, whether this tenant contains it, and with what")
async def get_containment_policies(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> dict[str, Any]:
    return await agentic_containment.list_policies(db, user.tenant_id)


@router.put("/containment/{scenario}", summary="Turn containment for one scenario off, to preview, or live")
async def put_containment_policy(
    scenario: str,
    body: ContainmentPolicyIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        policy = await agentic_containment.set_policy(
            db,
            user.tenant_id,
            scenario,
            mode=body.mode,
            actions=body.actions,
            require_approval=body.require_approval,
            approval_minutes=body.approval_minutes,
            escalate_after_minutes=body.escalate_after_minutes,
            updated_by=user.user_id,
        )
    except agentic_containment.PolicyError as exc:
        status_code = 404 if scenario not in agentic_containment.SCENARIOS else 422
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:containment_policy",
        resource="agentic_containment_policy",
        resource_id=scenario,
        changes={k: policy[k] for k in ("mode", "actions", "require_approval", "approval_minutes", "escalate_after_minutes", "version")},
    )
    await db.commit()
    return policy


@router.post("/containment/decide", summary="What containment may do about one agentic alert, and why")
async def post_containment_decision(
    body: ContainmentDecisionIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return await agentic_containment.decide(db, user.tenant_id, body.model_dump())


@router.get("/authorised-tests", summary="Registered red-team and purple-team windows, and whether each still verifies")
async def get_authorised_tests(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> dict[str, Any]:
    return {"tests": await agentic_containment.list_tests(db, user.tenant_id)}


@router.post(
    "/authorised-tests",
    status_code=status.HTTP_201_CREATED,
    summary="Register a test window: containment stands down for alerts inside its signed scope",
)
async def post_authorised_test(
    body: AuthorisedTestIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        test = await agentic_containment.register_test(
            db,
            user.tenant_id,
            name=body.name,
            tester=body.tester,
            source_networks=body.source_networks,
            target_patterns=body.target_patterns,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            created_by=user.user_id,
        )
    except (agentic_containment.PolicyError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:authorised_test_registered",
        resource="authorised_test",
        resource_id=test["id"],
        changes={k: test[k] for k in ("name", "tester", "source_networks", "target_patterns", "starts_at", "ends_at")},
    )
    await db.commit()
    return test


@router.delete("/authorised-tests/{test_id}", status_code=status.HTTP_204_NO_CONTENT, summary="End a test window early")
async def delete_authorised_test(
    test_id: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> None:
    if not await agentic_containment.revoke_test(db, user.tenant_id, test_id, revoked_by=user.user_id):
        raise HTTPException(status_code=404, detail="No active test with that id in this tenant.")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:authorised_test_revoked",
        resource="authorised_test",
        resource_id=test_id,
        changes={},
    )
    await db.commit()


class ContainmentActionIn(BaseModel):
    capability: str = Field(..., max_length=40)
    executed: bool = False
    status: str = Field(default="", max_length=40)


class ContainmentRecordIn(BaseModel):
    tenant_id: uuid.UUID
    alert_id: uuid.UUID
    scenario: str = Field(..., max_length=64)
    run_id: str = Field(..., min_length=1, max_length=64)
    status: Literal["completed", "failed", "cancelled"]
    actions: list[ContainmentActionIn] = Field(default_factory=list, max_length=16)
    finished_at: datetime


@router.post(
    "/containment/records",
    status_code=status.HTTP_201_CREATED,
    summary="Record what a live containment run did (the playbook engine's service path only)",
)
async def post_containment_record(
    body: ContainmentRecordIn,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_aisoc_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Written by the agents service when a live containment run ends.

    Service-only, on the same shared secret the engine dispatches its steps
    with: a session cannot write a record of containment that it did not run,
    which is what a forged "we were faster" would be. The tenant comes from
    the body because a service peer has no session, and the row is written
    under that tenant's RLS context.
    """
    if not service_token_valid(x_aisoc_service_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="the playbook engine's service token is required")
    await set_rls_context(db, body.tenant_id)
    try:
        record_id = await agentic_containment.record_run(
            db,
            body.tenant_id,
            alert_id=str(body.alert_id),
            scenario=body.scenario,
            run_id=body.run_id,
            status=body.status,
            actions=[a.model_dump() for a in body.actions],
            finished_at=body.finished_at,
        )
    except agentic_containment.PolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await db.commit()
    return {"id": record_id}


@router.get("/containment/tempo", summary="Each live containment run beside the attacker's pace: ahead, behind, or not measured")
async def get_containment_tempo(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    return await agentic_containment.tempo(db, user.tenant_id, days=days)
