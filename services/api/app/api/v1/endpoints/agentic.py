"""Agentic actors: sources running an AI attack agent's loop, read whole.

See `app.services.agentic_actors`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, require_permission
from app.core.config import settings
from app.db.rls import TenantDBSession
from app.services import (
    agentic_briefing,
    agentic_containment,
    agentic_edge_rules,
    agentic_exposure,
    agentic_lab,
    agentic_maturity,
    agentic_timeline,
    agentic_verdict,
    attacker_view,
    auth_sweep,
    exposed_secrets,
    shadow_apis,
)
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
    "/actors/{actor_key}/timeline",
    summary="One agent's actions and our responses on one clock, and whether we were ahead of it",
)
async def get_agentic_actor_timeline(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 72,
) -> dict[str, Any]:
    try:
        return await agentic_timeline.build(db, user.tenant_id, actor_key, hours=hours)
    except agentic_timeline.UnknownActor as exc:
        raise HTTPException(status_code=404, detail="no agentic actor with that key in the window") from exc


@router.get(
    "/actors/{actor_key}/verdict",
    summary="Is this an AI agent? The answer, its confidence, the evidence for and against, and what would change it",
)
async def get_agentic_actor_verdict(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 72,
) -> dict[str, Any]:
    try:
        return await agentic_verdict.for_actor(db, user.tenant_id, actor_key, hours=hours)
    except agentic_verdict.UnknownActor as exc:
        raise HTTPException(status_code=404, detail="no agentic actor with that key in the window") from exc


@router.get(
    "/alerts/{alert_id}/verdict",
    summary="Is the source of this alert an AI agent? Inconclusive, with what to send, when the alert carries no actor",
)
async def get_agentic_alert_verdict(
    alert_id: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    try:
        return await agentic_verdict.for_alert(db, user.tenant_id, alert_id)
    except agentic_verdict.UnknownAlert as exc:
        raise HTTPException(status_code=404, detail="no such alert in this tenant") from exc


@router.get(
    "/briefing",
    summary="Executive briefing on AI attack agents: attacked, stopped and how fast, what is exposed, our own AI, decisions",
)
async def get_agentic_briefing(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> dict[str, Any]:
    return await agentic_briefing.build(db, user.tenant_id, days=days)


@router.get(
    "/maturity",
    summary="Readiness against AI attack agents: seven measured dimensions, each with its evidence and next step",
)
async def get_agentic_maturity(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return await agentic_maturity.assess(db, user.tenant_id)


class LabAnswers(BaseModel):
    verdict: str = Field(max_length=40)
    scenario: str = Field(max_length=60)
    action: str = Field(max_length=40)
    evidence: list[str] = Field(default_factory=list, max_length=20)


@router.get("/lab", summary="AI attack agent training drills (synthetic, labelled as such) and your attempts")
async def get_agentic_lab(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return {
        "synthetic": True,
        "drills": agentic_lab.catalogue(),
        "attempts": await agentic_lab.my_attempts(db, user.tenant_id, user.user_id),
    }


@router.get("/lab/{drill_id}", summary="One drill: the briefing, the evidence and the questions, without the answer")
async def get_agentic_lab_drill(
    drill_id: str,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    try:
        return agentic_lab.drill(drill_id)
    except agentic_lab.UnknownDrill as exc:
        raise HTTPException(status_code=404, detail="no such drill") from exc


@router.post(
    "/lab/{drill_id}/attempts",
    status_code=status.HTTP_201_CREATED,
    summary="Answer a drill and see the score, the answer key and why",
)
async def post_agentic_lab_attempt(
    drill_id: str,
    body: LabAnswers,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    try:
        result = await agentic_lab.attempt(db, user.tenant_id, user.user_id, drill_id, body.model_dump())
    except agentic_lab.UnknownDrill as exc:
        raise HTTPException(status_code=404, detail="no such drill") from exc
    await db.commit()
    return result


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
    block_expires_minutes: int | None = Field(
        default=None, ge=5, le=43200, description="How long a containment block stands before it is released; empty means until removed."
    )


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
            block_expires_minutes=body.block_expires_minutes,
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
        changes={
            k: policy[k]
            for k in (
                "mode",
                "actions",
                "require_approval",
                "approval_minutes",
                "escalate_after_minutes",
                "block_expires_minutes",
                "version",
            )
        },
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


@router.get("/containment/tempo", summary="Each live containment run beside the attacker's pace: ahead, behind, or not measured")
async def get_containment_tempo(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    return await agentic_containment.tempo(db, user.tenant_id, days=days)


# ── Edge rules: fingerprint blocks and virtual patches ──────────────────────


class EdgeRuleIn(BaseModel):
    kind: Literal["fingerprint", "virtual_patch"]
    reason: str = Field(..., min_length=1, max_length=500)
    fingerprint: str | None = Field(default=None, max_length=64, description="JA4 or JA3, for kind=fingerprint.")
    host: str | None = Field(default=None, max_length=253, description="The host to patch, for kind=virtual_patch.")
    path: str | None = Field(default=None, max_length=256, description="The path prefix to close, for kind=virtual_patch.")
    methods: list[str] | None = Field(default=None, max_length=7, description="Only these methods; all when empty.")
    expires_minutes: int | None = Field(default=None, ge=5, le=43200, description="Remove the rule after this long.")


@router.get("/edge-rules", summary="Fingerprint blocks and virtual patches placed at the edge, and where each stands")
async def get_edge_rules(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return {"rules": await agentic_edge_rules.list_rules(db, user.tenant_id)}


@router.post(
    "/edge-rules",
    status_code=status.HTTP_201_CREATED,
    summary="Block a client fingerprint or close a path at the edge, through governed dispatch",
)
async def post_edge_rule(
    body: EdgeRuleIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("actions:execute"))],
) -> dict[str, Any]:
    try:
        rule = await agentic_edge_rules.place(
            db,
            user.tenant_id,
            kind=body.kind,
            reason=body.reason,
            fingerprint=body.fingerprint,
            host=body.host,
            path=body.path,
            methods=body.methods,
            expires_minutes=body.expires_minutes,
            requested_by=f"user:{user.email}",
            created_by=user.user_id,
        )
    except agentic_edge_rules.EdgeRuleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        # Two constants, not an interpolation of the request: the audit trail's
        # action names are a closed vocabulary.
        action="agentic:edge_rule_fingerprint" if body.kind == "fingerprint" else "agentic:edge_rule_virtual_patch",
        resource="agentic_edge_rule",
        resource_id=rule["id"],
        changes={"target": rule["target"], "state": rule["state"], "expires_at": rule["expires_at"], "reason": body.reason},
    )
    await db.commit()
    return rule


@router.delete("/edge-rules/{rule_id}", summary="Remove an edge rule by the handle the vendor returned for it")
async def delete_edge_rule(
    rule_id: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("actions:execute"))],
) -> dict[str, Any]:
    state = await agentic_edge_rules.remove(db, user.tenant_id, rule_id, requested_by=f"user:{user.email}")
    if state is None:
        raise HTTPException(status_code=404, detail="No removable edge rule with that id in this tenant.")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:edge_rule_removed",
        resource="agentic_edge_rule",
        resource_id=rule_id,
        changes={"state": state},
    )
    await db.commit()
    return {"id": rule_id, "state": state}


# ── Exposed secrets ──────────────────────────────────────────────────────────


class ContainSecretIn(BaseModel):
    secret_type: str = Field(..., max_length=100)
    target: str = Field(..., min_length=1, max_length=400, description="The key's id, or for GitHub the token itself.")
    params: dict[str, str] = Field(default_factory=dict, max_length=4, description="e.g. user_name for AWS, project_id for OpenAI.")
    reason: str = Field(..., min_length=1, max_length=500)


@router.get(
    "/exposure",
    summary="Internet-facing assets ranked by what an AI attack agent gets from reaching them, with every point's reason",
)
async def get_agentic_exposure(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict[str, Any]:
    return await agentic_exposure.score(db, user.tenant_id, limit=limit)


@router.get("/attacker-view", summary="The latest attacker's-eye snapshot: what an AI agent would find, and what changed")
async def get_attacker_view(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return await attacker_view.latest(db, user.tenant_id)


class AttackerViewSettingsIn(BaseModel):
    enabled: bool
    interval_hours: int = Field(24, ge=1, le=168)
    run_sweep: bool = Field(True, description="Re-run the missing-login sweep first, when the deployment allows probing.")


@router.put("/attacker-view/settings", summary="Turn the scheduled attacker's-eye view on or off, and how often it runs")
async def put_attacker_view_settings(
    body: AttackerViewSettingsIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        result = await attacker_view.set_settings(
            db,
            user.tenant_id,
            enabled=body.enabled,
            interval_hours=body.interval_hours,
            run_sweep=body.run_sweep,
            updated_by=user.user_id,
        )
    except attacker_view.SettingsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:attacker_view_settings",
        resource="attacker_view_settings",
        resource_id=None,
        changes={k: result[k] for k in ("enabled", "interval_hours", "run_sweep")},
    )
    await db.commit()
    return result


@router.post("/attacker-view/run", summary="Take an attacker's-eye snapshot now and raise an alert for each new item")
async def post_attacker_view_run(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    result = await attacker_view.run(db, user.tenant_id)
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:attacker_view_run",
        resource="attacker_view_snapshots",
        resource_id=result["snapshot_id"],
        changes={k: result[k] for k in ("items", "new", "gone", "baseline")},
    )
    await db.commit()
    return result


@router.get("/auth-sweep", summary="What the missing-authentication sweep last saw on each exposed service")
async def get_auth_sweep(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return {
        "enabled": bool(settings.AISOC_EASM_ACTIVE_SCAN_ENABLED),
        "probed_services": sorted({p.service for p in auth_sweep.PROBES.values()}),
        "findings": await auth_sweep.findings(db, user.tenant_id),
    }


@router.post(
    "/auth-sweep",
    summary="Ask each exposed service that has no login by default one read-only question without a credential",
)
async def post_auth_sweep(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        result = await auth_sweep.sweep(db, user.tenant_id)
    except auth_sweep.SweepDisabled as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:auth_sweep",
        resource="auth_sweep_findings",
        resource_id=None,
        changes={"checked": result["checked"], "by_state": result["by_state"]},
    )
    await db.commit()
    return result


@router.get(
    "/shadow-apis",
    summary="API endpoints the lake saw traffic on, which of them nobody declared, and which an AI agent asked for",
)
async def get_shadow_apis(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=30)] = 7,
) -> dict[str, Any]:
    return await shadow_apis.discover(db, user.tenant_id, days=days)


@router.get("/api-inventory", summary="The API endpoints this tenant says it serves")
async def get_api_inventory(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    return {"endpoints": await shadow_apis.inventory(db, user.tenant_id)}


class ApiInventoryIn(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    path_template: str = Field(..., min_length=1, max_length=600, description="e.g. /api/v2/orders/{id}")
    note: str | None = Field(None, max_length=500)


class OpenApiImportIn(BaseModel):
    spec: dict[str, Any] = Field(..., description="An OpenAPI 3 or Swagger 2 document, as JSON.")
    host: str | None = Field(None, max_length=253, description="The host it is served on, when the document names none.")


@router.post("/api-inventory", summary="Declare one endpoint this tenant serves")
async def post_api_inventory(
    body: ApiInventoryIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        result = await shadow_apis.declare(
            db, user.tenant_id, host=body.host, path_template=body.path_template, note=body.note, created_by=user.user_id
        )
    except shadow_apis.InventoryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:api_inventory_declare",
        resource="api_inventory",
        resource_id=result["id"],
        changes={"host": result["host"], "path_template": result["path_template"], "added": result["added"]},
    )
    await db.commit()
    return result


@router.post("/api-inventory/openapi", summary="Import every path of an OpenAPI document into the inventory")
async def post_api_inventory_openapi(
    body: OpenApiImportIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    try:
        result = await shadow_apis.import_openapi(db, user.tenant_id, body.spec, host=body.host, created_by=user.user_id)
    except shadow_apis.InventoryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:api_inventory_import",
        resource="api_inventory",
        resource_id=None,
        changes=result,
    )
    await db.commit()
    return result


@router.delete("/api-inventory/{entry_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove one endpoint from the inventory")
async def delete_api_inventory(
    entry_id: uuid.UUID,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> None:
    if not await shadow_apis.forget(db, user.tenant_id, entry_id):
        raise HTTPException(status_code=404, detail="no such inventory entry")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:api_inventory_remove",
        resource="api_inventory",
        resource_id=str(entry_id),
        changes={},
    )
    await db.commit()


@router.get(
    "/exposed-secrets",
    summary="Open secret-scanning alerts, which an AI agent can reach, and what takes each one away",
)
async def get_exposed_secrets(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    org: Annotated[str, Query(min_length=1, max_length=100, description="The GitHub organisation to read.")],
) -> dict[str, Any]:
    try:
        return await exposed_secrets.hunt(db, user.tenant_id, org=org)
    except exposed_secrets.ExposedSecretsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/exposed-secrets/contain", summary="Take one exposed credential away through governed dispatch")
async def post_contain_secret(
    body: ContainSecretIn,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("actions:execute"))],
) -> dict[str, Any]:
    try:
        result = await exposed_secrets.contain(
            db,
            user.tenant_id,
            secret_type=body.secret_type,
            target=body.target,
            params=body.params,
            reason=body.reason,
            requested_by=f"user:{user.email}",
        )
    except exposed_secrets.ExposedSecretsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # The target is a key id, or for GitHub the token itself, so the audit
    # records only its last four characters.
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:exposed_secret_contained",
        resource="exposed_secret",
        resource_id=body.secret_type,
        changes={"target_suffix": body.target.strip()[-4:], "status": result["status"], "reason": body.reason},
    )
    await db.commit()
    return result
