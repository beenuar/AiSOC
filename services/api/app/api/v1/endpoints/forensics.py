"""Forensic collection on a case: plan it, request it, read what it found.

The collection itself is ``capture_forensics``, an analyst-approved verb, so
nothing here runs it. A request creates an approval carrying the host, the
case's ATT&CK tactics and any artifacts the analyst named; the approver sees
the planned artifacts on the approval; deciding it runs the verb with the
tenant's Velociraptor integration (``approvals._dispatch_decision``).

Reading the results is a read: it asks the actions service to reconcile the
running action (the probe reads the flow state) and runs
``get_forensic_collection`` for a bounded page of each artifact's rows. The
last read is kept on the approval row so the case shows what was found
without asking Velociraptor again on every page load.

The artifact allow-list and the planner are the actions service's own,
vendored (``_vendor/action_contracts/velociraptor_artifacts.py``), so the
artifacts refused here are exactly the ones the executor would refuse.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app._vendor.action_contracts.velociraptor_artifacts import catalogue, normalise_os, plan_collection, refused_artifacts
from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.models.case import Case
from app.models.responder import AgentApproval
from app.services import actions_client
from app.services.action_credentials import CredentialsUnavailable, resolve_action_credentials
from app.services.audit import emit_audit

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["forensics"])

_VERB = "capture_forensics"
_READ_VERB = "get_forensic_collection"
_VENDOR = "velociraptor"


class ForensicCollectionRequest(BaseModel):
    model_config = {"extra": "forbid"}

    hostname: str = Field(min_length=1, max_length=255)
    os: str = Field(default="", max_length=20)
    artifacts: list[str] = Field(default_factory=list, max_length=40)
    reason: str = Field(default="", max_length=2000)


async def _case(db: Any, user: AuthUser, case_id: uuid.UUID) -> Case:
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == user.tenant_id))).scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return case


def _stages(case: Case) -> list[str]:
    return [str(t) for t in (case.mitre_tactics or []) if t]


def _view(row: AgentApproval) -> dict[str, Any]:
    action = row.action or {}
    dispatch = action.get("dispatch") or {}
    return {
        "id": str(row.id),
        "hostname": action.get("target"),
        "status": row.status,
        "requested_at": row.created_at.isoformat() if row.created_at else None,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
        "plan": action.get("plan") or [],
        "stages": (action.get("parameters") or {}).get("stages") or [],
        "dispatch_state": dispatch.get("state"),
        "action_id": dispatch.get("action_id"),
        "action_status": dispatch.get("action_status"),
        "vendor_id": dispatch.get("vendor_id"),
        "results": action.get("results"),
    }


@router.get("/forensics/artifacts", summary="Artifacts a forensic collection may schedule")
async def list_forensic_artifacts(
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    return {"vendor": _VENDOR, "artifacts": catalogue()}


@router.get("/cases/{case_id}/forensics/plan", summary="What a collection on this case would gather")
async def plan_forensic_collection(
    case_id: uuid.UUID,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    os: Annotated[str, Query(max_length=20)] = "",
) -> dict[str, Any]:
    case = await _case(db, user, case_id)
    stages = _stages(case)
    return {
        "case_id": str(case.id),
        "stages": stages,
        "os": normalise_os(os) or None,
        "plan": plan_collection(stages, os),
        "note": ""
        if normalise_os(os)
        else "No OS given: only OS-independent artifacts are planned. The collection plans with the OS the Velociraptor client reports.",
    }


@router.get("/cases/{case_id}/forensics/collections", summary="Forensic collections requested on this case")
async def list_forensic_collections(
    case_id: uuid.UUID,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
) -> dict[str, Any]:
    case = await _case(db, user, case_id)
    rows = (
        (
            await db.execute(
                select(AgentApproval)
                .where(AgentApproval.tenant_id == user.tenant_id, AgentApproval.case_id == str(case.id))
                .order_by(AgentApproval.created_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    return {"collections": [_view(r) for r in rows if (r.action or {}).get("action_type") == _VERB]}


@router.post(
    "/cases/{case_id}/forensics/collections",
    status_code=status.HTTP_201_CREATED,
    summary="Request a forensic collection; it runs once another analyst approves it",
)
async def request_forensic_collection(
    case_id: uuid.UUID,
    body: ForensicCollectionRequest,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
    db: TenantDBSession,
) -> dict[str, Any]:
    case = await _case(db, user, case_id)
    refused = refused_artifacts(body.artifacts)
    if refused:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"not on the forensic collection allow-list: {', '.join(refused)}",
        )
    stages = _stages(case)
    parameters: dict[str, Any] = {"stages": stages}
    if body.artifacts:
        parameters["artifacts"] = list(body.artifacts)
        plan = [{"artifact": a, "reason": "Named by the requester."} for a in body.artifacts]
    else:
        plan = plan_collection(stages, body.os)
    if body.os:
        parameters["os"] = normalise_os(body.os)

    # Imported here: approvals imports this module's neighbours, and the
    # requester stamp is the approvals module's own rule.
    from app.api.v1.endpoints.approvals import _REQUESTER_KEY, _requester_principal

    row = AgentApproval(
        tenant_id=user.tenant_id,
        case_id=str(case.id),
        requested_by=(getattr(user, "email", None) or "analyst")[:120],
        title=f"Collect forensic evidence from {body.hostname}"[:200],
        summary=(body.reason or f"Forensic collection for case {case.case_number}: {case.title}")[:2000],
        risk_level="low",
        action={
            "action_type": _VERB,
            "target": body.hostname,
            "vendor_id": _VENDOR,
            "parameters": parameters,
            "plan": plan,
            _REQUESTER_KEY: _requester_principal(user),
        },
        status="pending",
    )
    db.add(row)
    await db.flush()
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=getattr(user, "email", None),
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="forensics.collection_requested",
        resource="case",
        resource_id=str(case.id),
        changes={"approval_id": str(row.id), "hostname": body.hostname, "artifacts": [p["artifact"] for p in plan]},
    )
    await db.commit()
    await db.refresh(row)
    return _view(row)


@router.get("/forensics/collections/{approval_id}", summary="State and results of a forensic collection")
async def read_forensic_collection(
    approval_id: uuid.UUID,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: TenantDBSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
) -> dict[str, Any]:
    row = (
        await db.execute(select(AgentApproval).where(AgentApproval.id == approval_id, AgentApproval.tenant_id == user.tenant_id))
    ).scalar_one_or_none()
    if row is None or (row.action or {}).get("action_type") != _VERB:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forensic collection not found")
    view = _view(row)
    action_id = view["action_id"]
    if row.status != "approved" or not action_id:
        return view

    record = await actions_client.get_action(action_id=action_id, tenant_id=str(user.tenant_id))
    output = record.get("output") or {}
    ids = {k: output[k] for k in ("velociraptor_client_id", "velociraptor_flow_id") if output.get(k)}
    if output.get("vendor") != _VENDOR or len(ids) != 2:
        # A Defender package, a simulation, or a collection that never
        # started: nothing to read from Velociraptor, and the record says why.
        view["action_status"] = record.get("status")
        view["error"] = record.get("error") or ("" if output.get("executed") else output.get("note") or "nothing was collected")
        return view

    try:
        credentials = await resolve_action_credentials(db, tenant_id=user.tenant_id, capability=_READ_VERB, pinned_vendor=_VENDOR)
    except CredentialsUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="this tenant has no enabled Velociraptor integration to read the collection with"
        )

    status_now = str(record.get("status") or "")
    if status_now in ("running", "reconciliation_required"):
        record = await actions_client.reconcile_action(
            action_id=action_id, tenant_id=str(user.tenant_id), parameters=ids, credentials=credentials
        )
        status_now = str(record.get("status") or status_now)

    try:
        body = await actions_client.dispatch_live_action(
            capability=_READ_VERB,
            vendor_id=credentials["vendor_id"],
            target=ids["velociraptor_flow_id"],
            tenant_id=str(user.tenant_id),
            params={**ids, "limit": limit},
            auth_config=credentials["auth_config"],
            dry_run=False,
            requested_by=f"forensics:{user.user_id}",
        )
    except actions_client.ActionsServiceError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=exc.upstream_detail or str(exc)) from exc
    raw_result = body.get("result")
    result: dict[str, Any] = raw_result if isinstance(raw_result, dict) else {}
    succeeded = result.get("status") == "succeeded"
    raw_details = result.get("details")
    details: dict[str, Any] = raw_details if succeeded and isinstance(raw_details, dict) else {}
    snapshot: dict[str, Any] = {
        "read_at": datetime.now(UTC).isoformat(),
        "action_status": status_now,
        "read_status": str(result.get("status") or "unknown"),
        "summary": str(result.get("summary") or ""),
        # Only the executor's own projection of the collection; it carries
        # no credential, and a failed read keeps the previous page off the
        # row rather than pretending it is current.
        "collection": details,
        "error": "" if succeeded else str(result.get("error") or result.get("summary") or "the read did not succeed"),
    }
    row.action = {**(row.action or {}), "results": snapshot}
    await db.commit()
    view = _view(row)
    view["action_status"] = status_now
    return view
