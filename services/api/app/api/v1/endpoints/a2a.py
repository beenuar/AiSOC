"""A2A, both ways. The protocol shapes are in :mod:`app.services.a2a`.

Inbound
-------
``GET /.well-known/agent-card.json`` (public, like every Agent Card) and
``POST /api/v1/a2a``, the 1.0 JSON-RPC binding: ``SendMessage``, ``GetTask``,
``CancelTask``. The caller authenticates as for any API route, and each skill
checks the permission the matching console action needs, so an API key scoped
to ``alerts:read`` can ask for a verdict and cannot start an investigation.

Outbound
--------
``/api/v1/a2a/remote-agents`` registers another agent from its card URL
(``settings:write``), and ``.../delegations`` sends it a message on behalf of a
case (``cases:write``) and polls the task it returned (``cases:read``). The
credential presented to the remote agent is stored encrypted and never
returned. Every write is audited.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.v1.deps import CurrentUser, get_current_user, require_permission
from app.core.config import console_base_url, settings
from app.db.rls import TenantDBSession
from app.models.a2a import A2aDelegation, A2aRemoteAgent
from app.models.alert import Alert
from app.models.investigation import InvestigationEvent, InvestigationRun
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services import a2a
from app.services.audit import emit_audit

router = APIRouter(prefix="/a2a", tags=["a2a"])
well_known_router = APIRouter(tags=["a2a"])

_REPORT_KINDS = ("report", "reporter")


# ── inbound ───────────────────────────────────────────────────────────────


@well_known_router.get("/.well-known/agent-card.json", include_in_schema=True, summary="AiSOC's A2A Agent Card")
async def agent_card() -> dict[str, Any]:
    """Public by design: a card says what the agent can do and how to authenticate, nothing more."""
    return a2a.agent_card(base_url=console_base_url(), version=settings.APP_VERSION)


def _rpc_error(msg_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})


def _rpc_result(msg_id: Any, result: Any) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": msg_id, "result": result})


async def _report(db: TenantDBSession, tenant_id: uuid.UUID, run_id: uuid.UUID) -> str | None:
    row = (
        await db.execute(
            select(InvestigationEvent.summary)
            .where(
                InvestigationEvent.tenant_id == tenant_id,
                InvestigationEvent.run_id == run_id,
                InvestigationEvent.kind.in_(_REPORT_KINDS),
            )
            .order_by(InvestigationEvent.seq.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return row or None


async def _task(db: TenantDBSession, user: CurrentUser, task_id: Any) -> dict[str, Any] | None:
    try:
        run_id = uuid.UUID(str(task_id))
    except (TypeError, ValueError):
        return None
    run = (
        await db.execute(select(InvestigationRun).where(InvestigationRun.id == run_id, InvestigationRun.tenant_id == user.tenant_id))
    ).scalar_one_or_none()
    if run is None:
        return None
    return a2a.task_from_run(
        run_id=str(run.id),
        case_id=str(run.case_id),
        status=run.status,
        error=run.error,
        report=await _report(db, user.tenant_id, run.id) if run.status == "completed" else None,
        timestamp=run.completed_at or run.started_at,
    )


async def _verdict(db: TenantDBSession, user: CurrentUser, req: a2a.InboundRequest) -> dict[str, Any]:
    user.require_permission("alerts:read")
    if not req.target_id:
        return {"message": a2a.agent_message("Send the alert id: which alert's verdict do you want?", context_id=req.context_id)}
    try:
        alert_id = uuid.UUID(req.target_id)
    except ValueError:
        return {"message": a2a.agent_message(f"{req.target_id!r} is not an alert id.", context_id=req.context_id)}
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == user.tenant_id))).scalar_one_or_none()
    if alert is None:
        return {"message": a2a.agent_message(f"No alert {alert_id} in this tenant.", context_id=req.context_id)}
    triaged = bool(alert.ai_summary)
    data = {
        "alertId": str(alert.id),
        "title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "triaged": triaged,
        "summary": alert.ai_summary,
        "confidence": alert.confidence,
        "confidenceLabel": alert.confidence_label,
        "recommendedActions": list(alert.ai_recommendations or []),
        "disposition": alert.disposition,
    }
    text = (
        f"Triage verdict for '{alert.title}': {alert.ai_summary}"
        if triaged
        else f"Nothing has triaged alert '{alert.title}' yet. An absent verdict is not a benign one."
    )
    return {"message": a2a.agent_message(text, data=data, context_id=req.context_id)}


async def _investigate(db: TenantDBSession, user: CurrentUser, req: a2a.InboundRequest) -> dict[str, Any]:
    user.require_permission("cases:write")
    if not req.target_id:
        return {"message": a2a.agent_message("Send the case id: which case should AiSOC investigate?", context_id=req.context_id)}
    # The same launch the console makes: the evidence is assembled from the
    # case's own alerts server-side, and the caller's text is kept as a note.
    from app.api.v1.endpoints.cases import InvestigateRequest, case_investigate

    launch = await case_investigate(req.target_id, InvestigateRequest(alert_summary=req.text[:2000]), db, user)
    run_id = str(launch.get("run_id") or "")
    try:
        uuid.UUID(run_id)
    except ValueError:
        return {"message": a2a.agent_message("The investigation could not be started: no run was created.", context_id=req.context_id)}
    task = a2a.task_from_run(
        run_id=run_id, case_id=str(launch.get("case_id") or req.target_id), status="running", error=None, report=None, timestamp=None
    )
    task["status"]["state"] = "TASK_STATE_SUBMITTED"
    return {"task": task}


@router.post("", summary="A2A JSON-RPC endpoint (protocol 1.0)")
async def a2a_rpc(
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(get_current_user)],
) -> JSONResponse:
    try:
        body = json.loads(await request.body())
    except ValueError:
        return _rpc_error(None, a2a.PARSE_ERROR, "parse error")
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
        return _rpc_error(body.get("id") if isinstance(body, dict) else None, a2a.INVALID_REQUEST, "not a JSON-RPC 2.0 request")
    msg_id, method, params = body.get("id"), body["method"], body.get("params") or {}

    try:
        if method == "SendMessage":
            req = a2a.parse_send_params(params)
            result = await (_investigate if req.skill == a2a.SKILL_INVESTIGATE else _verdict)(db, current_user, req)
            await emit_audit(
                db=db,
                tenant_id=current_user.tenant_id,
                actor_id=current_user.user_id,
                actor_email=current_user.email,
                action="a2a.message.received",
                resource="a2a_skill",
                resource_id=req.skill,
                changes={"target_id": req.target_id, "task_id": result.get("task", {}).get("id")},
                request=request,
                api_key_prefix=current_user.api_key_prefix,
            )
            await db.commit()
            return _rpc_result(msg_id, result)
        if method in ("GetTask", "CancelTask"):
            current_user.require_permission("cases:read")
            task_id = params.get("id") if isinstance(params, dict) else None
            task = await _task(db, current_user, task_id)
            if task is None:
                return _rpc_error(msg_id, a2a.TASK_NOT_FOUND, f"no task {task_id!r}")
            if method == "CancelTask":
                # An investigation run has no cancel path today; saying so is
                # the honest answer, and the spec's code for it.
                return _rpc_error(msg_id, a2a.TASK_NOT_CANCELABLE, "an AiSOC investigation cannot be canceled once started")
            return _rpc_result(msg_id, task)
        if method in ("SendStreamingMessage", "SubscribeToTask", "ListTasks", "GetExtendedAgentCard") or "PushNotification" in method:
            return _rpc_error(msg_id, a2a.UNSUPPORTED_OPERATION, f"{method} is not supported by this agent")
        return _rpc_error(msg_id, a2a.METHOD_NOT_FOUND, f"unknown method {method!r}")
    except a2a.A2aRequestError as exc:
        return _rpc_error(msg_id, exc.code, exc.message)


# ── outbound ──────────────────────────────────────────────────────────────


class RemoteAgentIn(BaseModel):
    cardUrl: str = Field(..., min_length=8, max_length=2000, description="URL of the agent's Agent Card.")
    name: str | None = Field(None, max_length=200, description="Defaults to the name on the card.")
    token: str | None = Field(
        None, max_length=4000, description="Bearer token AiSOC presents to the agent. Stored encrypted, never returned."
    )


class RemoteAgentOut(BaseModel):
    id: str
    name: str
    cardUrl: str
    endpointUrl: str
    protocolVersion: str
    hasToken: bool
    skills: list[dict[str, Any]]
    createdAt: str


class DelegationIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000)
    caseId: uuid.UUID | None = None
    contextId: str | None = Field(None, max_length=500, description="Continue an earlier exchange with this agent.")


class A2aDelegationOut(BaseModel):
    id: str
    remoteAgentId: str
    caseId: str | None
    requestText: str
    remoteTaskId: str | None
    contextId: str | None
    state: str
    responseText: str
    error: str | None
    createdAt: str
    updatedAt: str


def _agent_out(row: A2aRemoteAgent) -> RemoteAgentOut:
    skills = [
        {"id": s.get("id"), "name": s.get("name"), "description": s.get("description")}
        for s in (row.card or {}).get("skills") or []
        if isinstance(s, dict)
    ]
    return RemoteAgentOut(
        id=str(row.id),
        name=row.name,
        cardUrl=row.card_url,
        endpointUrl=row.endpoint_url,
        protocolVersion=row.protocol_version,
        hasToken=bool(row.auth_ciphertext),
        skills=skills,
        createdAt=row.created_at.isoformat(),
    )


def _delegation_out(row: A2aDelegation) -> A2aDelegationOut:
    return A2aDelegationOut(
        id=str(row.id),
        remoteAgentId=str(row.remote_agent_id),
        caseId=str(row.case_id) if row.case_id else None,
        requestText=row.request_text,
        remoteTaskId=row.remote_task_id,
        contextId=row.context_id,
        state=row.state,
        responseText=str((row.response or {}).get("text") or ""),
        error=row.error,
        createdAt=row.created_at.isoformat(),
        updatedAt=row.updated_at.isoformat(),
    )


async def _remote(db: TenantDBSession, user: CurrentUser, agent_id: uuid.UUID) -> A2aRemoteAgent:
    row = (
        await db.execute(select(A2aRemoteAgent).where(A2aRemoteAgent.id == agent_id, A2aRemoteAgent.tenant_id == user.tenant_id))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such remote agent")
    return row


def _token(row: A2aRemoteAgent) -> str | None:
    if not row.auth_ciphertext:
        return None
    try:
        return get_vault().decrypt(row.auth_ciphertext)
    except CredentialVaultError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=f"the stored credential for {row.name} cannot be read: {exc}"
        ) from exc


@router.get("/remote-agents", response_model=list[RemoteAgentOut])
async def list_remote_agents(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))]
) -> list[RemoteAgentOut]:
    rows = (
        (await db.execute(select(A2aRemoteAgent).where(A2aRemoteAgent.tenant_id == current_user.tenant_id).order_by(A2aRemoteAgent.name)))
        .scalars()
        .all()
    )
    return [_agent_out(r) for r in rows]


@router.post("/remote-agents", response_model=RemoteAgentOut, status_code=status.HTTP_201_CREATED)
async def register_remote_agent(
    body: RemoteAgentIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> RemoteAgentOut:
    try:
        card = await a2a.fetch_card(body.cardUrl)
    except a2a.A2aClientError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    existing = (
        await db.execute(
            select(A2aRemoteAgent).where(A2aRemoteAgent.tenant_id == current_user.tenant_id, A2aRemoteAgent.card_url == body.cardUrl)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"{body.cardUrl} is already registered as {existing.name}")
    try:
        ciphertext = get_vault().encrypt(body.token) if body.token else None
    except CredentialVaultError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"the credential cannot be stored: {exc}") from exc
    row = A2aRemoteAgent(
        tenant_id=current_user.tenant_id,
        name=(body.name or card.name)[:200],
        card_url=body.cardUrl,
        endpoint_url=card.endpoint_url,
        protocol_version=card.protocol_version,
        card=card.card,
        auth_ciphertext=ciphertext,
        created_by=current_user.user_id,
    )
    db.add(row)
    await db.flush()
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="a2a.remote_agent.register",
        resource="a2a_remote_agent",
        resource_id=str(row.id),
        changes={
            "card_url": body.cardUrl,
            "endpoint_url": card.endpoint_url,
            "protocol_version": card.protocol_version,
            "has_token": bool(body.token),
        },
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return _agent_out(row)


@router.delete("/remote-agents/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_remote_agent(
    agent_id: uuid.UUID,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> None:
    row = await _remote(db, current_user, agent_id)
    await db.delete(row)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="a2a.remote_agent.delete",
        resource="a2a_remote_agent",
        resource_id=str(agent_id),
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()


def _apply(row: A2aDelegation, outcome: a2a.Outcome) -> None:
    row.state = outcome.state
    row.remote_task_id = outcome.task_id or row.remote_task_id
    row.context_id = outcome.context_id or row.context_id
    row.response = {"text": outcome.text[:20_000], "kind": outcome.kind}
    row.error = None
    row.updated_at = datetime.now(UTC)


@router.post("/remote-agents/{agent_id}/delegations", response_model=A2aDelegationOut, status_code=status.HTTP_201_CREATED)
async def delegate(
    agent_id: uuid.UUID,
    body: DelegationIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:write"))],
) -> A2aDelegationOut:
    remote = await _remote(db, current_user, agent_id)
    if body.caseId is not None:
        from sqlalchemy import text as sql

        found = (
            await db.execute(
                sql("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :t"), {"id": body.caseId, "t": current_user.tenant_id}
            )
        ).first()
        if found is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such case")
    row = A2aDelegation(
        tenant_id=current_user.tenant_id,
        remote_agent_id=remote.id,
        case_id=body.caseId,
        request_text=body.text,
        context_id=body.contextId,
        state="TASK_STATE_SUBMITTED",
        response={},
        created_by=current_user.user_id,
    )
    method, params = a2a.build_send(protocol_version=remote.protocol_version, text=body.text, context_id=body.contextId)
    try:
        outcome = a2a.read_result(
            await a2a.call(
                endpoint_url=remote.endpoint_url,
                protocol_version=remote.protocol_version,
                token=_token(remote),
                method=method,
                params=params,
            )
        )
        _apply(row, outcome)
    except a2a.A2aClientError as exc:
        # Recorded, not raised: a delegation that failed is still something
        # an analyst asked for, and the case should show that it failed.
        row.state = "TASK_STATE_FAILED"
        row.error = str(exc)[:2000]
    db.add(row)
    await db.flush()
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="a2a.delegation.send",
        resource="a2a_delegation",
        resource_id=str(row.id),
        changes={"remote_agent_id": str(remote.id), "case_id": str(body.caseId) if body.caseId else None, "state": row.state},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return _delegation_out(row)


@router.get("/delegations", response_model=list[A2aDelegationOut])
async def list_delegations(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))],
    case_id: uuid.UUID | None = None,
    limit: int = 50,
) -> list[A2aDelegationOut]:
    stmt = select(A2aDelegation).where(A2aDelegation.tenant_id == current_user.tenant_id)
    if case_id is not None:
        stmt = stmt.where(A2aDelegation.case_id == case_id)
    rows = (await db.execute(stmt.order_by(A2aDelegation.created_at.desc()).limit(max(1, min(limit, 200))))).scalars().all()
    return [_delegation_out(r) for r in rows]


@router.post("/delegations/{delegation_id}/refresh", response_model=A2aDelegationOut)
async def refresh_delegation(
    delegation_id: uuid.UUID,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:write"))],
) -> A2aDelegationOut:
    """Ask the remote agent where its task stands, and record the answer."""
    row = (
        await db.execute(select(A2aDelegation).where(A2aDelegation.id == delegation_id, A2aDelegation.tenant_id == current_user.tenant_id))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such delegation")
    if not row.remote_task_id or row.state in a2a.TERMINAL_STATES:
        return _delegation_out(row)
    remote = await _remote(db, current_user, row.remote_agent_id)
    try:
        outcome = a2a.read_result(
            await a2a.call(
                endpoint_url=remote.endpoint_url,
                protocol_version=remote.protocol_version,
                token=_token(remote),
                method=a2a.get_task_method(remote.protocol_version),
                params={"id": row.remote_task_id},
            )
        )
        _apply(row, outcome)
    except a2a.A2aClientError as exc:
        row.error = str(exc)[:2000]
        row.updated_at = datetime.now(UTC)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="a2a.delegation.refresh",
        resource="a2a_delegation",
        resource_id=str(row.id),
        changes={"state": row.state},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return _delegation_out(row)
