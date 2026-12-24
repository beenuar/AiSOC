"""Per-agent tool allow-lists for the MCP gateway.

The gateway (``aisoc-mcp-gateway`` in ``packages/aisoc-ai-sdk``) runs beside
an agent, between it and the MCP servers it uses. On start, and every minute
after, it reads its agent's row from ``GET .../policies/{agent_id}`` with an
API key holding ``ai_estate:read``. It hides tools the row does not allow from
``tools/list``, refuses calls to them, blocks instruction-shaped text in
arguments and results when ``blockInjection`` is on, and reports every call to
AiSOC as AI runtime telemetry. An agent with no row gets no tools.

Writes need ``ai_estate:write`` and are audited. The tenant is the caller's.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.models.mcp_gateway_policy import GATEWAY_MODES, McpGatewayPolicy
from app.services.audit import emit_audit

router = APIRouter(prefix="/ai-security/mcp-gateway", tags=["ai-estate"])

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
_MAX_SERVERS = 100
_MAX_TOOLS = 500
WILDCARD = "*"


class PolicyIn(BaseModel):
    mode: str = Field("enforce", description="enforce refuses what is not allowed; monitor reports it and forwards it.")
    allowedTools: dict[str, list[str]] = Field(
        default_factory=dict, description='MCP server name to the tool names this agent may call on it. ["*"] allows every tool.'
    )
    blockInjection: bool = Field(True, description="Refuse a call whose arguments or result carry instruction-shaped text.")

    @field_validator("mode")
    @classmethod
    def _mode(cls, value: str) -> str:
        if value not in GATEWAY_MODES:
            raise ValueError(f"mode must be one of {', '.join(GATEWAY_MODES)}")
        return value

    @field_validator("allowedTools")
    @classmethod
    def _tools(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        if len(value) > _MAX_SERVERS:
            raise ValueError(f"at most {_MAX_SERVERS} servers")
        out: dict[str, list[str]] = {}
        for server, tools in value.items():
            if not _NAME.match(server):
                raise ValueError(f"server name {server!r} is not a valid name")
            if len(tools) > _MAX_TOOLS:
                raise ValueError(f"at most {_MAX_TOOLS} tools for server {server!r}")
            names = sorted(set(tools))
            if WILDCARD in names and len(names) > 1:
                raise ValueError(f'server {server!r}: "*" already allows every tool; list it alone')
            for tool in names:
                if tool != WILDCARD and not _NAME.match(tool):
                    raise ValueError(f"tool name {tool!r} on server {server!r} is not a valid name")
            out[server] = names
        return out


class PolicyOut(BaseModel):
    agentId: str
    mode: str
    allowedTools: dict[str, list[str]]
    blockInjection: bool
    updatedAt: str


class PolicyList(BaseModel):
    items: list[PolicyOut]


def _out(row: McpGatewayPolicy) -> PolicyOut:
    return PolicyOut(
        agentId=row.agent_id,
        mode=row.mode,
        allowedTools={str(k): [str(t) for t in v] for k, v in (row.allowed_tools or {}).items()},
        blockInjection=row.block_injection,
        updatedAt=row.updated_at.isoformat(),
    )


def _agent(agent_id: str) -> str:
    if not _NAME.match(agent_id):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"agent id {agent_id!r} is not a valid name")
    return agent_id


@router.get("/policies", response_model=PolicyList)
async def list_policies(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("ai_estate:read"))],
) -> PolicyList:
    rows = (
        (
            await db.execute(
                select(McpGatewayPolicy).where(McpGatewayPolicy.tenant_id == current_user.tenant_id).order_by(McpGatewayPolicy.agent_id)
            )
        )
        .scalars()
        .all()
    )
    return PolicyList(items=[_out(r) for r in rows])


@router.get("/policies/{agent_id:path}", response_model=PolicyOut)
async def get_policy(
    agent_id: str,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("ai_estate:read"))],
) -> PolicyOut:
    """The policy the gateway enforces for one agent. 404 means no tools."""
    row = (
        await db.execute(
            select(McpGatewayPolicy).where(
                McpGatewayPolicy.tenant_id == current_user.tenant_id, McpGatewayPolicy.agent_id == _agent(agent_id)
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"no gateway policy for agent {agent_id!r}; the gateway allows it no tools",
        )
    return _out(row)


@router.put("/policies/{agent_id:path}", response_model=PolicyOut)
async def put_policy(
    agent_id: str,
    body: PolicyIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("ai_estate:write"))],
) -> PolicyOut:
    now = datetime.now(UTC)
    values = {
        "tenant_id": current_user.tenant_id,
        "agent_id": _agent(agent_id),
        "mode": body.mode,
        "allowed_tools": body.allowedTools,
        "block_injection": body.blockInjection,
        "updated_by": current_user.user_id,
        "updated_at": now,
    }
    stmt = (
        insert(McpGatewayPolicy)
        .values(**values)
        .on_conflict_do_update(
            constraint="aisoc_mcp_gateway_policies_agent",
            set_={k: values[k] for k in ("mode", "allowed_tools", "block_injection", "updated_by", "updated_at")},
        )
        .returning(McpGatewayPolicy)
    )
    row = (await db.execute(stmt)).scalar_one()
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="mcp_gateway.policy.put",
        resource="mcp_gateway_policy",
        resource_id=agent_id,
        changes={"mode": body.mode, "allowed_tools": body.allowedTools, "block_injection": body.blockInjection},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return _out(row)


@router.delete("/policies/{agent_id:path}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(
    agent_id: str,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("ai_estate:write"))],
) -> None:
    """Remove an agent's policy. The gateway then allows it no tools."""
    result = await db.execute(
        delete(McpGatewayPolicy)
        .where(McpGatewayPolicy.tenant_id == current_user.tenant_id, McpGatewayPolicy.agent_id == _agent(agent_id))
        .returning(McpGatewayPolicy.id)
    )
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"no gateway policy for agent {agent_id!r}")
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="mcp_gateway.policy.delete",
        resource="mcp_gateway_policy",
        resource_id=agent_id,
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
