"""`GET /detection/coverage/ai-threats`: MITRE ATLAS and OWASP LLM Top 10 coverage.

The same answer for every tenant: it describes the rules AiSOC ships and
loads, not what a tenant has connected. Needs `rules:read`, like the
detection rule routes and the MCP tools that read them.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query

from app.api.v1.deps import AuthUser, require_permission
from app.services.ai_threat_coverage import coverage

router = APIRouter(prefix="/detection/coverage", tags=["detection"])


@router.get("/ai-threats", summary="MITRE ATLAS and OWASP Top 10 for LLM Applications coverage")
async def get_ai_threat_coverage(
    _user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    framework: Annotated[Literal["atlas", "owasp_llm"] | None, Query(description="One framework; both when omitted.")] = None,
    status: Annotated[Literal["covered", "indirect", "gap"] | None, Query(description="Only items with this status.")] = None,
) -> dict[str, Any]:
    return coverage(framework, status=status)
