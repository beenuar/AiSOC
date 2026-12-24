"""AiSOC's own agents, as AiSOC's AI runtime rules see them.

The agents service reports every model call and tool call its agents make to
ingest as ``ai_runtime`` events under one fixed connector id
(``services/agents/app/core/self_observation.py``). From there they take the
path a customer's AI telemetry takes: fusion records each agent in the AI
asset inventory and runs the AI runtime rule pack over the calls, so a
credential that leaves in a prompt or a refused tool call becomes an alert
like any other.

This route gathers that back for one place in the console: the agents seen,
what they called, and the alerts raised on them. Nothing here is computed
from the agents service directly; an agent that has made no call yet is
absent, and the response says so rather than listing it as quiet.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.models.ai_asset import AiAsset
from app.models.alert import Alert
from app.services.alert_status import unresolved_filter

router = APIRouter(prefix="/ai-security/aisoc-agents", tags=["ai-estate"])

#: Must equal ``CONNECTOR_ID`` in services/agents/app/core/self_observation.py;
#: ``tests/test_aisoc_agents_observed_live.py`` reads both and compares them.
SELF_OBSERVATION_CONNECTOR_ID = uuid.uuid5(uuid.NAMESPACE_URL, "aisoc://agents/self-observation")
AGENT_PREFIX = "aisoc-agents/"


class ObservedAgent(BaseModel):
    agent: str
    externalId: str
    models: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    risk: int
    riskReasons: list[str] = Field(default_factory=list)
    firstSeen: str
    lastSeen: str
    observationCount: int


class ObservedAlert(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    ruleId: str | None
    ruleName: str | None
    createdAt: str | None


class RuleCount(BaseModel):
    ruleId: str | None
    ruleName: str | None
    open: int
    total: int


class AisocAgentsObserved(BaseModel):
    connectorId: str
    seen: bool = Field(description="False until the first event from AiSOC's own agents has been recorded for this tenant.")
    agents: list[ObservedAgent]
    rules: list[RuleCount]
    recentAlerts: list[ObservedAlert]


def _strings(value: object) -> list[str]:
    return sorted({str(v) for v in value}) if isinstance(value, list) else []


@router.get("", response_model=AisocAgentsObserved)
async def aisoc_agents_observed(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("ai_estate:read"))],
    limit: Annotated[int, Query(ge=1, le=100, description="Recent alerts to return.")] = 20,
) -> AisocAgentsObserved:
    """The agents AiSOC runs, watched by the AI runtime rules it ships."""
    tenant = current_user.tenant_id
    assets = (
        (
            await db.execute(
                select(AiAsset)
                .where(AiAsset.tenant_id == tenant, AiAsset.discovery_source == "ai_runtime", AiAsset.external_id.startswith(AGENT_PREFIX))
                .order_by(AiAsset.last_seen_at.desc())
            )
        )
        .scalars()
        .all()
    )
    agents = [
        ObservedAgent(
            agent=row.external_id.removeprefix(AGENT_PREFIX),
            externalId=row.external_id,
            models=_strings((row.attributes or {}).get("models")),
            tools=_strings((row.attributes or {}).get("tools")),
            risk=row.risk_score,
            riskReasons=[str(r) for r in (row.risk_reasons or [])],
            firstSeen=row.first_seen_at.isoformat(),
            lastSeen=row.last_seen_at.isoformat(),
            observationCount=row.observation_count,
        )
        for row in assets
    ]

    own = (Alert.tenant_id == tenant, Alert.connector_id == SELF_OBSERVATION_CONNECTOR_ID)
    grouped = await db.execute(
        select(
            Alert.rule_id,
            func.max(Alert.rule_name),
            func.count().filter(unresolved_filter(Alert.status)),
            func.count(),
        )
        .where(*own)
        .group_by(Alert.rule_id)
        .order_by(func.count().desc())
    )
    rules = [RuleCount(ruleId=r, ruleName=n, open=int(o), total=int(t)) for r, n, o, t in grouped.all()]
    recent = (await db.execute(select(Alert).where(*own).order_by(Alert.created_at.desc()).limit(limit))).scalars().all()

    return AisocAgentsObserved(
        connectorId=str(SELF_OBSERVATION_CONNECTOR_ID),
        seen=bool(agents or rules),
        agents=agents,
        rules=rules,
        recentAlerts=[
            ObservedAlert(
                id=str(a.id),
                title=a.title,
                severity=a.severity,
                status=a.status,
                ruleId=a.rule_id,
                ruleName=a.rule_name,
                createdAt=a.created_at.isoformat() if a.created_at else None,
            )
            for a in recent
        ],
    )
