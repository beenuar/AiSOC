"""Detection rule management endpoints."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_, select, update

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.api.v1.detection_audit import audit_rule_change
from app.api.v1.endpoints.rule_exceptions import router as exceptions_router
from app.models.detection_rule import DetectionRule, DetectionRuleFixture
from app.services import rule_fixtures
from app.services.backtest import backtest_rule, fetch_lake_events
from app.services.builtin_rules import builtin_by_uuid
from app.services.detection_catalogue import (
    CatalogueFilters,
    catalogue_page,
    materialise_builtin,
    resolve_rule,
    row_view,
)
from app.services.mssp_rule_resolver import assigned_pack_rule_ids, resolve_effective_rules
from app.services.rule_engine import execute_rule, run_hunt
from app.services.rule_fixtures import FixtureGateRefusal, FixtureIn

router = APIRouter(prefix="/rules", tags=["detection_rules"])
router.include_router(exceptions_router)


class BacktestRequest(BaseModel):
    """Backtest a rule over historical lake events."""

    window_days: int = Field(30, ge=1, le=365, description="How many days of history to scan.")
    limit: int = Field(5000, ge=1, le=100_000, description="Max events to scan.")
    source: str | None = Field(None, description="Optional connector_type filter (e.g. 'okta_system_log').")


class BacktestResponse(BaseModel):
    rule_id: uuid.UUID
    rule_language: str
    window_days: int
    events_scanned: int
    would_fire: int
    hit_rate: float
    sample_matches: list[dict[str, Any]]
    error: str | None = None


class DetectionRuleResponse(BaseModel):
    """A rule in the tenant's effective library.

    Four fields exist to keep a compiled built-in legible without inventing
    data the compiled corpus does not hold:

    ``source_id``
        The engine's own rule id — ``det-cloud-063``,
        ``sigmahq-sigma-002bdb95-…`` — which is what an alert carries and
        therefore what an analyst searches for. ``None`` for a tenant's own
        rule, which the engine does not load.
    ``confidence_measured``
        ``False`` when ``confidence`` is a placeholder rather than a
        measurement. The compiled artefacts record a rule's logic, severity
        and ATT&CK mapping and nothing operational, so an untuned built-in
        has no confidence, no FP rate and no trigger history. The two panels
        that average those columns exclude such rules and publish the count.
    ``tuned``
        Whether this tenant has stored any decision about the rule.
    ``engine``
        ``aisoc-engine`` when fusion loads and evaluates this rule,
        ``custom`` when it does not. Disabling the two means different
        things and a reader has to be able to tell them apart.
    """

    id: uuid.UUID
    tenant_id: uuid.UUID | None
    name: str
    description: str | None
    rule_language: str
    rule_body: str
    category: str
    status: str
    severity: str
    confidence: int
    mitre_tactics: list
    mitre_techniques: list
    fp_rate: float
    total_hits: int
    last_triggered: datetime | None
    tags: list
    is_builtin: bool
    version: int
    created_at: datetime
    updated_at: datetime
    source_id: str | None = None
    confidence_measured: bool = True
    tuned: bool = True
    engine: str = "custom"

    model_config = {"from_attributes": True}


class CreateRuleRequest(BaseModel):
    name: str
    description: str | None = None
    rule_language: str
    rule_body: str
    category: str
    severity: str = "medium"
    confidence: int = 50
    mitre_tactics: list[str] = []
    mitre_techniques: list[str] = []
    tags: list[str] = []
    # True-positive and benign events, stored with the rule. A custom rule
    # cannot be made active without at least one of each.
    fixtures: list[FixtureIn] = Field(default_factory=list, max_length=rule_fixtures.MAX_FIXTURES_PER_RULE)


class UpdateRuleRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    rule_body: str | None = None
    status: str | None = None
    severity: str | None = None
    confidence: int | None = None
    tags: list[str] | None = None


@router.get("", response_model=list[DetectionRuleResponse])
async def list_rules(
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
    response: Response = None,  # type: ignore[assignment]  # FastAPI injects; default keeps direct calls testable
    category: str | None = Query(default=None),
    rule_language: str | None = Query(default=None),
    include_builtin: bool = Query(default=True),
    include_packs: bool = Query(default=True),
    search: str | None = Query(
        default=None, max_length=200, description="Case-insensitive match on name, id, category, tags and techniques."
    ),
    severity: str | None = Query(default=None),
    mitre: str | None = Query(default=None, description="MITRE ATT&CK technique id, e.g. T1059.001"),
    limit: int = Query(default=200, ge=1, le=2000, description="Maximum rules returned. The full library is several MB."),
    offset: int = Query(default=0, ge=0),
) -> list[DetectionRuleResponse]:
    """List the tenant's effective detection rules.

    Three sources, merged: the compiled corpus the fusion engine loads, the
    tenant's own rules, and rules from MSSP-assigned packs (with excluded
    overrides removed). Before #1273 only the last two were read, and since
    nothing in production has ever written a built-in row, a default install
    answered with an empty list while the engine ran 2,609 rules.

    ``X-Total-Count`` carries the number matching the filters, which is not
    the number returned: the response stays a bare array so existing callers
    are unaffected, and the page bound exists because serialising the whole
    library is several megabytes.
    """
    from app.models.mssp import MSSPRuleOverride

    tid = current_user.tenant_id

    pack_ids: set[uuid.UUID] = set()
    if include_packs:
        # assigned_pack_rule_ids applies the pack containment predicate: only
        # rules the pack's parent owns (or built-ins) come back, so the by-id
        # fetch below cannot serialise a foreign tenant's rule even if a link
        # row was planted before the write path refused them
        # (GHSA-269m-hc43-wpqm).
        pack_ids = await assigned_pack_rule_ids(db, tid)

    excluded = set(
        (
            await db.execute(
                select(MSSPRuleOverride.rule_id).where(
                    MSSPRuleOverride.child_tenant_id == tid,
                    MSSPRuleOverride.action == "exclude",
                )
            )
        )
        .scalars()
        .all()
    )

    page = await catalogue_page(
        db,
        tid,
        filters=CatalogueFilters(
            search=search,
            severity=severity,
            category=category,
            rule_language=rule_language,
            mitre=mitre,
            include_builtin=include_builtin,
        ),
    )

    views = [v for v in page.rules if v.id not in excluded]
    if pack_ids:
        # A pack rule belongs to the assigning parent tenant, so it is outside
        # the catalogue's own tenant scope and is fetched by id. The id set was
        # containment-filtered above, so every id here names a rule the pack's
        # parent owns or a built-in — never an arbitrary linked row.
        pack_rows = (await db.execute(select(DetectionRule).where(DetectionRule.id.in_(pack_ids - excluded)))).scalars().all()
        known = {v.id for v in views}
        views.extend(row_view(row) for row in pack_rows if row.id not in known)
        views.sort(key=lambda v: (v.is_builtin, v.name.lower(), str(v.id)))

    if response is not None:
        response.headers["X-Total-Count"] = str(len(views))

    window = views[offset : offset + limit]
    return [DetectionRuleResponse.model_validate(v) for v in window]


@router.post("", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_rule(
    request: CreateRuleRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
    db: DBSession,
    http_request: Request,
) -> DetectionRuleResponse:
    """Create a new detection rule."""
    rule = DetectionRule(
        tenant_id=current_user.tenant_id,
        name=request.name,
        description=request.description,
        rule_language=request.rule_language,
        rule_body=request.rule_body,
        category=request.category,
        severity=request.severity,
        confidence=request.confidence,
        mitre_tactics=request.mitre_tactics,
        mitre_techniques=request.mitre_techniques,
        tags=request.tags,
        created_by_id=current_user.user_id,
    )
    db.add(rule)
    await db.flush()
    try:
        rule_fixtures.add(db, rule, request.fixtures, current_user.user_id)
    except FixtureGateRefusal as exc:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=exc.detail()) from exc
    await audit_rule_change(db, http_request, current_user, rule, "create")
    await db.commit()
    await db.refresh(rule)
    return DetectionRuleResponse.model_validate(rule)


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
async def get_rule(
    rule_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> DetectionRuleResponse:
    """Get a detection rule by ID, stored row first and compiled corpus second."""
    view = await resolve_rule(db, current_user.tenant_id, rule_id)
    if view is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    return DetectionRuleResponse.model_validate(view)


def _refuse_builtin_body_edit(request: UpdateRuleRequest) -> None:
    if request.rule_body is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "rule_body cannot be changed on a built-in rule: the detection engine loads it from the compiled "
                "corpus, so the edit would be stored and never applied."
            ),
        )


@router.patch("/{rule_id}", response_model=DetectionRuleResponse)
async def update_rule(
    rule_id: uuid.UUID,
    request: UpdateRuleRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
    db: DBSession,
    http_request: Request,
) -> DetectionRuleResponse:
    """Update a tenant-owned rule, or record a tuning decision on a built-in.

    A built-in materialises its tenant row on first write, under the rule's
    own id and carrying ``provenance.source_id`` — the key fusion's tenant
    overlay joins on — so a status change here reaches the engine within one
    overlay reload. ``rule_body`` is refused on a built-in: the engine loads
    the compiled artefact, so a stored edit would be displayed as applied and
    never run.
    """
    result = await db.execute(
        select(DetectionRule)
        .with_for_update()
        .where(
            DetectionRule.id == rule_id,
            DetectionRule.tenant_id == current_user.tenant_id,
        )
    )
    rule = result.scalar_one_or_none()
    if rule is None:
        builtin = builtin_by_uuid(rule_id, current_user.tenant_id)
        if builtin is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Rule not found or cannot be modified",
            )
        _refuse_builtin_body_edit(request)
        rule = await materialise_builtin(
            db,
            builtin,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            actor_email=current_user.email,
        )
    elif rule.is_builtin and (rule.provenance or {}).get("source_id"):
        _refuse_builtin_body_edit(request)

    # A custom rule may not become active without passing fixtures, and its
    # body may not change in a way that breaks the fixtures it has.
    try:
        await rule_fixtures.check_change(db, rule, status=request.status, rule_body=request.rule_body)
    except FixtureGateRefusal as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.detail()) from exc

    updates: dict = {}
    for field in ["name", "description", "rule_body", "status", "severity", "confidence", "tags"]:
        val = getattr(request, field, None)
        if val is not None:
            updates[field] = val
    if updates:
        changed_fields = [key for key, value in updates.items() if getattr(rule, key) != value]
        updates["author"] = current_user.email or str(current_user.user_id)
        updates["updated_at"] = datetime.now(UTC)
        updates["version"] = rule.version + 1
        await db.execute(
            update(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.tenant_id == current_user.tenant_id).values(**updates)
        )
        await db.refresh(rule)
        await audit_rule_change(db, http_request, current_user, rule, "update", fields=changed_fields)
        await db.commit()

    return DetectionRuleResponse.model_validate(row_view(rule))


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_rule(
    rule_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
    db: DBSession,
    http_request: Request,
) -> None:
    """Delete a tenant-owned detection rule."""
    result = await db.execute(
        select(DetectionRule)
        .with_for_update()
        .where(
            DetectionRule.id == rule_id,
            DetectionRule.tenant_id == current_user.tenant_id,
        )
    )
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Rule not found or cannot be deleted",
        )
    await db.delete(rule)
    await audit_rule_change(db, http_request, current_user, rule, "delete")
    await db.commit()


# ─── Rule Execution Endpoint ──────────────────────────────────────────────────


class ExecuteRuleRequest(BaseModel):
    """Payload for ad-hoc rule execution."""

    events: list[dict[str, Any]] = Field(..., description="Events to test the rule against", max_length=1000)


class ExecuteRuleResponse(BaseModel):
    rule_id: str
    rule_name: str
    rule_language: str
    severity: str
    matched: bool
    match_count: int
    matched_events: list[dict[str, Any]]
    score: float
    error: str | None
    execution_time_ms: float


@router.post(
    "/{rule_id}/execute",
    response_model=ExecuteRuleResponse,
    summary="Execute a detection rule against provided events",
)
async def execute_detection_rule(
    rule_id: uuid.UUID,
    request: ExecuteRuleRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> ExecuteRuleResponse:
    """
    Execute a single detection rule against a set of events and return matches.
    Useful for testing rules in the detection IDE before enabling them.
    """
    result = await db.execute(
        select(DetectionRule).where(
            DetectionRule.id == rule_id,
            or_(
                DetectionRule.tenant_id == current_user.tenant_id,
                DetectionRule.tenant_id.is_(None),
            ),
        )
    )
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")

    match = execute_rule(
        rule_id=str(rule.id),
        rule_name=rule.name,
        rule_language=rule.rule_language,
        rule_body=rule.rule_body,
        severity=rule.severity,
        events=request.events,
    )

    # Update hit stats if matched
    if match.matched:
        await db.execute(
            update(DetectionRule)
            .where(DetectionRule.id == rule_id, DetectionRule.tenant_id == current_user.tenant_id)
            .values(
                total_hits=DetectionRule.total_hits + len(match.match_details.get("matched_events", [])),
                last_triggered=datetime.now(UTC),
            )
        )
        await db.commit()

    matched_events = match.match_details.get("matched_events", [])
    return ExecuteRuleResponse(
        rule_id=str(rule.id),
        rule_name=rule.name,
        rule_language=rule.rule_language,
        severity=rule.severity,
        matched=match.matched,
        match_count=len(matched_events),
        matched_events=matched_events,
        score=match.score,
        error=match.error,
        execution_time_ms=match.execution_time_ms,
    )


# ─── Hunt Endpoint ────────────────────────────────────────────────────────────


class HuntRequest(BaseModel):
    """Payload for threat hunting across events."""

    rule_ids: list[uuid.UUID] | None = Field(None, description="Specific rule IDs to hunt with; omit to use all active rules")
    rule_language: str | None = Field(None, description="Filter rules by language (sigma, yara, kql, eql)")
    events: list[dict[str, Any]] = Field(..., description="Events to hunt through", max_length=5000)


class HuntResponse(BaseModel):
    hunt_id: str
    rules_evaluated: int
    rules_matched: int
    total_events_scanned: int
    matched_events: list[dict[str, Any]]
    match_summary: list[dict[str, Any]]
    execution_time_ms: float
    errors: list[str]


@router.post(
    "/hunt",
    response_model=HuntResponse,
    summary="Threat hunt: run detection rules against a set of events",
)
async def hunt(
    request: HuntRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> HuntResponse:
    """
    Run multiple detection rules against provided events (threat hunting).

    The effective rule set is resolved through
    :func:`app.services.mssp_rule_resolver.resolve_effective_rules`, which layers:

      1. Tenant-owned rules
      2. Platform-wide built-in rules
      3. Rules sourced from MSSP-assigned rule packs
      4. Per-tenant exclude / customize overrides

    If ``rule_ids`` is omitted, all active rules in the resolved set are used.
    """
    resolved = await resolve_effective_rules(
        db,
        current_user.tenant_id,
        rule_ids=request.rule_ids,
        rule_language=request.rule_language,
        only_active=True,
    )

    if not resolved:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active detection rules found matching the criteria",
        )

    rule_dicts = [r.to_engine_dict() for r in resolved]

    hunt_result = await run_hunt(
        tenant_id=str(current_user.tenant_id),
        rules=rule_dicts,
        events=request.events,
    )

    return HuntResponse(
        hunt_id=hunt_result.hunt_id,
        rules_evaluated=hunt_result.rules_evaluated,
        rules_matched=hunt_result.rules_matched,
        total_events_scanned=hunt_result.total_events_scanned,
        matched_events=hunt_result.matched_events,
        match_summary=hunt_result.match_summary,
        execution_time_ms=hunt_result.execution_time_ms,
        errors=hunt_result.errors,
    )


@router.post(
    "/{rule_id}/backtest",
    response_model=BacktestResponse,
    summary="Backtest a detection rule against historical lake events",
)
async def backtest_detection_rule(
    rule_id: uuid.UUID,
    request: BacktestRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> BacktestResponse:
    """Run a rule over the last N days of REAL events in the ClickHouse lake and
    report exactly how many would have fired (Wave 2). Tenant-scoped via
    ``lake_sql.rewrite_for_tenant``. Read-only."""
    from app.db.clickhouse import LakeQueryNotConfiguredError  # noqa: PLC0415

    rule = (
        await db.execute(
            select(DetectionRule).where(
                and_(
                    DetectionRule.id == rule_id,
                    or_(DetectionRule.tenant_id == current_user.tenant_id, DetectionRule.tenant_id.is_(None)),
                )
            )
        )
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")

    try:
        events = await fetch_lake_events(
            current_user.tenant_id,
            window_days=request.window_days,
            limit=request.limit,
            source=request.source,
        )
    except LakeQueryNotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="lake backend not configured") from exc
    except Exception as exc:  # noqa: BLE001 — surface a lake failure as 502, not 500
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"lake query failed: {exc}") from exc

    summary = backtest_rule(rule_language=rule.rule_language, rule_body=rule.rule_body, events=events)
    return BacktestResponse(
        rule_id=rule_id,
        rule_language=rule.rule_language,
        window_days=request.window_days,
        **summary,
    )


# ── Fixtures ────────────────────────────────────────────────────────────────


async def _owned_custom_rule(db: Any, current_user: AuthUser, rule_id: uuid.UUID) -> DetectionRule:
    rule = (
        await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.tenant_id == current_user.tenant_id))
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    if not rule_fixtures.is_custom(rule):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="built-in rules are tested with the corpus they are compiled from; fixtures here are for custom rules",
        )
    return rule


class FixturesResponse(BaseModel):
    rule_id: str
    status: str
    fixtures: list[dict[str, Any]]
    positive: int
    negative: int
    evaluation: dict[str, Any] | None


@router.get("/{rule_id}/fixtures", response_model=FixturesResponse)
async def list_rule_fixtures(
    rule_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> FixturesResponse:
    """The rule's fixtures and how its current body does against them."""
    rule = await _owned_custom_rule(db, current_user, rule_id)
    rows = (
        (
            await db.execute(
                select(DetectionRuleFixture)
                .where(DetectionRuleFixture.tenant_id == current_user.tenant_id, DetectionRuleFixture.rule_id == rule.id)
                .order_by(DetectionRuleFixture.created_at, DetectionRuleFixture.id)
            )
        )
        .scalars()
        .all()
    )
    fx = rule_fixtures.FixtureSet(
        positive=[r.event for r in rows if r.kind == "positive"], negative=[r.event for r in rows if r.kind == "negative"]
    )
    return FixturesResponse(
        rule_id=str(rule.id),
        status=rule.status,
        fixtures=[rule_fixtures.view(r) for r in rows],
        positive=len(fx.positive),
        negative=len(fx.negative),
        # Not measured until there is a positive to measure against.
        evaluation=rule_fixtures.evaluate(rule.rule_language, rule.rule_body, fx) if fx.positive else None,
    )


@router.post("/{rule_id}/fixtures", response_model=FixturesResponse, status_code=status.HTTP_201_CREATED)
async def add_rule_fixtures(
    rule_id: uuid.UUID,
    body: list[FixtureIn],
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
    db: DBSession,
) -> FixturesResponse:
    """Add fixtures. On an active rule, each one must already pass.

    An active rule's fixtures are the record of what it has been shown to
    do, so a fixture the running body fails is refused: adding it would
    leave an active rule that does not pass its own tests. Take the rule out
    of ``active`` to change what it is meant to catch.
    """
    if not body:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="no fixtures supplied")
    rule = await _owned_custom_rule(db, current_user, rule_id)
    existing = await rule_fixtures.load(db, current_user.tenant_id, rule.id)
    if len(existing.positive) + len(existing.negative) + len(body) > rule_fixtures.MAX_FIXTURES_PER_RULE:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"a rule holds at most {rule_fixtures.MAX_FIXTURES_PER_RULE} fixtures",
        )
    combined = rule_fixtures.as_set(body, existing)
    if rule.status == rule_fixtures.ACTIVE and combined.positive:
        result = rule_fixtures.evaluate(rule.rule_language, rule.rule_body, combined)
        if not result["passed"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "reason": "the active rule does not pass the new fixtures; take it out of active to change what it is meant to catch",
                    "evaluation": result,
                },
            )
    try:
        rule_fixtures.add(db, rule, body, current_user.user_id)
    except FixtureGateRefusal as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=exc.detail()) from exc
    await db.commit()
    return await list_rule_fixtures(rule_id, current_user, db)


@router.delete("/{rule_id}/fixtures/{fixture_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_rule_fixture(
    rule_id: uuid.UUID,
    fixture_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
    db: DBSession,
) -> None:
    """Delete a fixture, unless it is the last of its kind on an active rule."""
    rule = await _owned_custom_rule(db, current_user, rule_id)
    row = (
        await db.execute(
            select(DetectionRuleFixture).where(
                DetectionRuleFixture.id == fixture_id,
                DetectionRuleFixture.rule_id == rule.id,
                DetectionRuleFixture.tenant_id == current_user.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Fixture not found")
    if rule.status == rule_fixtures.ACTIVE:
        existing = await rule_fixtures.load(db, current_user.tenant_id, rule.id)
        remaining = len(existing.positive if row.kind == "positive" else existing.negative) - 1
        if remaining < 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"this is the active rule's last {row.kind} fixture; an active custom rule needs at least one of each",
            )
    await db.delete(row)
    await db.commit()
