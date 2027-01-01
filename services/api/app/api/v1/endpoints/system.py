"""Operator-facing "what is actually running here".

``apps/docs/docs/operations/upgrades.md`` has told operators to "check
``/api/v1/system/version`` and see the same number" since the upgrade guide
was written. The route did not exist, so the documented way to confirm an
upgrade landed answered 404 — and had it existed it would have reported the
hardcoded ``0.1.0`` that every other version surface reported.

Authorization
-------------
``settings:read``. This names the build, the commit and the state of the
schema, which is deployment configuration rather than analyst work, and the
catalogue files that permission under ``admin``: it is held by ``admin``,
``platform_admin`` and ``tenant_admin``, and by no analyst role.

Note the shape — ``Annotated[AuthUser, Depends(require_permission(...))]``.
``Annotated[AuthUser, require_permission(...)]`` without ``Depends()`` is
valid Python, reads identically to a reviewer, and enforces nothing: FastAPI
honours only ``Depends``/``FieldInfo`` metadata, drops the rest, and
reinterprets the parameter as a required query parameter. Eleven routes
shipped that way.

Answering while degraded
------------------------
The schema verdict is read through ``probe_schema_current()``, which never
raises and reports ``unknown`` when it cannot establish an answer. This route
therefore returns 200 on a deployment whose database is unreachable — which
is exactly when an operator needs to know which build they are looking at.
Refusing to answer would withhold the diagnosis along with the fault.
"""

from __future__ import annotations

import asyncio
import json
import platform
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.api.v1.deps import AuthUser, require_permission
from app.core.config import settings
from app.core.version import resolve_revision
from app.db.rls import TenantDBSession
from app.models.alert import Alert
from app.models.connector import Connector
from app.services.fleet_health import assess_fleet
from app.services.schema_skew import probe_schema_current
from app.services.update_check import check_for_update

router = APIRouter(prefix="/system", tags=["System"])


class SchemaMigrationState(BaseModel):
    """How the live schema compares with the migrations this build ships."""

    state: Literal["current", "skewed", "unknown"] = Field(
        description=(
            "'current' — every migration on disk is applied. 'skewed' — the two "
            "disagree; see pending and applied_not_on_disk. 'unknown' — the "
            "comparison could not be performed (no database, no tracking table, "
            "or a failed query). 'unknown' is never a pass."
        )
    )
    detail: str = Field(description="Why this verdict, in one sentence an operator can act on.")
    migrations_on_disk: int = Field(description="Migration files this build ships.")
    migrations_applied: int | None = Field(description="Rows in aisoc_schema_migrations, or null when they could not be read.")
    latest_applied: str | None = Field(description="Applied-migration high-water mark: the last applied migration in apply order.")
    pending: list[str] = Field(
        default_factory=list,
        description="On disk and not applied — new code against an old schema.",
    )
    applied_not_on_disk: list[str] = Field(
        default_factory=list,
        description="Applied but absent from this build — old code against a newer schema.",
    )


class SystemVersion(BaseModel):
    version: str = Field(
        description=(
            "The running release. Stamped into the image at build time; read from the "
            "repo-root VERSION file on a source checkout; the literal string 'unknown' "
            "when neither declared one. Never a placeholder version number."
        )
    )
    revision: str | None = Field(description="The commit this build came from, or null when the build was not stamped.")
    environment: str = Field(description="The deployment's configured environment name.")
    schema_migrations: SchemaMigrationState


@router.get("/version", response_model=SystemVersion)
async def get_system_version(
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> SystemVersion:
    """Report the running build and whether its schema matches it."""
    skew = await probe_schema_current()
    return SystemVersion(
        version=settings.VERSION,
        revision=resolve_revision(),
        environment=settings.ENVIRONMENT,
        schema_migrations=SchemaMigrationState(
            state=skew.state,
            detail=skew.detail,
            migrations_on_disk=skew.on_disk_count,
            migrations_applied=skew.applied_count,
            latest_applied=skew.latest_applied,
            pending=skew.pending,
            applied_not_on_disk=skew.applied_not_on_disk,
        ),
    )


class UpdateStatusResponse(BaseModel):
    state: Literal["disabled", "current", "available", "unknown"] = Field(
        description=(
            "'disabled' — AISOC_UPDATE_CHECK_URL is empty, so nothing was asked. 'current' — the feed's "
            "latest release is this one or older. 'available' — a newer release is out. 'unknown' — "
            "the question could not be answered (air-gapped, unreachable, unparseable); never a pass."
        )
    )
    running: str = Field(description="The release this build reports.")
    latest: str | None = Field(description="The feed's latest release, when it named one.")
    url: str | None = Field(description="Where to read about the latest release.")
    detail: str = Field(description="Why this verdict, in one sentence.")
    checked_at: float | None = Field(description="When the feed was last asked (Unix seconds), or null if never.")


@router.get("/update", response_model=UpdateStatusResponse)
async def get_update_status(
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> UpdateStatusResponse:
    """Whether a newer release is out, asked at most daily and only when allowed."""
    status = await check_for_update()
    return UpdateStatusResponse(
        state=status.state,
        running=status.running,
        latest=status.latest,
        url=status.url,
        detail=status.detail,
        checked_at=status.checked_at,
    )


# ─── Components and the support bundle (the About page) ──────────────────────
#
# The About page lists every part of the deployment the API can see, and a
# button saves the same facts as a file to attach to an issue. Each internal
# service is asked over HTTP, as it is asked in normal operation: a service
# that does not answer reads `unreachable` with the reason, and one that
# answers without naming a version reads `version: null`. Neither borrows the
# API's own version, because a mismatch between them is what the page is for.

#: Internal services the API calls, by the setting that names each.
_SERVICE_URLS: tuple[tuple[str, str], ...] = (
    ("connectors", "CONNECTORS_SERVICE_URL"),
    ("threatintel", "THREATINTEL_SERVICE_URL"),
    ("realtime", "REALTIME_BASE_URL"),
    ("actions", "AISOC_ACTIONS_BASE_URL"),
)
_PROBE_TIMEOUT_SECONDS = 2.0


class ComponentStatus(BaseModel):
    name: str
    state: Literal["running", "reachable", "unreachable", "not_configured", "current", "skewed", "unknown"]
    version: str | None = Field(description="The version the component reported; null when it named none.")
    detail: str


class ComponentsResponse(BaseModel):
    components: list[ComponentStatus]


async def _probe(client: httpx.AsyncClient, name: str, base: str) -> ComponentStatus:
    if not base:
        return ComponentStatus(name=name, state="not_configured", version=None, detail="no URL is set for it")
    try:
        response = await client.get(f"{base.rstrip('/')}/health")
    except httpx.HTTPError as exc:
        return ComponentStatus(name=name, state="unreachable", version=None, detail=f"{type(exc).__name__}: {exc}"[:200])
    if response.status_code >= 400:
        return ComponentStatus(name=name, state="unreachable", version=None, detail=f"/health answered {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        body = {}
    version = body.get("version") if isinstance(body, dict) else None
    return ComponentStatus(
        name=name,
        state="reachable",
        version=str(version) if version else None,
        detail="answered /health",
    )


async def _components() -> list[ComponentStatus]:
    skew = await probe_schema_current()
    # Internal hostnames only; a proxy configured for outbound traffic must
    # not sit between the API and its own services.
    async with httpx.AsyncClient(timeout=_PROBE_TIMEOUT_SECONDS, trust_env=False) as client:
        probed = await asyncio.gather(*(_probe(client, name, str(getattr(settings, key, "") or "")) for name, key in _SERVICE_URLS))
    return [
        ComponentStatus(
            name="api",
            state="running",
            version=settings.VERSION,
            detail=f"revision {resolve_revision() or 'not stamped'}",
        ),
        ComponentStatus(
            name="database schema",
            state=skew.state,
            version=skew.latest_applied,
            detail=skew.detail,
        ),
        *probed,
    ]


@router.get("/components", response_model=ComponentsResponse)
async def get_components(
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> ComponentsResponse:
    """Every part of the deployment the API can see, and what each reported."""
    return ComponentsResponse(components=await _components())


@router.get("/support-bundle", response_class=Response)
async def get_support_bundle(
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
    db: TenantDBSession,
) -> Response:
    """A JSON file to attach to an issue: versions, components, update state, connector health.

    Built from what this API already reports to the console, so it carries no
    configuration values, credentials, event contents or alert bodies. The
    host-level bundle (container logs and Compose state) is
    `scripts/support_bundle.py`, which needs a shell on the host.
    """
    version = await get_system_version(user)
    update = await check_for_update()
    rows = (await db.execute(select(Connector).where(Connector.tenant_id == user.tenant_id))).scalars().all()
    now = datetime.now(UTC)
    bundle: dict[str, Any] = {
        "generated_at": now.isoformat(),
        "version": version.model_dump(),
        "components": [c.model_dump() for c in await _components()],
        "update": {"state": update.state, "running": update.running, "latest": update.latest, "detail": update.detail},
        "fleet": assess_fleet(list(rows)).to_dict(),
        "runtime": {"python": platform.python_version()},
        "not_included": (
            "Configuration values, credentials, events, alerts and model prompts. For container logs and "
            "Compose state run `python3 scripts/support_bundle.py` on the host."
        ),
    }
    filename = f"aisoc-support-bundle-{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    return Response(
        content=json.dumps(bundle, indent=2, default=str),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ─── Usage report ────────────────────────────────────────────────────────────
#
# Anonymous counts an operator may choose to share with the project, so effort
# goes where people actually are. Nothing is sent: this route returns a file,
# and what happens to it is the operator's decision. It holds the version and
# counts only, never a name, a host, an address, an alert title or anything
# else that identifies the deployment or the people in it.


@router.get("/usage-report", response_class=Response)
async def get_usage_report(
    user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
    db: TenantDBSession,
) -> Response:
    """Anonymous usage counts for this tenant, as a file to read and share if you choose."""
    connector_rows = (
        await db.execute(
            select(Connector.connector_type, Connector.is_enabled, func.count())
            .where(Connector.tenant_id == user.tenant_id)
            .group_by(Connector.connector_type, Connector.is_enabled)
        )
    ).all()
    connectors: dict[str, dict[str, int]] = {}
    for connector_type, enabled, count in connector_rows:
        entry = connectors.setdefault(str(connector_type), {"configured": 0, "enabled": 0})
        entry["configured"] += int(count)
        if enabled:
            entry["enabled"] += int(count)
    now = datetime.now(UTC)
    alerts = (
        await db.execute(
            select(func.count()).select_from(Alert).where(Alert.tenant_id == user.tenant_id, Alert.created_at >= now - timedelta(days=30))
        )
    ).scalar_one()
    report = {
        "about": (
            "Anonymous counts from one AiSOC deployment. Nothing was sent anywhere; share this file only if "
            "you choose to. It names no organization, person, host or address."
        ),
        "version": settings.VERSION,
        "generated_on": now.date().isoformat(),
        "connectors": dict(sorted(connectors.items())),
        "alerts_last_30_days": int(alerts),
    }
    filename = f"aisoc-usage-report-{now.strftime('%Y%m%d')}.json"
    return Response(
        content=json.dumps(report, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
