"""Fingerprint blocks and virtual patches at the edge, placed on demand.

An analyst who sees an AI attack agent can do two things at the edge that an
address block cannot:

* **block its client.** The agent rotates addresses and keeps its client, so
  the client's TLS fingerprint (JA4, or JA3) is what stays the same;
* **close the path it is exploiting** on one host (a virtual patch) while the
  fix is written.

Both go through :func:`app.services.playbook_step_dispatch.dispatch_step`,
the governed path every response action takes: the capability contract
grades them (both are analyst-tier, high impact), the tenant's execution
switch decides whether they execute or preview, and the executor in
``services/actions`` validates the fingerprint, host and path before any
expression is built. What came back is stored here with the vendor's handle
for the rule, so the rule can be removed by exactly that handle, on request
or when ``expires_at`` passes (:func:`remove_due`, run by the block-expiry
worker).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

#: kind -> (place capability, remove capability)
CAPABILITIES: dict[str, tuple[str, str]] = {
    "fingerprint": ("block_fingerprint", "allow_fingerprint"),
    "virtual_patch": ("virtual_patch", "remove_virtual_patch"),
}

VENDOR = "cloudflare"
MAX_EXPIRY_MINUTES = 43200


class EdgeRuleError(ValueError):
    """A request that cannot be placed as written."""


_PLACED_STATES = {"executed": "active", "awaiting_completion": "active", "pending_approval": "held", "dry_run": "previewed"}
_REMOVED_STATES = {
    "executed": "removed",
    "awaiting_completion": "removed",
    "pending_approval": "removal_held",
    "dry_run": "removal_held",
}

_INSERT_SQL = text("""
    INSERT INTO agentic_edge_rules
        (id, tenant_id, kind, target, params, reason, vendor_id, handle, state, detail, expires_at, created_by)
    VALUES (CAST(:id AS uuid), CAST(:t AS uuid), :kind, :target, CAST(:params AS jsonb), :reason, :vendor,
            CAST(:handle AS jsonb), :state, :detail, :expires, CAST(:by AS uuid))
""")

_LIST_SQL = text("""
    SELECT id::text AS id, kind, target, params, reason, vendor_id, state, detail, expires_at,
           created_by::text AS created_by, created_at, removed_at, (handle ? 'rule_id') AS removable
      FROM agentic_edge_rules
     WHERE tenant_id = CAST(:t AS uuid)
     ORDER BY created_at DESC
     LIMIT 200
""")

_CLAIM_ONE_SQL = text("""
    UPDATE agentic_edge_rules
       SET state = 'removing'
     WHERE id = CAST(:id AS uuid) AND tenant_id = CAST(:t AS uuid)
       AND state IN ('active', 'removal_held', 'removal_failed') AND handle ? 'rule_id'
    RETURNING id::text AS id, kind, target, vendor_id, handle
""")

_CLAIM_DUE_SQL = text("""
    UPDATE agentic_edge_rules
       SET state = 'removing'
     WHERE id IN (
            SELECT id FROM agentic_edge_rules
             WHERE tenant_id = CAST(:t AS uuid) AND state = 'active' AND expires_at IS NOT NULL
               AND expires_at <= :now AND handle ? 'rule_id'
             ORDER BY expires_at
             LIMIT :n
             FOR UPDATE SKIP LOCKED)
       AND tenant_id = CAST(:t AS uuid)
    RETURNING id::text AS id, kind, target, vendor_id, handle
""")

_SETTLE_SQL = text("""
    UPDATE agentic_edge_rules
       SET state = :state, detail = :detail,
           removed_at = CASE WHEN :state = 'removed' THEN now() ELSE removed_at END
     WHERE id = CAST(:id AS uuid) AND tenant_id = CAST(:t AS uuid) AND state = 'removing'
""")


def _view(row: Any) -> dict[str, Any]:
    data = dict(row._mapping)
    for key in ("expires_at", "created_at", "removed_at"):
        if data.get(key):
            data[key] = data[key].isoformat()
    return data


async def list_rules(db: AsyncSession, tenant_id: str | uuid.UUID) -> list[dict[str, Any]]:
    return [_view(r) for r in (await db.execute(_LIST_SQL, {"t": str(tenant_id)})).all()]


async def _permitted(db: AsyncSession, tenant_id: uuid.UUID) -> bool:
    from app.services import execution_switches

    return await execution_switches.execution_permitted(db, tenant_id, "playbook_actions_execute")


async def place(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    kind: str,
    reason: str,
    fingerprint: str | None = None,
    host: str | None = None,
    path: str | None = None,
    methods: list[str] | None = None,
    expires_minutes: int | None = None,
    requested_by: str,
    created_by: uuid.UUID | None,
) -> dict[str, Any]:
    """Place one edge rule through governed dispatch and record what came back."""
    from app.services.playbook_step_dispatch import dispatch_step

    if kind not in CAPABILITIES:
        raise EdgeRuleError(f"kind must be one of {', '.join(CAPABILITIES)}")
    if expires_minutes is not None and not 5 <= expires_minutes <= MAX_EXPIRY_MINUTES:
        raise EdgeRuleError(f"expires_minutes must be between 5 and {MAX_EXPIRY_MINUTES}")
    params: dict[str, Any] = {"reason": reason}
    if kind == "fingerprint":
        target = (fingerprint or "").strip().lower()
        if not target:
            raise EdgeRuleError("a fingerprint block needs the fingerprint")
    else:
        if not host or not path:
            raise EdgeRuleError("a virtual patch needs the host and the path")
        params.update({"host": host.strip().lower(), "path": path, "methods": sorted({m.upper() for m in methods or []})})
        target = f"{params['host']}{path}"
    report = await dispatch_step(
        db,
        tenant_id=tenant_id,
        capability=CAPABILITIES[kind][0],
        target=target,
        params=params,
        vendor_id=VENDOR,
        confidence=None,
        dry_run=not await _permitted(db, tenant_id),
        requested_by=requested_by,
    )
    state = _PLACED_STATES.get(report.status, "failed")
    detail = report.summary if state != "failed" else f"{report.summary} {report.detail}".strip()
    handle = report.rollback_data if state == "active" else {}
    rule_id = str(uuid.uuid4())
    await db.execute(
        _INSERT_SQL,
        {
            "id": rule_id,
            "t": str(tenant_id),
            "kind": kind,
            "target": target[:600],
            "params": json.dumps(params),
            "reason": reason[:500],
            "vendor": VENDOR,
            "handle": json.dumps(handle),
            "state": state,
            "detail": detail[:500],
            "expires": datetime.now(UTC) + timedelta(minutes=expires_minutes) if expires_minutes and state == "active" else None,
            "by": str(created_by) if created_by else None,
        },
    )
    rows = [r for r in await list_rules(db, tenant_id) if r["id"] == rule_id]
    return rows[0]


async def _remove_claimed(db: AsyncSession, tenant_id: uuid.UUID, row: dict[str, Any], *, requested_by: str) -> str:
    from app.services.playbook_step_dispatch import dispatch_step

    handle = dict(row["handle"] or {})
    try:
        report = await dispatch_step(
            db,
            tenant_id=tenant_id,
            capability=CAPABILITIES[row["kind"]][1],
            target=row["target"],
            params={"rule_id": handle.get("rule_id"), "ruleset_id": handle.get("ruleset_id"), "cf_zone_id": handle.get("zone_id")},
            vendor_id=row["vendor_id"],
            confidence=None,
            dry_run=not await _permitted(db, tenant_id),
            requested_by=requested_by,
        )
        state = _REMOVED_STATES.get(report.status, "removal_failed")
        detail = report.summary if state != "removal_failed" else f"{report.summary} {report.detail}".strip()
    except Exception as exc:  # noqa: BLE001 - a failed removal must not leave the row in 'removing'
        state, detail = "removal_failed", f"the removal could not be dispatched ({type(exc).__name__})"
    await db.execute(_SETTLE_SQL, {"id": row["id"], "t": str(tenant_id), "state": state, "detail": detail[:500]})
    return state


async def remove(db: AsyncSession, tenant_id: uuid.UUID, rule_id: str, *, requested_by: str) -> str | None:
    """Remove one rule now. ``None`` when no removable rule has that id in this tenant."""
    try:
        uuid.UUID(rule_id)
    except ValueError:
        return None
    row = (await db.execute(_CLAIM_ONE_SQL, {"id": rule_id, "t": str(tenant_id)})).first()
    if row is None:
        return None
    return await _remove_claimed(db, tenant_id, dict(row._mapping), requested_by=requested_by)


async def remove_due(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Remove this tenant's rules whose time is up, each claimed once."""
    rows = [
        dict(r._mapping)
        for r in (await db.execute(_CLAIM_DUE_SQL, {"t": str(tenant_id), "now": now or datetime.now(UTC), "n": limit})).all()
    ]
    settled = []
    for row in rows:
        state = await _remove_claimed(db, tenant_id, row, requested_by="agentic-edge-rule:expiry")
        settled.append({"id": row["id"], "kind": row["kind"], "target": row["target"], "state": state})
    return settled
