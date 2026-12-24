"""AiSOC findings in the customer's Amazon Security Lake. Logic: :mod:`app.services.security_lake`.

``GET``/``PUT /api/v1/security-lake/settings`` read and change where the
tenant's findings go (``settings:read`` / ``settings:write``); keys are
write-only and vault-encrypted. ``GET /api/v1/security-lake/deliveries`` lists
every object written or failure recorded (``settings:read``). ``POST
/api/v1/security-lake/deliveries/run`` delivers now rather than at the next
run (``settings:write``).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.api.v1.deps import CurrentUser, require_permission
from app.core.config import settings as app_settings
from app.db.rls import TenantDBSession
from app.security.credential_vault import get_vault
from app.services import security_lake
from app.services.audit import emit_audit

router = APIRouter(prefix="/security-lake", tags=["integrations"])


class SettingsIn(BaseModel):
    enabled: bool
    sourceLocation: str = Field(min_length=1, max_length=1024)
    region: str = Field(min_length=1, max_length=64)
    accountId: str = Field(default="external", max_length=80)
    roleArn: str = Field(default="", max_length=2048)
    externalId: str = Field(default="", max_length=1224)
    s3Endpoint: str = Field(default="", max_length=512)
    #: Write-only. Empty keeps what is stored; clearKeys removes it.
    accessKey: str = Field(default="", max_length=256)
    secretKey: str = Field(default="", max_length=256)
    clearKeys: bool = False


def _settings_out(row: Any) -> dict[str, Any]:
    if row is None:
        return {
            "configured": False,
            "enabled": False,
            "sourceLocation": "",
            "region": "",
            "accountId": "external",
            "roleArn": "",
            "externalId": "",
            "s3Endpoint": "",
            "keysStored": False,
            "lastExportedAt": None,
        }
    return {
        "configured": True,
        "enabled": row.enabled,
        "sourceLocation": row.source_location,
        "region": row.region,
        "accountId": row.account_id,
        "roleArn": row.role_arn,
        "externalId": row.external_id,
        "s3Endpoint": row.s3_endpoint,
        "keysStored": bool(row.access_key_enc and row.secret_key_enc),
        "lastExportedAt": row.last_exported_at.isoformat() if row.last_exported_at else None,
    }


@router.get("/settings", summary="Where this tenant's findings are delivered in Security Lake")
async def get_settings(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))]
) -> dict[str, Any]:
    return _settings_out(await security_lake.settings_row(db, current_user.tenant_id))


@router.put("/settings", summary="Set the Security Lake custom source for this tenant")
async def put_settings(
    body: SettingsIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    values = {
        "source_location": body.sourceLocation.strip(),
        "region": body.region.strip(),
        "account_id": body.accountId.strip() or "external",
        "role_arn": body.roleArn.strip(),
        "s3_endpoint": body.s3Endpoint.strip(),
    }
    try:
        security_lake.validate_settings(values)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if bool(body.accessKey) != bool(body.secretKey):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="give both accessKey and secretKey, or neither")

    tenant_id = current_user.tenant_id
    existing = await security_lake.settings_row(db, tenant_id)
    vault = get_vault()
    if body.clearKeys:
        access_enc, secret_enc = "", ""
    elif body.accessKey:
        access_enc, secret_enc = vault.encrypt(body.accessKey), vault.encrypt(body.secretKey)
    else:
        access_enc = existing.access_key_enc if existing else ""
        secret_enc = existing.secret_key_enc if existing else ""
    await db.execute(
        text(
            "INSERT INTO aisoc_security_lake_settings (tenant_id, enabled, source_location, region, account_id, role_arn, "
            "external_id, s3_endpoint, access_key_enc, secret_key_enc, updated_by, updated_at) "
            "VALUES (:t, :enabled, :source_location, :region, :account_id, :role_arn, :external_id, :s3_endpoint, :ak, :sk, :u, :now) "
            "ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, source_location = EXCLUDED.source_location, "
            "region = EXCLUDED.region, account_id = EXCLUDED.account_id, role_arn = EXCLUDED.role_arn, "
            "external_id = EXCLUDED.external_id, s3_endpoint = EXCLUDED.s3_endpoint, access_key_enc = EXCLUDED.access_key_enc, "
            "secret_key_enc = EXCLUDED.secret_key_enc, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at"
        ),
        values
        | {
            "t": tenant_id,
            "enabled": body.enabled,
            "external_id": body.externalId.strip(),
            "ak": access_enc,
            "sk": secret_enc,
            "u": current_user.user_id,
            "now": datetime.now(UTC),
        },
    )
    await emit_audit(
        db=db,
        tenant_id=tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="security_lake.settings.update",
        resource="security_lake_settings",
        resource_id=str(tenant_id),
        changes={
            "enabled": body.enabled,
            "source_location": values["source_location"],
            "region": values["region"],
            "account_id": values["account_id"],
            "role_arn": values["role_arn"],
            "keys": "cleared" if body.clearKeys else ("replaced" if body.accessKey else "unchanged"),
        },
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return _settings_out(await security_lake.settings_row(db, tenant_id))


@router.get("/deliveries", summary="Objects delivered to Security Lake, and failures")
async def list_deliveries(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict[str, Any]:
    rows = (
        await db.execute(
            text(
                "SELECT id, status, event_day, object_key, rows, bytes, sha256, window_end, error, created_at "
                "FROM aisoc_security_lake_deliveries WHERE tenant_id = :t ORDER BY created_at DESC LIMIT :n"
            ),
            {"t": current_user.tenant_id, "n": limit},
        )
    ).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "status": r.status,
                "eventDay": r.event_day.isoformat() if r.event_day else None,
                "objectKey": r.object_key,
                "rows": r.rows,
                "bytes": r.bytes,
                "sha256": r.sha256,
                "windowEnd": r.window_end.isoformat() if r.window_end else None,
                "error": r.error,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/deliveries/run", summary="Deliver changed findings to Security Lake now")
async def run_delivery(
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    row = await security_lake.settings_row(db, current_user.tenant_id)
    if row is None or not row.enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Security Lake delivery is not turned on for this tenant")
    results = await security_lake.deliver_tenant(db, current_user.tenant_id, product_version=app_settings.APP_VERSION)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="security_lake.deliveries.run",
        resource="security_lake_settings",
        resource_id=str(current_user.tenant_id),
        changes={"objects": len(results), "failed": sum(1 for r in results if r.get("status") == "failed")},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return {"deliveries": [{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()} for r in results]}
