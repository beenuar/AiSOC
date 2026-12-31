"""Drain the Teams alert queue without coupling alert writes to Teams uptime (#2747).

The trigger from migration 216 queues a row when a matching alert is written.
Each pass takes one due row under ``SKIP LOCKED``, so several API replicas can
run this worker without sending a card twice.

A 2xx, or a refusal that asking again cannot change, removes the row. A
timeout, a connection failure, a 429 or a 5xx keeps it with a growing delay,
and after the last retry it is dropped. Every attempt's outcome is written to
the tenant's settings row, which the console shows, so a destination that has
stopped working is visible without reading logs. No exception text is logged
or stored, because it can carry the webhook URL.
"""

import asyncio

import httpx
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.airgap import AirgapViolation
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services.teams_alerts import alert_card, post_card

logger = structlog.get_logger(__name__)
_RETRY_SECONDS = (30, 120, 300, 900)
_BATCH_SIZE = 20


async def _record(db: AsyncSession, tenant_id: object, revision: object, outcome: str, code: int | None, error: str) -> None:
    await db.execute(
        text("""
            UPDATE teams_alert_settings
            SET last_attempt_at = now(), last_outcome = :outcome, last_status_code = :code, last_error = :error
            WHERE tenant_id = :tenant AND revision = :revision
        """),
        {"tenant": tenant_id, "revision": revision, "outcome": outcome, "code": code, "error": error[:200]},
    )


async def _process_one(transport: httpx.AsyncBaseTransport) -> bool:
    async with AsyncSessionLocal.begin() as db:
        await assert_cross_tenant_session(db, "Teams alert delivery")
        row = (
            (
                await db.execute(
                    text("""
                    SELECT d.alert_id, d.tenant_id, d.severity, d.attempts, d.settings_revision,
                        s.webhook_url_enc, t.name AS tenant_name,
                        a.title, a.connector_type, a.affected_hosts, a.created_at
                    FROM teams_alert_deliveries d
                    JOIN alerts a ON a.id = d.alert_id AND a.tenant_id = d.tenant_id
                    JOIN tenants t ON t.id = d.tenant_id
                    LEFT JOIN teams_alert_settings s ON s.tenant_id = d.tenant_id
                        AND s.enabled AND s.revision = d.settings_revision
                    WHERE d.next_attempt_at <= now()
                    ORDER BY d.next_attempt_at, d.alert_id
                    LIMIT 1 FOR UPDATE OF d SKIP LOCKED
                """)
                )
            )
            .mappings()
            .first()
        )
        if row is None:
            return False

        retry = False
        # A row queued under settings that have since changed or been turned
        # off has no destination here, and is dropped without sending.
        if row.webhook_url_enc is not None:
            code: int | None = None
            error = ""
            try:
                url = get_vault().decrypt(row.webhook_url_enc)
                message = alert_card(
                    alert_id=row.alert_id,
                    severity=row.severity,
                    title=row.title,
                    tenant_label=row.tenant_name,
                    source=row.connector_type,
                    affected_hosts=row.affected_hosts,
                    raised_at=row.created_at,
                )
                code = await post_card(transport, url, message)
                if not 200 <= code < 300:
                    error = f"HTTP {code}"
                retry = code in {408, 429} or code >= 500
            except (TimeoutError, httpx.TransportError) as exc:
                error = type(exc).__name__
                retry = True
            except (AirgapViolation, CredentialVaultError, ValueError) as exc:
                error = type(exc).__name__

            will_retry = retry and row.attempts < len(_RETRY_SECONDS)
            outcome = "delivered" if not error else "retrying" if will_retry else "failed"
            await _record(db, row.tenant_id, row.settings_revision, outcome, code, error)
            if error:
                logger.warning("teams_alert.delivery_failed", alert_id=str(row.alert_id), result=error, attempt=row.attempts + 1)

        if retry and row.attempts < len(_RETRY_SECONDS):
            await db.execute(
                text("""
                    UPDATE teams_alert_deliveries SET attempts = attempts + 1,
                        next_attempt_at = now() + make_interval(secs => :delay)
                    WHERE alert_id = :id AND tenant_id = :tenant
                """),
                {"delay": _RETRY_SECONDS[row.attempts], "id": row.alert_id, "tenant": row.tenant_id},
            )
        else:
            await db.execute(
                text("DELETE FROM teams_alert_deliveries WHERE alert_id = :id AND tenant_id = :tenant"),
                {"id": row.alert_id, "tenant": row.tenant_id},
            )
        return True


async def run_once(transport: httpx.AsyncBaseTransport) -> int:
    for count in range(_BATCH_SIZE):
        if not await _process_one(transport):
            return count
    return _BATCH_SIZE


async def run_forever() -> None:
    async with httpx.AsyncHTTPTransport() as transport:
        while True:
            try:
                if await run_once(transport) == _BATCH_SIZE:
                    continue
            except Exception as exc:  # noqa: BLE001 - never log exception text; it may include the URL
                logger.warning("teams_alert.sweep_failed", error=type(exc).__name__)
            await asyncio.sleep(5)
