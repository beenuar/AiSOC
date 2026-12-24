"""Drain the Slack alert queue without coupling alert writes to Slack uptime."""

import asyncio

import httpx
import structlog
from sqlalchemy import text

from app.core.airgap import AirgapViolation
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services.slack_alerts import post_alert, related_entity_fields

logger = structlog.get_logger(__name__)
_RETRY_SECONDS = (30, 120, 300)
_BATCH_SIZE = 20


async def _process_one(transport: httpx.AsyncBaseTransport) -> bool:
    async with AsyncSessionLocal.begin() as db:
        await assert_cross_tenant_session(db, "Slack alert delivery")
        row = (
            (
                await db.execute(
                    text("""
                    SELECT d.alert_id, d.tenant_id, d.severity, d.attempts, s.webhook_url_enc,
                        a.title, a.status, a.entities, a.affected_hosts, a.affected_users, a.affected_ips, a.affected_assets
                    FROM slack_alert_deliveries d
                    JOIN alerts a ON a.id = d.alert_id AND a.tenant_id = d.tenant_id
                    LEFT JOIN slack_alert_settings s ON s.tenant_id = d.tenant_id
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
        if row.webhook_url_enc is not None:
            try:
                url = get_vault().decrypt(row.webhook_url_enc)
                entities = related_entity_fields(
                    row.entities, host=row.affected_hosts, user=row.affected_users, ip=row.affected_ips, asset=row.affected_assets
                )
                code = await post_alert(transport, url, row.alert_id, row.severity, row.title, status=row.status, entities=entities)
                error = None if 200 <= code < 300 else str(code)
                retry = code in {408, 429} or code >= 500
            except (TimeoutError, httpx.TransportError) as exc:
                error = type(exc).__name__
                retry = True
            except (AirgapViolation, CredentialVaultError, ValueError) as exc:
                error = type(exc).__name__

            if error is not None:
                logger.warning("slack_alert.delivery_failed", alert_id=str(row.alert_id), result=error, attempt=row.attempts + 1)

        if retry and row.attempts < len(_RETRY_SECONDS):
            await db.execute(
                text("""
                    UPDATE slack_alert_deliveries SET attempts = attempts + 1,
                        next_attempt_at = now() + make_interval(secs => :delay)
                    WHERE alert_id = :id AND tenant_id = :tenant
                """),
                {"delay": _RETRY_SECONDS[row.attempts], "id": row.alert_id, "tenant": row.tenant_id},
            )
        else:
            await db.execute(
                text("DELETE FROM slack_alert_deliveries WHERE alert_id = :id AND tenant_id = :tenant"),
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
                logger.warning("slack_alert.sweep_failed", error=type(exc).__name__)
            await asyncio.sleep(5)
