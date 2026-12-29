"""Take each opted-in tenant's attacker's-eye snapshot when it is due: see
:func:`app.services.attacker_view.run_if_due`.

Visits each tenant under its own id and its own RLS context. A tenant that
has not turned the view on is read and left alone. One tenant's failure is
logged and does not stop the others.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import text

from app.core.config import settings
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.db.rls import set_rls_context
from app.services import attacker_view

logger = logging.getLogger(__name__)

_SELECT_TENANTS = text("SELECT id FROM tenants ORDER BY id")


async def run_once() -> dict[str, int]:
    taken: dict[str, int] = {}
    async with AsyncSessionLocal() as db:
        await assert_cross_tenant_session(db, "attacker's-eye view schedule")
        tenant_ids = (await db.execute(_SELECT_TENANTS)).scalars().all()
    for tenant_id in tenant_ids:
        async with AsyncSessionLocal() as db:
            try:
                await set_rls_context(db, tenant_id)
                result = await attacker_view.run_if_due(db, tenant_id)
                await db.commit()
                if result is not None:
                    taken[str(tenant_id)] = int(result["new"])
            except Exception as exc:  # noqa: BLE001 - one tenant must not stop the rest
                await db.rollback()
                logger.error("attacker_view.run_failed tenant=%s error=%s", tenant_id, type(exc).__name__)
    return taken


async def run_forever() -> None:
    if not settings.AGENTIC_ATTACKER_VIEW_ENABLED:
        logger.info("attacker's-eye view schedule disabled; snapshots are taken only when someone asks")
        return
    interval = settings.AGENTIC_ATTACKER_VIEW_CHECK_SECONDS
    logger.info("attacker's-eye view schedule started check_s=%d", interval)
    while True:
        try:
            taken = await run_once()
            if taken:
                logger.info("attacker_view.snapshots new_items=%s", taken)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - worker survives transient failures
            logger.error("attacker_view.schedule_failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval)
