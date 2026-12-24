"""Periodic intel-actions sweep: see :mod:`app.services.intel_actions`.

Visits each tenant under its own id and acts on the alerts created since that
tenant's last sweep. A proposal it makes is an approval an analyst decides; a
case it opens is a takedown to work. One tenant's failure is logged and does
not stop the others.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import text

from app.core.config import settings
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.services import intel_actions

logger = logging.getLogger(__name__)

_SELECT_TENANTS = text("SELECT id FROM tenants ORDER BY id")


async def run_once() -> dict[str, int]:
    acted: dict[str, int] = {}
    async with AsyncSessionLocal() as db:
        await assert_cross_tenant_session(db, "intel-actions sweep")
        tenant_ids = (await db.execute(_SELECT_TENANTS)).scalars().all()
    for tenant_id in tenant_ids:
        async with AsyncSessionLocal() as db:
            try:
                n = await intel_actions.sweep_tenant(db, tenant_id)
                await db.commit()
                if n:
                    acted[str(tenant_id)] = n
            except Exception as exc:  # noqa: BLE001 - one tenant must not stop the rest
                await db.rollback()
                logger.error("intel_actions.sweep_failed tenant=%s error=%s", tenant_id, type(exc).__name__)
    return acted


async def run_forever() -> None:
    if not settings.INTEL_ACTIONS_ENABLED:
        logger.info("intel_actions worker disabled; set INTEL_ACTIONS_ENABLED=true to act on leaked-credential and brand intelligence")
        return
    interval = settings.INTEL_ACTIONS_INTERVAL_SECONDS
    logger.info("intel_actions worker started interval_s=%d", interval)
    while True:
        try:
            acted = await run_once()
            if acted:
                logger.info("intel_actions.sweep acted=%s", acted)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - worker survives transient failures
            logger.error("intel_actions.sweep_failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval)


__all__ = ["run_forever", "run_once"]
