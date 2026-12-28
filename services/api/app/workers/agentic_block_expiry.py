"""Release agentic containment blocks and edge rules whose time is up: see
:func:`app.services.agentic_containment.release_due` and
:func:`app.services.agentic_edge_rules.remove_due`.

Visits each tenant under its own id and its own RLS context. One tenant's
failure is logged and does not stop the others, and a release that fails is
recorded on its row rather than retried forever.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import text

from app.core.config import settings
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.db.rls import set_rls_context
from app.services import agentic_containment, agentic_edge_rules

logger = logging.getLogger(__name__)

_SELECT_TENANTS = text("SELECT id FROM tenants ORDER BY id")


async def run_once() -> dict[str, int]:
    released: dict[str, int] = {}
    async with AsyncSessionLocal() as db:
        await assert_cross_tenant_session(db, "agentic block-expiry sweep")
        tenant_ids = (await db.execute(_SELECT_TENANTS)).scalars().all()
    for tenant_id in tenant_ids:
        async with AsyncSessionLocal() as db:
            try:
                await set_rls_context(db, tenant_id)
                settled = await agentic_containment.release_due(db, tenant_id)
                # Edge rules placed with an end time are removed on the same
                # beat: a fingerprint block or a virtual patch left standing
                # is the same permanent change a forgotten block is.
                settled += await agentic_edge_rules.remove_due(db, tenant_id)
                await db.commit()
                if settled:
                    released[str(tenant_id)] = len(settled)
            except Exception as exc:  # noqa: BLE001 - one tenant must not stop the rest
                await db.rollback()
                logger.error("agentic_block_expiry.sweep_failed tenant=%s error=%s", tenant_id, type(exc).__name__)
    return released


async def run_forever() -> None:
    if not settings.AGENTIC_BLOCK_EXPIRY_ENABLED:
        logger.info("agentic block expiry disabled; containment blocks will stand until someone removes them")
        return
    interval = settings.AGENTIC_BLOCK_EXPIRY_INTERVAL_SECONDS
    logger.info("agentic block expiry worker started interval_s=%d", interval)
    while True:
        try:
            released = await run_once()
            if released:
                logger.info("agentic_block_expiry.sweep released=%s", released)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - worker survives transient failures
            logger.error("agentic_block_expiry.sweep_failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval)
