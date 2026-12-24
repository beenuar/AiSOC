"""Periodic Security Lake delivery: see :mod:`app.services.security_lake`.

Visits each tenant and, where it turned delivery on, writes the alerts changed since
its watermark. One tenant's failure is recorded on its delivery log and does
not stop the others.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import text

from app.core.config import settings
from app.db.cross_tenant import assert_cross_tenant_session
from app.db.database import AsyncSessionLocal
from app.services import security_lake

logger = logging.getLogger(__name__)

# Every tenant: deliver_tenant reads each one's own settings under its id and
# returns at once for a tenant that has not turned delivery on.
_SELECT_TENANTS = text("SELECT id FROM tenants ORDER BY id")


async def run_once() -> dict[str, int]:
    delivered: dict[str, int] = {}
    async with AsyncSessionLocal() as db:
        await assert_cross_tenant_session(db, "security-lake delivery")
        tenant_ids = (await db.execute(_SELECT_TENANTS)).scalars().all()
    for tenant_id in tenant_ids:
        async with AsyncSessionLocal() as db:
            try:
                results = await security_lake.deliver_tenant(db, tenant_id, product_version=settings.APP_VERSION)
                await db.commit()
                rows = sum(int(r.get("rows") or 0) for r in results if r.get("status") == "delivered")
                if rows:
                    delivered[str(tenant_id)] = rows
            except Exception as exc:  # noqa: BLE001 - one tenant must not stop the rest
                await db.rollback()
                logger.error("security_lake.delivery_failed tenant=%s error=%s", tenant_id, type(exc).__name__)
    return delivered


async def run_forever() -> None:
    if not settings.SECURITY_LAKE_EXPORT_ENABLED:
        logger.info("security_lake worker disabled; set SECURITY_LAKE_EXPORT_ENABLED=true to deliver findings")
        return
    interval = settings.SECURITY_LAKE_EXPORT_INTERVAL_SECONDS
    logger.info("security_lake worker started interval_s=%d", interval)
    while True:
        try:
            delivered = await run_once()
            if delivered:
                logger.info("security_lake.delivered rows=%s", delivered)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - worker survives transient failures
            logger.error("security_lake.run_failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval)


__all__ = ["run_forever", "run_once"]
