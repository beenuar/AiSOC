"""Periodic community precision exchange: see :mod:`app.services.community_precision`.

Publishes this deployment's contribution (when a tenant opted in) and fetches
the pooled figures, once per interval, only when a collector URL is set.
"""

from __future__ import annotations

import asyncio
import logging

from app.core.config import settings
from app.db.database import AsyncSessionLocal
from app.services import community_precision

logger = logging.getLogger(__name__)


async def run_once() -> dict[str, object]:
    async with AsyncSessionLocal() as db:
        result = await community_precision.exchange(db)
        await db.commit()
    return result


async def run_forever() -> None:
    if not community_precision.collector_url():
        logger.info("community_precision worker idle; set AISOC_COMMUNITY_PRECISION_URL to share and read rule precision")
        return
    interval = settings.AISOC_COMMUNITY_PRECISION_INTERVAL_SECONDS
    while True:
        try:
            result = await run_once()
            logger.info("community_precision.exchange result=%s", result)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the worker survives a bad run
            logger.error("community_precision.exchange_failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval)


__all__ = ["run_forever", "run_once"]
