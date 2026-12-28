"""Rotate decoys: new content on the same path, on demand and on a schedule.

Changing one line of a prompt has taken reasoning models from spotting a
honeypot a fifth of the time to nearly always. A decoy that says the same
thing for a year is a decoy someone will learn to spot, so every decoy's
content (credentials, marker hosts, listing records) is regenerated every
``HONEYTOKEN_DECOY_ROTATE_DAYS`` days, and whenever an operator asks. The
path stays, so the customer's proxy rule is never touched, and the earlier
markers stay watched (``catalog.rotate``).

The scheduled pass enumerates due **routes** (``honeytoken_decoy_routes``
holds no tenant) and then works on each decoy through its own row, read by
id, which carries the tenant: the enumeration-then-scoped-work shape.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.decoys.catalog import rotate
from app.models.honeytoken import Honeytoken, HoneytokenDecoyRoute

LOG = logging.getLogger(__name__)


async def rotate_decoy(db: AsyncSession, token: Honeytoken, route: HoneytokenDecoyRoute) -> dict:
    """Regenerate one decoy's content in both places it lives. Commits."""
    now = datetime.now(UTC)
    current = (token.metadata_ or {}).get("decoy") or route.decoy
    fresh = rotate(current, marker_domain=settings.decoy_marker_domain, at=now.isoformat())
    # A new dict, so the ORM sees the JSONB column change.
    token.metadata_ = {**(token.metadata_ or {}), "decoy": fresh}
    route.decoy = fresh
    route.rotated_at = now
    await db.commit()
    return fresh


async def rotate_due(session_factory: async_sessionmaker[AsyncSession], *, days: float, limit: int = 200) -> int:
    """Rotate every live decoy whose content is older than ``days``. Returns how many."""
    cutoff = datetime.now(UTC) - timedelta(days=days)
    async with session_factory() as db:
        due = (
            (
                await db.execute(
                    select(HoneytokenDecoyRoute.honeytoken_id)
                    .where(func.coalesce(HoneytokenDecoyRoute.rotated_at, HoneytokenDecoyRoute.created_at) < cutoff)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
    rotated = 0
    for token_id in due:
        async with session_factory() as db:
            token = await db.get(Honeytoken, token_id)
            route = await db.get(HoneytokenDecoyRoute, token_id)
            if token is None or route is None or token.status not in ("active", "triggered"):
                continue
            await rotate_decoy(db, token, route)
            rotated += 1
    if rotated:
        LOG.info("rotated %d decoy(s) older than %s days", rotated, days)
    return rotated


async def rotate_forever(session_factory: async_sessionmaker[AsyncSession], *, interval: float = 3600.0) -> None:
    """The scheduled pass. Never exits on an error; honours cancellation."""
    while True:
        try:
            if settings.decoy_rotate_days > 0:
                await rotate_due(session_factory, days=settings.decoy_rotate_days)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — a failed pass must not end rotation
            LOG.exception("decoy rotation pass failed; retrying in %ss", interval)
        await asyncio.sleep(interval)
