"""Per-tenant expected-activity duties for triage (#2558), read from Postgres.

Written by ``/api/v1/expected-activity`` in the API service into
``expected_activities``. Read here the way the triage-question store reads its
table: briefly cached, never raising. One difference is deliberate: a read
that fails is returned as :class:`LookupFailed`, not as an empty list, because
"we could not look" and "the tenant has none" are different things to an
analyst reading the investigation, and neither is evidence of legitimacy.
"""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

import structlog

from app.context.expected_activity import Duty, LookupFailed

logger = structlog.get_logger(__name__)

CACHE_TTL_SECONDS = 30.0
MAX_DUTIES_PER_TENANT = 500

_SELECT = """
SELECT id::text, version, actor, actions, target_patterns, target_exclude,
       source_networks::text[] AS source_networks, reason, expires_at, enabled
  FROM expected_activities
 WHERE tenant_id = $1 AND enabled
 ORDER BY created_at
 LIMIT $2
"""


def duty_from_row(row: dict[str, Any]) -> Duty:
    return Duty(
        id=str(row["id"]),
        version=int(row["version"]),
        actor=str(row["actor"]),
        actions=tuple(row["actions"] or ()),
        target_patterns=tuple(row["target_patterns"] or ()),
        target_exclude=tuple(row["target_exclude"] or ()),
        source_networks=tuple(row["source_networks"] or ()),
        reason=str(row["reason"]),
        expires_at=row["expires_at"],
        enabled=bool(row["enabled"]),
    )


class ExpectedActivityStore:
    """Per-tenant duties, cached briefly. Never raises."""

    def __init__(self) -> None:
        self._cache: dict[str, tuple[float, list[Duty]]] = {}

    def clear_cache(self) -> None:
        self._cache.clear()

    async def for_tenant(self, tenant_id: str | None) -> list[Duty] | LookupFailed:
        if not tenant_id:
            return LookupFailed("the alert carries no tenant")
        cached = self._cache.get(tenant_id)
        now = time.monotonic()
        if cached is not None and now - cached[0] < CACHE_TTL_SECONDS:
            return cached[1]
        dsn = (
            (os.environ.get("DATABASE_URL") or os.environ.get("DATABASE_DSN") or "")
            .strip()
            .replace("postgresql+asyncpg://", "postgresql://")
        )
        if not dsn:
            return LookupFailed("no database is configured for the triage worker")
        try:
            import asyncpg  # noqa: PLC0415 - optional at import time

            conn = await asyncpg.connect(dsn, timeout=5.0)
            try:
                rows = await conn.fetch(_SELECT, uuid.UUID(tenant_id), MAX_DUTIES_PER_TENANT)
            finally:
                await conn.close()
        except Exception as exc:  # noqa: BLE001 - never break triage
            logger.warning("expected_activity.load_failed", tenant_id=tenant_id, error=str(exc))
            return LookupFailed(type(exc).__name__)
        duties = [duty_from_row(dict(r)) for r in rows]
        self._cache[tenant_id] = (now, duties)
        return duties


__all__ = ["CACHE_TTL_SECONDS", "ExpectedActivityStore", "duty_from_row"]
