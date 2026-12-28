"""Record a trip: the trigger row and its outbox journal, in one transaction.

One path for every way a honeytoken can be touched. The webhook route
(canary infrastructure reporting a touch) and the decoy responder (an agent
touching a decoy directly) both call :func:`record_trip`, so a decoy hit is
journalled before it is acknowledged and drained afterwards exactly like any
other trip (GHSA-9q6p-m345-h3hj, F58) rather than through a second path that
would have to get durability right again.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeytoken import Honeytoken, HoneytokenAlertOutbox, HoneytokenTrigger
from app.services.delivery import trip_payload


@dataclass
class RecordedTrip:
    trigger: HoneytokenTrigger
    payload: dict[str, Any] | None


async def record_trip(
    db: AsyncSession,
    token: Honeytoken,
    *,
    source_ip: str | None,
    user_agent: str | None,
    headers: dict[str, str],
    body: dict[str, Any],
    alert: bool = True,
    extra: dict[str, Any] | None = None,
) -> RecordedTrip:
    """Write the trigger and, when ``alert``, its journal row; then commit.

    ``alert`` is false for a repeat touch the caller has decided not to
    re-alert on (a decoy hammered by one agent): the touch is still recorded,
    because a decoy's hit count is the measure of whether it works, but one
    agent does not raise a hundred alerts. ``extra`` adds fields to the
    payload; the canonical fields cannot be overwritten by it.
    """
    now = datetime.now(UTC)
    trigger = HoneytokenTrigger(
        honeytoken_id=token.id,
        tenant_id=token.tenant_id,
        source_ip=source_ip,
        user_agent=user_agent,
        request_headers=headers,
        request_body=body,
        triggered_at=now,
    )
    db.add(trigger)
    if token.status == "active":
        token.status = "triggered"
    await db.flush()
    await db.refresh(trigger)

    payload: dict[str, Any] | None = None
    if alert:
        canonical = trip_payload(
            honeytoken_id=token.id,
            tenant_id=token.tenant_id,
            token_type=token.token_type,
            token_name=token.name,
            trigger_id=trigger.id,
            source_ip=source_ip,
            triggered_at=now,
        )
        payload = {**(extra or {}), **canonical}
        db.add(HoneytokenAlertOutbox(tenant_id=token.tenant_id, trigger_id=trigger.id, payload=payload))
    await db.commit()
    await db.refresh(trigger)
    return RecordedTrip(trigger=trigger, payload=payload)
