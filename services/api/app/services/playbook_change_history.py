"""Record confirmed playbook changes in the tenant's audit history (#2705).

Playbooks are saved by ``services/agents``, which holds no tenant database
session, so the change is recorded there first and delivered here afterwards
(``services/agents/app/playbook/change_relay.py``). This module writes one
audit event per delivered entry.

**Idempotent by entry ID.** A delivery whose response was lost is sent again
with the same entry ID. The entry ID is stored in the event's ``changes``, and
an entry already recorded for the tenant is acknowledged without a second
event. A transaction-scoped advisory lock on the entry ID makes two
deliveries of one entry that arrive together record it once.

**Identifiers only.** The event names the playbook, the operation, the
revision and the request. The definition, step inputs and free text stay with
the playbook, so the audit log never becomes a second copy of them.

**The operator is checked, not trusted.** The agents service sends the user
ID from a verified console token, but a user can be deleted between the change
and its delivery, or belong to another tenant if something upstream went
wrong. The event names the user only when that user exists in this tenant;
otherwise it records no user, the same as a change made with a service key.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.tenant import User
from app.services.audit import emit_audit

Operation = Literal["create", "update", "delete"]

#: The audit action for each confirmed operation. Deliberately not the
#: request middleware's ``playbooks:create`` labels: those record that a
#: request arrived through the API proxy, these that a change was saved,
#: whichever route the operator used.
ACTIONS: dict[str, str] = {
    "create": "playbook.created",
    "update": "playbook.updated",
    "delete": "playbook.deleted",
}


async def record_change(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    entry_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    playbook_id: str,
    operation: Operation,
    revision: int,
    request_id: str | None,
    occurred_at: datetime,
) -> bool:
    """Write the audit event for one change. False if the entry was already recorded.

    The caller sets the tenant's RLS context and owns the transaction.
    """
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"playbook-change:{entry_id}"})
    existing = await db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.tenant_id == tenant_id,
            AuditLog.resource == "playbook",
            AuditLog.changes["entry_id"].astext == str(entry_id),
        )
    )
    if existing:
        return False

    actor: uuid.UUID | None = None
    if actor_id is not None:
        actor = await db.scalar(select(User.id).where(User.id == actor_id, User.tenant_id == tenant_id))

    await emit_audit(
        db=db,
        tenant_id=tenant_id,
        actor_id=actor,
        action=ACTIONS[operation],
        resource="playbook",
        resource_id=playbook_id,
        changes={
            "entry_id": str(entry_id),
            "operation": operation,
            "revision": revision,
            "request_id": request_id,
            "occurred_at": occurred_at.isoformat(),
        },
    )
    return True
