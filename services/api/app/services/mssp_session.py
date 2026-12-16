"""Delegated sessions: an MSSP parent's user acting inside one child tenant.

The console's tenant switcher used to change a header the API never read.
An MSSP analyst switched to a customer, the top bar showed the customer's
name, and every read and every action still ran against the parent tenant:
an alert closed "in" the child was closed in the parent. The tenant was a
caller-supplied claim, and the API was right to ignore it.

The authority to act in a child already exists as data: an
``mssp_delegations`` row says which parent may act in which child, with
which role, until when, and whether it has been revoked. Nothing turned it
into a session. This module does, and the tenant still comes only from a
verified credential:

* ``POST /api/v1/mssp/children/{child_id}/session`` checks the delegation and
  mints a token pair whose ``tenant_id`` is the child and whose ``dlg`` claim
  names the delegation.
* Every request carrying such a token re-checks the delegation
  (:func:`active_delegation`), so revoking or expiring it ends the session on
  the next request, not when the token runs out.
* Refresh re-checks it too, and mints another delegated pair, so a refresh
  can never turn a delegated session back into the parent's.

The role inside the child is the delegation's ``granted_role``, and only if
the user's own role could have granted it, so a delegation never lifts a
user above what they hold at home.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.role_grants import RoleGrantDenied, authorize_role_grant
from app.models.mssp import MSSPDelegation
from app.models.tenant import Tenant, User

#: Claim naming the delegation a token acts under.
DELEGATION_CLAIM = "dlg"
#: Claim naming the tenant the delegated user belongs to.
HOME_TENANT_CLAIM = "home_tenant_id"


class DelegationRefused(Exception):
    """No usable delegation. The message is safe to return to the caller."""


async def active_delegation(
    db: AsyncSession,
    *,
    user: User,
    child_tenant_id: uuid.UUID,
    delegation_id: uuid.UUID | None = None,
) -> MSSPDelegation:
    """The delegation that lets ``user`` act in ``child_tenant_id`` right now.

    With ``delegation_id`` the check is for that row (a token in use); without
    it, the newest usable row is chosen (starting a session). Raises
    :class:`DelegationRefused` when there is none, and for every reason the
    same way, so a caller cannot learn which tenants exist.
    """
    now = datetime.now(UTC)
    query = select(MSSPDelegation).where(
        MSSPDelegation.parent_tenant_id == user.tenant_id,
        MSSPDelegation.child_tenant_id == child_tenant_id,
        MSSPDelegation.revoked_at.is_(None),
    )
    if delegation_id is not None:
        query = query.where(MSSPDelegation.id == delegation_id)
    rows = (await db.execute(query.order_by(MSSPDelegation.created_at.desc()))).scalars().all()
    usable = [row for row in rows if row.expires_at is None or _aware(row.expires_at) > now]
    if not usable:
        raise DelegationRefused("no active delegation to that tenant")

    # Still a child of this parent: a tenant moved out of the portfolio keeps
    # its old delegation rows until someone revokes them.
    child = await db.get(Tenant, child_tenant_id)
    if child is None or child.parent_tenant_id != user.tenant_id:
        raise DelegationRefused("no active delegation to that tenant")

    delegation = usable[0]
    try:
        authorize_role_grant(granter_role=user.role, requested_role=delegation.granted_role)
    except RoleGrantDenied as exc:
        raise DelegationRefused(f"the delegation grants {delegation.granted_role!r}, which your own role does not cover") from exc
    return delegation


def delegated_claims(user: User, delegation: MSSPDelegation) -> dict[str, Any]:
    """Token claims for ``user`` acting under ``delegation``."""
    return {
        "sub": str(user.id),
        "tenant_id": str(delegation.child_tenant_id),
        "role": delegation.granted_role,
        "email": user.email,
        DELEGATION_CLAIM: str(delegation.id),
        HOME_TENANT_CLAIM: str(user.tenant_id),
    }


def delegation_of(payload: dict[str, Any]) -> tuple[uuid.UUID, uuid.UUID] | None:
    """``(delegation_id, child_tenant_id)`` from a token, or ``None`` for an ordinary one.

    A token that names a delegation but carries an unreadable id is refused
    rather than read as an ordinary token: it would otherwise act in the
    user's home tenant while the console believed it was in the child.
    """
    raw = payload.get(DELEGATION_CLAIM)
    if raw is None:
        return None
    try:
        return uuid.UUID(str(raw)), uuid.UUID(str(payload.get("tenant_id")))
    except ValueError as exc:
        raise DelegationRefused("malformed delegated token") from exc


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
