"""Per-tenant switches for response execution, under a deployment kill switch.

Playbook action execution (``AISOC_PLAYBOOK_ACTIONS_EXECUTE``) and SIEM
writeback (``AISOC_SIEM_WRITEBACK_EXECUTE``) were process-wide environment
variables. A deployment serving several customers could only let
vendor-touching execution run for all of them at once, and every change
needed a restart.

Each variable now sets a deployment **mode** and a tenant row refines it:

================  ==============================================================
``0`` (default)   Off for everyone. The kill switch: no tenant row can override.
``1``             On by default. A tenant row set to ``false`` opts that tenant out.
``per-tenant``    Off by default. A tenant row set to ``true`` opts that tenant in.
================  ==============================================================

``0`` and ``1`` mean exactly what they meant before for a tenant with no row,
so no existing install changes behaviour. Every change to a row is audited.

This module decides only whether execution is *permitted*. Governance (the
tenant's autonomy tier, the verb's capability contract, approvals) still runs
afterwards and can still hold an action this permits; it can never run one
this refuses.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Final, Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

Switch = Literal["playbook_actions_execute", "siem_writeback_execute"]
Mode = Literal["off", "on", "per-tenant"]

#: The deployment variable behind each switch.
SWITCH_ENV: Final[dict[str, str]] = {
    "playbook_actions_execute": "AISOC_PLAYBOOK_ACTIONS_EXECUTE",
    "siem_writeback_execute": "AISOC_SIEM_WRITEBACK_EXECUTE",
}

_ON: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})
_PER_TENANT: Final[frozenset[str]] = frozenset({"per-tenant", "per_tenant", "tenant"})


def deployment_mode(switch: Switch) -> Mode:
    """The deployment's mode for ``switch``. Anything unrecognised is off."""
    raw = os.getenv(SWITCH_ENV[switch], "0").strip().lower()
    if raw in _ON:
        return "on"
    if raw in _PER_TENANT:
        return "per-tenant"
    return "off"


def resolve(mode: Mode, tenant_value: bool | None) -> bool:
    """Combine the deployment mode with the tenant's own setting (``None`` = no setting)."""
    if mode == "off":
        return False
    if mode == "on":
        return tenant_value is not False
    return tenant_value is True


@dataclass(frozen=True)
class TenantSwitches:
    playbook_actions_execute: bool | None = None
    siem_writeback_execute: bool | None = None


async def load(db: AsyncSession, tenant_id: uuid.UUID) -> TenantSwitches:
    row = (
        await db.execute(
            text("SELECT playbook_actions_execute, siem_writeback_execute FROM tenant_execution_switches WHERE tenant_id = :tenant_id"),
            {"tenant_id": tenant_id},
        )
    ).fetchone()
    if row is None:
        return TenantSwitches()
    return TenantSwitches(playbook_actions_execute=row[0], siem_writeback_execute=row[1])


async def execution_permitted(db: AsyncSession, tenant_id: uuid.UUID, switch: Switch) -> bool:
    """Whether ``switch`` lets this tenant's execution reach a vendor.

    The tenant row is read only when the deployment mode leaves it a say, so
    the default install (mode off) costs no query.
    """
    mode = deployment_mode(switch)
    if mode == "off":
        return False
    switches = await load(db, tenant_id)
    return resolve(mode, getattr(switches, switch))


async def store(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    updated_by: uuid.UUID | None,
    values: dict[str, bool | None],
) -> TenantSwitches:
    """Upsert the given columns for ``tenant_id``; columns not named are left alone."""
    unknown = set(values) - set(SWITCH_ENV)
    if unknown:
        raise ValueError(f"unknown execution switch: {sorted(unknown)}")
    current = await load(db, tenant_id)
    merged = {
        "playbook_actions_execute": current.playbook_actions_execute,
        "siem_writeback_execute": current.siem_writeback_execute,
        **values,
    }
    await db.execute(
        text(
            """
            INSERT INTO tenant_execution_switches
                (tenant_id, playbook_actions_execute, siem_writeback_execute, updated_by, updated_at)
            VALUES (:tenant_id, :playbook, :siem, :updated_by, now())
            ON CONFLICT (tenant_id) DO UPDATE SET
                playbook_actions_execute = EXCLUDED.playbook_actions_execute,
                siem_writeback_execute = EXCLUDED.siem_writeback_execute,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            """
        ),
        {
            "tenant_id": tenant_id,
            "playbook": merged["playbook_actions_execute"],
            "siem": merged["siem_writeback_execute"],
            "updated_by": updated_by,
        },
    )
    return TenantSwitches(**merged)
