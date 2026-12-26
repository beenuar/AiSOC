"""The tenant's credentials for one approved action, resolved when it is decided.

An approval waits in a queue for minutes or hours, so nothing secret is put
in it. When the approver decides, this finds the tenant's enabled connector
for a vendor that implements the verb (or the one the proposal pinned),
decrypts it, and hands ``{"vendor_id", "auth_config"}`` to the actions
service for that one execution.

Without this, an approved proposal reached its executor with only the
proposal's parameters, every credentialed executor took its simulation
branch, and the action record read "Simulation mode" for an action an
analyst had approved against a tenant whose integration was configured.

The connector choice is the playbook dispatch's own
(``_pick_connector``/``_executor_for``), so a downscope that keeps a verb off
a connector holds here too.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.security.credential_vault import CredentialVaultError, get_vault
from app.services import actions_client
from app.services.connector_credential_role import CredentialRoleRefused
from app.services.playbook_step_dispatch import _executor_for, _operational_config, _pick_connector


class CredentialsUnavailable(RuntimeError):
    """A configured integration exists and its credentials could not be used."""


async def resolve_action_credentials(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    capability: str,
    pinned_vendor: str = "",
) -> dict[str, Any] | None:
    """``{"vendor_id", "auth_config"}``, or ``None`` when no integration performs it.

    ``None`` is not an error: the executor then reports a simulation that
    names what to configure, which is true. An undecryptable credential is an
    error, because running the action without it would be recorded as a
    vendor refusal and send the operator to the wrong console.
    """
    implementers = await actions_client.vendors_for_capability(capability)
    if not implementers:
        return None
    try:
        connector = await _pick_connector(db, tenant_id=tenant_id, capability=capability, implementers=implementers, pinned=pinned_vendor)
    except CredentialRoleRefused as exc:
        # A refusal, not "no integration": the action must not run as a
        # simulation that implies nothing was configured.
        raise CredentialsUnavailable(str(exc)) from exc
    if connector is None:
        return None
    vendor_id = _executor_for(connector.connector_type, implementers, pinned=pinned_vendor)
    try:
        auth_config = get_vault().decrypt_dict(connector.auth_config or {})
    except CredentialVaultError as exc:
        raise CredentialsUnavailable(f"credentials for {vendor_id} could not be decrypted") from exc
    auth_config.update(_operational_config(connector))
    return {"vendor_id": vendor_id, "auth_config": auth_config}
