"""What a connector's credential is for, and the refusal when it is not enough.

A connector row holds one credential, and before ``credential_role`` every verb
its vendor executor implemented could be dispatched with it: the account an
operator created to pull alerts was also the account that isolated hosts.
Each row now says which it is:

* ``telemetry``: read-only verbs only.
* ``response``: every verb its executor implements (the behaviour of every
  row before migration 204, which keeps existing rows on it).

Separate credentials are two rows for the same vendor: a ``telemetry`` one
holding the read-only account and a ``response`` one holding the account with
response permissions. Selection skips the first for a response verb and takes
the second.

Which verbs are read-only is the action registry's classification, asked of
the actions service through :func:`actions_client.read_only_capabilities`,
never a copy kept here. That call fails closed: an unreachable registry
refuses a telemetry credential for every verb rather than guessing.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Any

CREDENTIAL_ROLES = ("telemetry", "response")

#: Where the machine-readable permission contracts live. The source is
#: ``docs/security/connector-least-privilege.md``; this file is the part of it a
#: diagnostic can quote, and ``tests/test_connector_permission_contracts.py``
#: keeps the two in agreement.
CONTRACTS_PATH = Path(__file__).resolve().parents[1] / "data" / "connector_permission_contracts.json"


class CredentialRoleRefused(RuntimeError):
    """Every connector able to perform a response verb holds a telemetry credential."""

    def __init__(self, capability: str, connectors: Iterable[Any]) -> None:
        self.capability = capability
        self.connectors = list(connectors)
        super().__init__(refusal_diagnostic(capability, self.connectors))


@lru_cache(maxsize=1)
def permission_contracts() -> dict[str, Any]:
    return json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))


def response_permissions_for(connector_type: str) -> list[str]:
    """What the vendor must grant for response verbs, where documented. Empty when not."""
    for contract in permission_contracts()["contracts"]:
        if connector_type in contract["connector_types"]:
            return list(contract["response"])
    return []


def permits(role: str, capability: str, read_only: frozenset[str]) -> bool:
    """Whether a credential in ``role`` may perform ``capability``.

    An unknown role permits only reads: a value nothing recognises must not
    mean the permissive one.
    """
    if role == "response":
        return True
    return capability in read_only


def refusal_diagnostic(capability: str, connectors: list[Any]) -> str:
    """What was refused, why, and the two ways to fix it."""
    named = ", ".join(f"{c.name} ({c.connector_type})" for c in connectors)
    needed = []
    for connector_type in sorted({c.connector_type for c in connectors}):
        permissions = response_permissions_for(connector_type)
        if permissions:
            needed.append(f"{connector_type}: {'; '.join(permissions)}")
    vendor_part = (
        " The vendor permissions it needs: " + " | ".join(needed) + "."
        if needed
        else " Grant only the permissions that verb needs; see docs/security/connector-least-privilege.md."
    )
    return (
        f"'{capability}' changes the estate, and every connector that could perform it holds a telemetry-only "
        f"credential ({named}). Either add a connector for the same vendor whose credential has response permissions "
        f"and set its credential_role to 'response', or change this connector's credential and role." + vendor_part
    )
