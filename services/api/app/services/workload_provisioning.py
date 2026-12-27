"""Per-service workload identities, provisioned at installation.

Why this exists
---------------
Workload identities could be minted, but only by an administrator, one at a
time, after the stack was up, so every deployment kept running on the one
shared service token: no attribution, no per-service scope, no rotation that
did not restart everything. This makes a per-service identity what an install
starts with.

How the two halves meet
-----------------------
``scripts/ensure_env.py`` generates each service's secret on the host and
hands it only to that service. The API is given the *public half* of each,
in ``AISOC_WORKLOAD_IDENTITIES``::

    agents:aisoc_wl_1a2b3c4:<sha256 hex of the secret>

so the API never holds a calling service's secret, and this module records a
row for each declared credential when the API starts. Recording is
idempotent and deliberately conservative:

* A digest that already belongs to a row, current or superseded, is left
  alone. That covers a restart and a rotation the ``.env`` already reflects.
* A digest that belongs to a **revoked** row is never brought back. An
  operator who revoked a credential meant it; restarting the API must not
  undo that. The log says how to issue a replacement.
* A service that already has an active provisioned identity with a
  different secret is left alone too, and logged: that is a ``.env`` out of
  step with a rotation, and minting a second identity for it would leave two
  live credentials where the operator believes there is one.

Each provisioned identity is deployment-wide (``all_tenants``), because the
services provisioned here work for every tenant, and carries only the scopes
listed in :data:`PROVISIONED_SCOPES` for its service. A service with no entry
there is refused rather than given a default: an unlisted scope set is not a
minimum.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import ROLE_PERMISSIONS
from app.models.enterprise_iam import WorkloadIdentity
from app.services.workload_identity import WORKLOAD_KEY_PREFIX

logger = logging.getLogger("aisoc.workload_provisioning")

#: Where the API reads the declared credentials from.
DECLARATIONS_VAR = "AISOC_WORKLOAD_IDENTITIES"

#: Written on every row this module creates, and how it recognises its own.
PROVISIONED_DESCRIPTION = "Provisioned at installation"

#: The scopes each provisioned service is given, and the only services that
#: can be provisioned.
#:
#: ``agents`` gets exactly what the shared token's ``api_service`` role
#: confers today and nothing more: moving it to its own credential changes
#: who it is, not what it may do. A narrower set for the agents worker is a
#: change to make with its call sites in view, not as a side effect of this.
#:
#: ``actions`` calls the API for one thing: putting a ChatOps verification
#: prompt and its reply on the case timeline. ``cases:note`` is the narrowest
#: permission that route accepts; it cannot edit, assign or close a case.
PROVISIONED_SCOPES: dict[str, tuple[str, ...]] = {
    "agents": tuple(sorted(ROLE_PERMISSIONS["api_service"])),
    "actions": ("cases:note",),
}

_DECLARATION = re.compile(
    rf"^(?P<service>[a-z][a-z0-9-]*):(?P<prefix>{re.escape(WORKLOAD_KEY_PREFIX)}[0-9a-f]{{7}}):(?P<digest>[0-9a-f]{{64}})$"
)


@dataclass(frozen=True)
class Declaration:
    service: str
    prefix: str
    digest: str


class DeclarationError(ValueError):
    """A declaration that cannot be honoured. The API refuses to start on one."""


def parse_declarations(raw: str | None) -> list[Declaration]:
    """The declared credentials, or an error naming the first bad entry.

    Empty means "nothing declared", which is every install that predates this
    and every deployment that mints identities by hand. A malformed entry is
    an error rather than a skip: a skipped entry is a service that silently
    falls back to whatever credential it had.
    """
    out: list[Declaration] = []
    seen: set[str] = set()
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        match = _DECLARATION.match(entry)
        if not match:
            # The entry carries a digest, never a secret, but say only its
            # service name: there is no reason to echo the rest.
            service_name = entry.split(":", 1)[0]
            expected = f"service:{WORKLOAD_KEY_PREFIX}xxxxxxx:<sha256 hex>"
            raise DeclarationError(f"{DECLARATIONS_VAR}: malformed entry for {service_name!r}; expected {expected}")
        service = match.group("service")
        if service not in PROVISIONED_SCOPES:
            raise DeclarationError(
                f"{DECLARATIONS_VAR}: no provisioned scope set for service {service!r}; known: {', '.join(sorted(PROVISIONED_SCOPES))}"
            )
        if service in seen:
            raise DeclarationError(f"{DECLARATIONS_VAR}: service {service!r} is declared twice")
        seen.add(service)
        out.append(Declaration(service=service, prefix=match.group("prefix"), digest=match.group("digest")))
    return out


async def provision(db: AsyncSession, declarations: list[Declaration]) -> dict[str, str]:
    """Record a row for each declaration that needs one. Returns ``service -> outcome``.

    Outcomes: ``created``, ``present``, ``revoked`` (a revoked credential was
    declared and was not restored) and ``superseded`` (the service already has
    an active provisioned identity with another secret).
    """
    outcomes: dict[str, str] = {}
    for decl in declarations:
        owner = (
            (
                await db.execute(
                    select(WorkloadIdentity).where(
                        or_(WorkloadIdentity.secret_hash == decl.digest, WorkloadIdentity.previous_hash == decl.digest)
                    )
                )
            )
            .scalars()
            .first()
        )
        if owner is not None:
            if owner.revoked_at is not None:
                logger.error(
                    "workload_provisioning.revoked_identity_declared service=%s identity=%s "
                    "remedy='empty the service entry in .env and run make up to issue a replacement'",
                    decl.service,
                    owner.id,
                )
                outcomes[decl.service] = "revoked"
            else:
                outcomes[decl.service] = "present"
            continue

        active = (
            (
                await db.execute(
                    select(WorkloadIdentity).where(
                        WorkloadIdentity.service == decl.service,
                        WorkloadIdentity.description == PROVISIONED_DESCRIPTION,
                        WorkloadIdentity.revoked_at.is_(None),
                    )
                )
            )
            .scalars()
            .first()
        )
        if active is not None:
            logger.warning(
                "workload_provisioning.declared_identity_differs service=%s active_identity=%s "
                "remedy='update the service entry in .env after a rotation, or revoke the active identity'",
                decl.service,
                active.id,
            )
            outcomes[decl.service] = "superseded"
            continue

        db.add(
            WorkloadIdentity(
                service=decl.service,
                description=PROVISIONED_DESCRIPTION,
                scopes=list(PROVISIONED_SCOPES[decl.service]),
                secret_hash=decl.digest,
                secret_prefix=decl.prefix,
                all_tenants=True,
                tenant_ids=None,
            )
        )
        await db.flush()
        logger.info("workload_provisioning.created service=%s", decl.service)
        outcomes[decl.service] = "created"
    await db.commit()
    return outcomes


async def provision_from_environment(db: AsyncSession) -> dict[str, str]:
    """Provision what ``AISOC_WORKLOAD_IDENTITIES`` declares."""
    return await provision(db, parse_declarations(os.getenv(DECLARATIONS_VAR)))
