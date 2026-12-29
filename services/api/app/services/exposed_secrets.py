"""Exposed secrets an AI attack agent can find, and how each is taken away.

An agent's first minutes in an estate go on reading: a public repository, a
leaked ``.env``, a CI log. A live credential there is the next stage handed to
it. This reads the tenant's GitHub secret-scanning alerts through the governed
read (``get_secret_scanning_alerts``, read-only and automatic; GitHub is asked
not to send the literal secret) and says, for each one:

* whether an agent can reach it: GitHub found it **leaked in public**, or the
  provider still **accepts** it (``validity: active``), or both;
* what takes it away: the containment verb for that kind of secret, the
  vendor arm that performs it, what the analyst must supply (the key's id,
  and for some vendors a user or project), and whether this tenant has an
  integration for that vendor at all.

Taking one away is :func:`contain`, which goes through the same governed
dispatch as any response action and is audited by its route. Nothing here
guesses a key id from a secret it cannot see.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass(frozen=True)
class Rotation:
    vendor_id: str
    capability: str
    #: What the analyst supplies as the target, in words.
    target: str
    #: Parameters the vendor arm requires besides the target.
    requires: tuple[str, ...] = ()
    reversible: bool = True


#: Secret types as GitHub's secret-scanning patterns name them
#: (https://docs.github.com/en/code-security/secret-scanning), mapped to the
#: verb and vendor arm that take the credential away. A type not listed has
#: no verb on this platform, and says so rather than pointing at a wrong one.
ROTATIONS: dict[str, Rotation] = {
    "aws_access_key_id": Rotation("aws", "deactivate_access_key", "the access key id (AKIA...)", ("user_name",)),
    "anthropic_api_key": Rotation("anthropic", "revoke_token", "the API key's id"),
    "openai_api_key": Rotation("openai", "revoke_token", "the API key's id", ("project_id",), reversible=False),
    "github_personal_access_token": Rotation("github", "revoke_token", "the token itself", reversible=False),
    "github_oauth_access_token": Rotation("github", "revoke_token", "the token itself", reversible=False),
    "github_app_installation_access_token": Rotation("github", "revoke_token", "the token itself", reversible=False),
    "github_refresh_token": Rotation("github", "revoke_token", "the token itself", reversible=False),
}

_INTEGRATIONS_SQL = text("""
    SELECT DISTINCT connector_type
      FROM connectors
     WHERE tenant_id = CAST(:t AS uuid) AND is_enabled
""")


class ExposedSecretsError(ValueError):
    """A request that cannot be served as written."""


def classify(alert: dict[str, Any], integrations: set[str]) -> dict[str, Any]:
    """One secret-scanning alert, with whether an agent can reach it and how it is taken away."""
    secret_type = str(alert.get("secret_type") or "")
    public = alert.get("publicly_leaked") is True
    active = str(alert.get("validity") or "").lower() == "active"
    rotation = ROTATIONS.get(secret_type)
    reasons = []
    if public:
        reasons.append("leaked in public")
    if active:
        reasons.append("the provider still accepts it")
    return {
        "number": alert.get("number"),
        "secret_type": secret_type,
        "secret_type_display_name": alert.get("secret_type_display_name") or secret_type,
        "repository": alert.get("repository"),
        "html_url": alert.get("html_url"),
        "created_at": alert.get("created_at"),
        "validity": alert.get("validity") or "unknown",
        "publicly_leaked": public,
        "push_protection_bypassed": alert.get("push_protection_bypassed") is True,
        "agent_reachable": public or active,
        "why": reasons,
        "rotation": (
            {
                "vendor_id": rotation.vendor_id,
                "capability": rotation.capability,
                "target": rotation.target,
                "requires": list(rotation.requires),
                "reversible": rotation.reversible,
                "integration": rotation.vendor_id in integrations or rotation.vendor_id == "github",
            }
            if rotation
            else None
        ),
    }


def _order(item: dict[str, Any]) -> tuple[int, int, int]:
    return (not item["agent_reachable"], not item["publicly_leaked"], item["rotation"] is None)


async def hunt(db: AsyncSession, tenant_id: uuid.UUID, *, org: str) -> dict[str, Any]:
    """Read the organisation's open secret-scanning alerts and classify each one."""
    from app.services.playbook_step_dispatch import dispatch_step

    org = org.strip()
    if not org or "/" in org or len(org) > 100:
        raise ExposedSecretsError("name the GitHub organisation")
    report = await dispatch_step(
        db,
        tenant_id=tenant_id,
        capability="get_secret_scanning_alerts",
        target=org,
        params={"state": "open"},
        vendor_id="github",
        confidence=None,
        dry_run=False,
        requested_by="agentic-exposed-secrets",
    )
    if not report.executed:
        return {
            "org": org,
            "read": False,
            "status": report.status,
            "reason": f"{report.summary} {report.detail}".strip(),
            "secrets": [],
            "totals": None,
        }
    integrations = {str(r[0]) for r in (await db.execute(_INTEGRATIONS_SQL, {"t": str(tenant_id)})).all()}
    response = report.output
    alerts = [a for a in response if isinstance(a, dict)] if isinstance(response, list) else []
    secrets = sorted((classify(a, integrations) for a in alerts), key=_order)
    return {
        "org": org,
        "read": True,
        "status": report.status,
        "reason": "",
        "secrets": secrets,
        "totals": {
            "open": len(secrets),
            "agent_reachable": sum(1 for s in secrets if s["agent_reachable"]),
            "publicly_leaked": sum(1 for s in secrets if s["publicly_leaked"]),
            "active": sum(1 for s in secrets if s["validity"] == "active"),
            "with_a_verb": sum(1 for s in secrets if s["rotation"]),
        },
    }


async def contain(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    secret_type: str,
    target: str,
    params: dict[str, str],
    reason: str,
    requested_by: str,
) -> dict[str, Any]:
    """Take one exposed credential away through governed dispatch."""
    from app.services import execution_switches
    from app.services.playbook_step_dispatch import dispatch_step

    rotation = ROTATIONS.get(secret_type)
    if rotation is None:
        raise ExposedSecretsError(f"no verb on this platform takes a {secret_type!r} away; rotate it at its provider")
    missing = [k for k in rotation.requires if not str(params.get(k) or "").strip()]
    if missing:
        raise ExposedSecretsError(f"{rotation.vendor_id} needs {', '.join(missing)} as well as {rotation.target}")
    if not target.strip():
        raise ExposedSecretsError(f"name {rotation.target}")
    call_params: dict[str, Any] = {k: params[k] for k in rotation.requires}
    call_params["reason"] = reason
    report = await dispatch_step(
        db,
        tenant_id=tenant_id,
        capability=rotation.capability,
        target=target.strip(),
        params=call_params,
        vendor_id=rotation.vendor_id,
        confidence=None,
        dry_run=not await execution_switches.execution_permitted(db, tenant_id, "playbook_actions_execute"),
        requested_by=requested_by,
    )
    return {
        "secret_type": secret_type,
        "vendor_id": rotation.vendor_id,
        "capability": rotation.capability,
        "status": report.status,
        "executed": report.executed,
        "summary": report.summary,
        "detail": report.detail,
        "reversible": rotation.reversible,
    }
