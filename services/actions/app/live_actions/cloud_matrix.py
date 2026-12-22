"""Cloud containment parity: the same response, on AWS, Azure and GCP.

An analyst responding to a cloud incident thinks in outcomes (stop this key,
cut this VM off, end these sessions, keep the disk) rather than in each
provider's verbs. This names, per outcome and per cloud, the registered verb
that does it, and says plainly where a cloud has no equivalent and why.

Every cell is resolved against the registered executors when the matrix is
served (`resolve_matrix` takes the registered `(vendor, verb)` pairs), so a
cell is available only if an executor for that vendor and verb is
registered. `apps/docs/docs/features/cloud-containment.md` carries the same
table, and `services/actions/tests/test_cloud_matrix.py` fails when the two disagree.

This module is vendored into the API (`app/_vendor/action_contracts/`) by
`scripts/sync_vendored_action_contracts.py`, which is why it imports nothing
but the contracts beside it: the API resolves the matrix from the actions
service's discovery response rather than through a route of its own.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .capability_contracts import CAPABILITY_CONTRACTS

CLOUDS: tuple[str, ...] = ("aws", "azure", "gcp")


@dataclass(frozen=True)
class Cell:
    vendor_id: str | None
    capability: str | None
    how: str


@dataclass(frozen=True)
class Outcome:
    key: str
    label: str
    cells: dict[str, Cell]


MATRIX: tuple[Outcome, ...] = (
    Outcome(
        "disable_key",
        "Disable a long-lived key",
        {
            "aws": Cell("aws", "deactivate_access_key", "IAM access key set to Inactive; reactivate_access_key reverses it"),
            "azure": Cell(
                "azure_entra",
                "revoke_token",
                "Removes one client secret from a service principal. "
                "Entra cannot disable a secret, only delete it, so this is not reversible",
            ),
            "gcp": Cell(
                "gcp", "revoke_token", "Service-account key disabled, not deleted; restore_token re-enables it as its own approved action"
            ),
        },
    ),
    Outcome(
        "isolate_workload",
        "Isolate a workload from the network",
        {
            "aws": Cell("aws", "quarantine_instance", "Security groups replaced by a quarantine group; the previous groups are returned"),
            "azure": Cell(
                "azure",
                "quarantine_instance",
                "Every interface pointed at a deny-all NSG, refused unless that NSG denies all traffic; the previous NSGs are returned",
            ),
            "gcp": Cell(
                "gcp",
                "quarantine_instance",
                "Quarantine network tag added, refused unless enabled DENY firewall rules "
                "target it both ways; the previous tags are returned",
            ),
        },
    ),
    Outcome(
        "release_workload",
        "Release an isolated workload",
        {
            "aws": Cell("aws", "release_instance", "Named security groups restored"),
            "azure": Cell("azure", "release_instance", "Each interface's recorded NSG restored, or removed where it had none"),
            "gcp": Cell("gcp", "release_instance", "Recorded network tags restored"),
        },
    ),
    Outcome(
        "revoke_sessions",
        "End active sessions",
        {
            "aws": Cell("aws", "revoke_role_sessions", "Denies every credential a role issued before now (aws:TokenIssueTime)"),
            "azure": Cell("azure_entra", "revoke_session", "Revokes a user's sign-in sessions and refresh tokens"),
            "gcp": Cell(
                "google_workspace",
                "revoke_session",
                "Google user sessions live in Workspace or Cloud Identity. A service account has no session to end: disable it instead",
            ),
        },
    ),
    Outcome(
        "disable_identity",
        "Disable an identity",
        {
            "aws": Cell("aws", "disable_user", "AWSDenyAll attached to the IAM user; enable_user detaches it"),
            "azure": Cell(
                "azure_entra", "disable_service_identity", "Service principal set to accountEnabled=false (disable_user for people)"
            ),
            "gcp": Cell("gcp", "disable_service_identity", "Service account disabled; enable_service_identity reverses it"),
        },
    ),
    Outcome(
        "snapshot_disks",
        "Preserve disks as evidence",
        {
            "aws": Cell("aws", "snapshot_disks", "One EBS snapshot per attached volume, tagged aisoc-evidence"),
            "azure": Cell("azure", "snapshot_disks", "One managed-disk snapshot per attached disk, tagged aisoc-evidence"),
            "gcp": Cell("gcp", "snapshot_disks", "One snapshot per attached persistent disk, labelled aisoc-evidence"),
        },
    ),
)


def resolve_matrix(registered: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """The matrix with each cell marked available when its `(vendor, verb)` is registered."""
    pairs = set(registered)
    rows = []
    for outcome in MATRIX:
        cells = {}
        for cloud in CLOUDS:
            cell = outcome.cells[cloud]
            available = bool(cell.capability and cell.vendor_id and (cell.vendor_id, cell.capability) in pairs)
            contract = CAPABILITY_CONTRACTS.get(cell.capability or "")
            cells[cloud] = {
                "vendor_id": cell.vendor_id,
                "capability": cell.capability,
                "available": available,
                "how": cell.how,
                "approval": contract.approval.value if contract else None,
                "reversal": contract.reversal.value if contract else None,
                "reverse_capability": (contract.reverse_capability or None) if contract else None,
            }
        rows.append({"key": outcome.key, "label": outcome.label, "cells": cells})
    return {"clouds": list(CLOUDS), "outcomes": rows}


def matrix_gaps(registered: Iterable[tuple[str, str]]) -> list[str]:
    """Declared cells with no registered executor, as `outcome/cloud: vendor.verb`.

    Called at startup, after the built-in executors register: a cell the
    matrix promises and the registry lacks means a vendor module did not
    load, and the console would show that outcome as unavailable without
    anyone being told why.
    """
    pairs = set(registered)
    return [
        f"{outcome.key}/{cloud}: {cell.vendor_id}.{cell.capability}"
        for outcome in MATRIX
        for cloud, cell in outcome.cells.items()
        if cell.capability and cell.vendor_id and (cell.vendor_id, cell.capability) not in pairs
    ]


def render_markdown() -> str:
    """The table `apps/docs/docs/features/cloud-containment.md` must carry, verb by verb."""
    lines = ["| Outcome | AWS | Azure | GCP |", "|---|---|---|---|"]
    for outcome in MATRIX:
        cells = []
        for cloud in CLOUDS:
            c = outcome.cells[cloud]
            cells.append(f"`{c.capability}` ({c.vendor_id})" if c.capability else "not offered")
        lines.append(f"| {outcome.label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)
