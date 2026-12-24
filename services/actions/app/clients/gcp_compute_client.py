"""GCP Compute Engine calls for workload containment and evidence snapshots.

Authenticated exactly like `GCPIAMClient` (a service-account key, exchanged
for a `cloud-platform` token), so a tenant that already configured the GCP
identity arms configures nothing new; the key needs Compute permissions
(`compute.instances.get`, `compute.instances.setTags`,
`compute.firewalls.list`, `compute.disks.createSnapshot`).

How a GCP VM is quarantined
---------------------------
Compute Engine has no "isolate this instance" call. The documented way to
cut one VM off is a network tag that firewall rules deny. So quarantine adds
a tag, and **refuses** unless the project already has an enabled DENY rule
for that tag in both directions: tagging a VM that no rule targets would be
reported as containment while the VM kept talking. Creating the firewall
rules is left to the operator on purpose; a response arm that rewrites a
project's firewall is a much larger authority than one that tags a VM.

The tags the instance had are returned, because release puts them back and
nothing else records them.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from app.clients.gcp_iam_client import GCPAPIError, GCPIAMClient

_COMPUTE_BASE = "https://compute.googleapis.com/compute/v1"

#: `projects/<p>/zones/<z>/instances/<name>`, the instance's resource path.
_INSTANCE = re.compile(r"^projects/([a-z][-a-z0-9]{4,28}[a-z0-9])/zones/([a-z0-9-]+)/instances/([a-z]([-a-z0-9]{0,61}[a-z0-9])?)$")


def parse_instance(target: str) -> tuple[str, str, str]:
    """`(project, zone, name)` from an instance resource path, or `ValueError`."""
    match = _INSTANCE.match(target.strip().removeprefix("https://www.googleapis.com/compute/v1/").removeprefix(_COMPUTE_BASE + "/"))
    if not match:
        raise ValueError(f"expected projects/<project>/zones/<zone>/instances/<name>, got {target!r}")
    return match.group(1), match.group(2), match.group(3)


class GCPComputeClient(GCPIAMClient):
    """Compute Engine v1 over REST."""

    def __init__(self, service_account_key: str | dict, *, timeout: float = 30.0, base_url: str | None = None) -> None:
        super().__init__(service_account_key, timeout=timeout, base_url=base_url or _COMPUTE_BASE)

    async def get_instance(self, target: str) -> dict[str, Any]:
        project, zone, name = parse_instance(target)
        return await self._request("GET", f"/projects/{project}/zones/{zone}/instances/{name}")

    async def deny_rules_for_tag(self, project: str, tag: str) -> dict[str, list[str]]:
        """Enabled DENY firewall rules that target `tag`, by direction."""
        query = urllib.parse.urlencode({"filter": "disabled = false"})
        body = await self._request("GET", f"/projects/{project}/global/firewalls?{query}")
        out: dict[str, list[str]] = {"INGRESS": [], "EGRESS": []}
        for rule in body.get("items", []):
            if rule.get("disabled") or not rule.get("denied"):
                continue
            if tag in (rule.get("targetTags") or []):
                out.setdefault(rule.get("direction", "INGRESS"), []).append(str(rule.get("name")))
        return out

    async def set_tags(self, target: str, items: list[str], fingerprint: str) -> dict[str, Any]:
        project, zone, name = parse_instance(target)
        return await self._request(
            "POST",
            f"/projects/{project}/zones/{zone}/instances/{name}/setTags",
            json_body={"items": items, "fingerprint": fingerprint},
        )

    async def quarantine(self, target: str, tag: str) -> dict[str, Any]:
        project, _zone, _name = parse_instance(target)
        rules = await self.deny_rules_for_tag(project, tag)
        if not rules.get("INGRESS") or not rules.get("EGRESS"):
            raise GCPAPIError(
                f"no enabled DENY firewall rule targets tag {tag!r} in project {project} "
                f"(ingress: {rules.get('INGRESS') or 'none'}, egress: {rules.get('EGRESS') or 'none'}); "
                "tagging the instance would not isolate it, so nothing was changed"
            )
        instance = await self.get_instance(target)
        tags = instance.get("tags") or {}
        previous = list(tags.get("items") or [])
        if tag in previous:
            return {"instance": target, "already_quarantined": True, "previous_tags": previous, "deny_rules": rules}
        await self.set_tags(target, previous + [tag], str(tags.get("fingerprint") or ""))
        return {"instance": target, "quarantine_tag": tag, "previous_tags": previous, "deny_rules": rules}

    async def release(self, target: str, previous_tags: list[str]) -> dict[str, Any]:
        instance = await self.get_instance(target)
        fingerprint = str((instance.get("tags") or {}).get("fingerprint") or "")
        await self.set_tags(target, list(previous_tags), fingerprint)
        return {"instance": target, "tags": list(previous_tags)}

    async def snapshot_disks(self, target: str, *, label: str) -> dict[str, Any]:
        """One snapshot per attached disk, named after the instance and labelled for the action."""
        project, zone, name = parse_instance(target)
        instance = await self.get_instance(target)
        snapshots = []
        for index, disk in enumerate(instance.get("disks") or []):
            source = str(disk.get("source") or "")
            disk_name = source.rsplit("/", 1)[-1]
            if not disk_name:
                continue
            disk_zone = source.split("/zones/")[1].split("/")[0] if "/zones/" in source else zone
            snapshot_name = f"aisoc-{name}-{index}-{label}"[:63].rstrip("-")
            operation = await self._request(
                "POST",
                f"/projects/{project}/zones/{disk_zone}/disks/{disk_name}/createSnapshot",
                json_body={"name": snapshot_name, "labels": {"aisoc-evidence": label}},
            )
            snapshots.append({"disk": source, "snapshot": snapshot_name, "operation": operation.get("name")})
        if not snapshots:
            raise GCPAPIError(f"instance {target} has no attached disks to snapshot")
        return {"instance": target, "snapshots": snapshots}
