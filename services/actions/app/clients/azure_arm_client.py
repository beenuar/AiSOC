"""Azure Resource Manager calls for workload containment and evidence snapshots.

Uses the same app registration as the Entra identity arms (tenant, client id,
secret) with the Resource Manager scope, so the app needs an Azure RBAC role
on the subscription (Network Contributor and Disk Snapshot Contributor, or
Contributor) as well as its Graph permissions.

How an Azure VM is quarantined
------------------------------
Each network interface on the VM is pointed at a quarantine network security
group that the operator created with deny-all rules. The NSG each interface
had before is returned, interface by interface, because release puts them
back and nothing else records them (an interface with no NSG is recorded as
`None` and released to none). The quarantine NSG is read first and the call
refuses unless it denies all inbound and outbound traffic at a priority
above anything else in it: pointing a VM at a group that allows traffic
would be reported as containment while the VM kept talking.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_AUTHORITY = "https://login.microsoftonline.com"
_ARM = "https://management.azure.com"
_COMPUTE_API = "2024-07-01"
_NETWORK_API = "2024-05-01"
_SNAPSHOT_API = "2024-03-02"

_VM = re.compile(r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Compute/virtualMachines/[^/]+$", re.I)


class AzureAPIError(RuntimeError):
    """Azure answered and declined. Distinct from "could not reach Azure"."""


def require_vm_id(target: str) -> str:
    target = target.strip().rstrip("/")
    if not _VM.match(target):
        raise ValueError(f"expected a VM resource id /subscriptions/.../virtualMachines/<name>, got {target!r}")
    return target


def _denies_everything(nsg: dict[str, Any]) -> bool:
    """True when the group denies all traffic both ways ahead of any allow."""
    rules = (nsg.get("properties") or {}).get("securityRules") or []

    def first_match(direction: str) -> str | None:
        ordered = sorted((r.get("properties") or {} for r in rules), key=lambda p: int(p.get("priority", 4096)))
        for p in ordered:
            if p.get("direction") != direction:
                continue
            wide = p.get("sourceAddressPrefix") in ("*", "Any") and p.get("destinationAddressPrefix") in ("*", "Any")
            if p.get("access") == "Allow":
                return "Allow"
            if p.get("access") == "Deny" and wide and p.get("destinationPortRange") in ("*", None) and p.get("protocol") in ("*", "Any"):
                return "Deny"
        return None

    return first_match("Inbound") == "Deny" and first_match("Outbound") == "Deny"


class AzureARMClient:
    def __init__(self, tenant_id: str, client_id: str, client_secret: str, *, timeout: float = 30.0, base_url: str = _ARM) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._base = base_url.rstrip("/")
        self._token: str | None = None

    async def _request(self, method: str, path: str, api_version: str, *, json_body: dict | None = None) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            if not self._token:
                resp = await client.post(
                    f"{_AUTHORITY}/{self._tenant_id}/oauth2/v2.0/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "scope": "https://management.azure.com/.default",
                    },
                )
                if resp.status_code >= 400:
                    raise AzureAPIError(f"Azure token request failed with HTTP {resp.status_code}")
                self._token = resp.json()["access_token"]
            response = await client.request(
                method,
                f"{self._base}{path}",
                params={"api-version": api_version},
                headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
                json=json_body,
            )
        if response.status_code >= 400:
            try:
                message = (response.json().get("error") or {}).get("message") or response.text[:300]
            except ValueError:
                message = response.text[:300]
            raise AzureAPIError(f"Azure {method} {path} failed with HTTP {response.status_code}: {message}")
        return response.json() if response.content else {}

    async def get_vm(self, vm_id: str) -> dict[str, Any]:
        return await self._request("GET", require_vm_id(vm_id), _COMPUTE_API)

    async def _nics(self, vm_id: str) -> list[str]:
        vm = await self.get_vm(vm_id)
        return [
            str(n["id"]) for n in ((vm.get("properties") or {}).get("networkProfile") or {}).get("networkInterfaces") or [] if n.get("id")
        ]

    async def _set_nic_nsg(self, nic_id: str, nsg_id: str | None) -> dict[str, Any]:
        nic = await self._request("GET", nic_id, _NETWORK_API)
        props = dict(nic.get("properties") or {})
        if nsg_id:
            props["networkSecurityGroup"] = {"id": nsg_id}
        else:
            props.pop("networkSecurityGroup", None)
        body = {"location": nic.get("location"), "tags": nic.get("tags") or {}, "properties": props}
        return await self._request("PUT", nic_id, _NETWORK_API, json_body=body)

    async def quarantine(self, vm_id: str, quarantine_nsg_id: str) -> dict[str, Any]:
        nsg = await self._request("GET", quarantine_nsg_id, _NETWORK_API)
        if not _denies_everything(nsg):
            raise AzureAPIError(
                f"network security group {quarantine_nsg_id} does not deny all inbound and outbound traffic ahead of "
                "every allow rule; attaching it would not isolate the VM, so nothing was changed"
            )
        nics = await self._nics(vm_id)
        if not nics:
            raise AzureAPIError(f"VM {vm_id} has no network interfaces")
        previous: dict[str, str | None] = {}
        for nic_id in nics:
            nic = await self._request("GET", nic_id, _NETWORK_API)
            previous[nic_id] = ((nic.get("properties") or {}).get("networkSecurityGroup") or {}).get("id")
        for nic_id in nics:
            await self._set_nic_nsg(nic_id, quarantine_nsg_id)
        return {"vm": vm_id, "quarantine_nsg": quarantine_nsg_id, "previous_network_security_groups": previous}

    async def release(self, vm_id: str, previous: dict[str, str | None]) -> dict[str, Any]:
        nics = await self._nics(vm_id)
        unknown = [n for n in nics if n not in previous]
        if unknown:
            raise AzureAPIError(f"no recorded network security group for interfaces {unknown}; refusing to guess what to restore")
        for nic_id in nics:
            await self._set_nic_nsg(nic_id, previous[nic_id])
        return {"vm": vm_id, "restored": {n: previous[n] for n in nics}}

    async def snapshot_disks(self, vm_id: str, *, label: str) -> dict[str, Any]:
        vm = await self.get_vm(vm_id)
        location = vm.get("location")
        storage = (vm.get("properties") or {}).get("storageProfile") or {}
        disks = [((storage.get("osDisk") or {}).get("managedDisk") or {}).get("id")]
        disks += [((d.get("managedDisk") or {}).get("id")) for d in storage.get("dataDisks") or []]
        disks = [d for d in disks if d]
        if not disks:
            raise AzureAPIError(f"VM {vm_id} has no managed disks to snapshot")
        group = vm_id.split("/providers/")[0]
        vm_name = vm_id.rsplit("/", 1)[-1]
        snapshots = []
        for index, disk_id in enumerate(disks):
            name = f"aisoc-{vm_name}-{index}-{label}"[:80]
            path = f"{group}/providers/Microsoft.Compute/snapshots/{name}"
            body = {
                "location": location,
                "tags": {"aisoc-evidence": label},
                "properties": {"creationData": {"createOption": "Copy", "sourceResourceId": disk_id}},
            }
            await self._request("PUT", path, _SNAPSHOT_API, json_body=body)
            snapshots.append({"disk": disk_id, "snapshot": path})
        return {"vm": vm_id, "snapshots": snapshots}
