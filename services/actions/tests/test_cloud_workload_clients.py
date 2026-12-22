"""Cloud workload containment and evidence snapshots, against faked provider APIs.

What the arm-level tests cannot show is what each client sends and when it
refuses. The two refusals matter most: a GCP quarantine with no DENY rule for
the tag, and an Azure quarantine NSG that allows traffic, must change nothing,
because the alternative is reporting containment while the VM keeps talking.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

import httpx
import pytest
import respx
from app.clients.aws_iam_client import AWSIAMClient
from app.clients.azure_arm_client import AzureAPIError, AzureARMClient
from app.clients.gcp_compute_client import GCPComputeClient, parse_instance
from app.clients.gcp_iam_client import GCPAPIError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

pytestmark = pytest.mark.asyncio

COMPUTE = "https://compute.googleapis.com/compute/v1"
INSTANCE = "projects/prod-project-1/zones/europe-west1-b/instances/web-1"
ARM = "https://management.azure.com"
VM = "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Compute/virtualMachines/web-1"
NIC_A = "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Network/networkInterfaces/web-1-nic-a"
NIC_B = "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Network/networkInterfaces/web-1-nic-b"
QNSG = "/subscriptions/sub-1/resourceGroups/rg-sec/providers/Microsoft.Network/networkSecurityGroups/quarantine"


@pytest.fixture(scope="module")
def gcp_key() -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"client_email": "responder@prod-project-1.iam.gserviceaccount.com", "private_key": pem}


def _gcp_token() -> None:
    respx.post("https://oauth2.googleapis.com/token").respond(200, json={"access_token": "t", "expires_in": 3600})


def _firewalls(*rules: dict) -> None:
    respx.get(url__startswith=f"{COMPUTE}/projects/prod-project-1/global/firewalls").respond(200, json={"items": list(rules)})


def _instance(tags: list[str], fingerprint: str = "fp-1", disks: list[str] | None = None) -> respx.Route:
    body = {"tags": {"items": tags, "fingerprint": fingerprint}, "disks": [{"source": d} for d in disks or []]}
    return respx.get(f"{COMPUTE}/{INSTANCE}").respond(200, json=body)


# ── GCP ──────────────────────────────────────────────────────────────────


def test_instance_paths_are_validated() -> None:
    assert parse_instance(INSTANCE) == ("prod-project-1", "europe-west1-b", "web-1")
    with pytest.raises(ValueError):
        parse_instance("projects/p/instances/x")


async def test_gcp_quarantine_refuses_without_deny_rules_both_ways(gcp_key) -> None:
    with respx.mock:
        _gcp_token()
        _firewalls({"name": "q-in", "direction": "INGRESS", "denied": [{"IPProtocol": "all"}], "targetTags": ["aisoc-quarantine"]})
        set_tags = respx.post(f"{COMPUTE}/{INSTANCE}/setTags").respond(200, json={})
        with pytest.raises(GCPAPIError, match="egress: none"):
            await GCPComputeClient(gcp_key).quarantine(INSTANCE, "aisoc-quarantine")
        assert not set_tags.called, "an instance was tagged with no egress DENY rule behind the tag"


async def test_gcp_quarantine_adds_the_tag_and_returns_what_was_there(gcp_key) -> None:
    with respx.mock:
        _gcp_token()
        _firewalls(
            {"name": "q-in", "direction": "INGRESS", "denied": [{"IPProtocol": "all"}], "targetTags": ["aisoc-quarantine"]},
            {"name": "q-out", "direction": "EGRESS", "denied": [{"IPProtocol": "all"}], "targetTags": ["aisoc-quarantine"]},
            {"name": "web-allow", "direction": "INGRESS", "allowed": [{"IPProtocol": "tcp"}], "targetTags": ["web"]},
        )
        _instance(["web", "prod"])
        set_tags = respx.post(f"{COMPUTE}/{INSTANCE}/setTags").respond(200, json={"name": "op-1"})
        result = await GCPComputeClient(gcp_key).quarantine(INSTANCE, "aisoc-quarantine")
    assert json.loads(set_tags.calls[0].request.content) == {"items": ["web", "prod", "aisoc-quarantine"], "fingerprint": "fp-1"}
    assert result["previous_tags"] == ["web", "prod"]
    assert result["deny_rules"] == {"INGRESS": ["q-in"], "EGRESS": ["q-out"]}


async def test_gcp_release_puts_the_previous_tags_back_with_a_fresh_fingerprint(gcp_key) -> None:
    with respx.mock:
        _gcp_token()
        _instance(["web", "prod", "aisoc-quarantine"], fingerprint="fp-2")
        set_tags = respx.post(f"{COMPUTE}/{INSTANCE}/setTags").respond(200, json={})
        await GCPComputeClient(gcp_key).release(INSTANCE, ["web", "prod"])
    assert json.loads(set_tags.calls[0].request.content) == {"items": ["web", "prod"], "fingerprint": "fp-2"}


async def test_gcp_snapshot_takes_one_per_disk_in_the_disks_zone(gcp_key) -> None:
    disks = [
        f"{COMPUTE}/projects/prod-project-1/zones/europe-west1-b/disks/web-1-boot",
        f"{COMPUTE}/projects/prod-project-1/zones/europe-west1-c/disks/web-1-data",
    ]
    with respx.mock:
        _gcp_token()
        _instance([], disks=disks)
        boot = respx.post(f"{COMPUTE}/projects/prod-project-1/zones/europe-west1-b/disks/web-1-boot/createSnapshot").respond(
            200, json={"name": "op-a"}
        )
        data = respx.post(f"{COMPUTE}/projects/prod-project-1/zones/europe-west1-c/disks/web-1-data/createSnapshot").respond(
            200, json={"name": "op-b"}
        )
        result = await GCPComputeClient(gcp_key).snapshot_disks(INSTANCE, label="req1")
    assert boot.called and data.called
    assert json.loads(boot.calls[0].request.content)["labels"] == {"aisoc-evidence": "req1"}
    assert [s["snapshot"] for s in result["snapshots"]] == ["aisoc-web-1-0-req1", "aisoc-web-1-1-req1"]


# ── Azure ────────────────────────────────────────────────────────────────


def _azure_token() -> None:
    respx.post(url__startswith="https://login.microsoftonline.com/").respond(200, json={"access_token": "t"})


def _nsg(*rules: tuple[str, str, int]) -> None:
    respx.get(f"{ARM}{QNSG}").respond(
        200,
        json={
            "properties": {
                "securityRules": [
                    {
                        "properties": {
                            "direction": d,
                            "access": a,
                            "priority": p,
                            "sourceAddressPrefix": "*",
                            "destinationAddressPrefix": "*",
                            "destinationPortRange": "*",
                            "protocol": "*",
                        }
                    }
                    for d, a, p in rules
                ]
            }
        },
    )


def _vm_with(nics: list[str], disks: list[str] | None = None) -> None:
    storage = {}
    if disks:
        storage = {"osDisk": {"managedDisk": {"id": disks[0]}}, "dataDisks": [{"managedDisk": {"id": d}} for d in disks[1:]]}
    respx.get(f"{ARM}{VM}").respond(
        200,
        json={
            "location": "westeurope",
            "properties": {"networkProfile": {"networkInterfaces": [{"id": n} for n in nics]}, "storageProfile": storage},
        },
    )


def _nic(nic_id: str, nsg: str | None) -> tuple[respx.Route, respx.Route]:
    props: dict[str, Any] = {"ipConfigurations": [{"name": "ipconfig1"}]}
    if nsg:
        props["networkSecurityGroup"] = {"id": nsg}
    get = respx.get(f"{ARM}{nic_id}").respond(200, json={"location": "westeurope", "properties": props})
    put = respx.put(f"{ARM}{nic_id}").respond(200, json={})
    return get, put


def _client() -> AzureARMClient:
    return AzureARMClient(tenant_id="tid", client_id="cid", client_secret="sec")


async def test_azure_quarantine_refuses_an_nsg_that_allows_traffic() -> None:
    with respx.mock:
        _azure_token()
        # Deny-all inbound, but an allow outbound ahead of the deny.
        _nsg(("Inbound", "Deny", 100), ("Outbound", "Allow", 100), ("Outbound", "Deny", 200))
        _vm_with([NIC_A])
        _, put = _nic(NIC_A, None)
        with pytest.raises(AzureAPIError, match="does not deny all"):
            await _client().quarantine(VM, QNSG)
        assert not put.called, "a VM was pointed at a group that allows outbound traffic"


async def test_azure_quarantine_records_each_interfaces_previous_nsg() -> None:
    with respx.mock:
        _azure_token()
        _nsg(("Inbound", "Deny", 100), ("Outbound", "Deny", 100))
        _vm_with([NIC_A, NIC_B])
        _, put_a = _nic(NIC_A, "/nsg/web")
        _, put_b = _nic(NIC_B, None)
        result = await _client().quarantine(VM, QNSG)
    assert result["previous_network_security_groups"] == {NIC_A: "/nsg/web", NIC_B: None}
    for put in (put_a, put_b):
        body = json.loads(put.calls[0].request.content)
        assert body["properties"]["networkSecurityGroup"] == {"id": QNSG}
        assert body["properties"]["ipConfigurations"] == [{"name": "ipconfig1"}], "the interface's IP configuration was dropped"


async def test_azure_release_restores_and_removes_as_recorded() -> None:
    with respx.mock:
        _azure_token()
        _vm_with([NIC_A, NIC_B])
        _, put_a = _nic(NIC_A, QNSG)
        _, put_b = _nic(NIC_B, QNSG)
        await _client().release(VM, {NIC_A: "/nsg/web", NIC_B: None})
    assert json.loads(put_a.calls[0].request.content)["properties"]["networkSecurityGroup"] == {"id": "/nsg/web"}
    assert "networkSecurityGroup" not in json.loads(put_b.calls[0].request.content)["properties"]


async def test_azure_release_refuses_an_interface_it_has_no_record_for() -> None:
    with respx.mock:
        _azure_token()
        _vm_with([NIC_A, NIC_B])
        _, put = _nic(NIC_A, QNSG)
        with pytest.raises(AzureAPIError, match="refusing to guess"):
            await _client().release(VM, {NIC_A: "/nsg/web"})
        assert not put.called


async def test_azure_snapshot_copies_every_managed_disk() -> None:
    disks = [
        "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Compute/disks/web-1-os",
        "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Compute/disks/web-1-data",
    ]
    with respx.mock:
        _azure_token()
        _vm_with([], disks=disks)
        put = respx.put(url__regex=rf"{ARM}/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft\.Compute/snapshots/.*").respond(
            200, json={}
        )
        result = await _client().snapshot_disks(VM, label="req1")
    sources = [json.loads(c.request.content)["properties"]["creationData"] for c in put.calls]
    assert sources == [{"createOption": "Copy", "sourceResourceId": d} for d in disks]
    assert len(result["snapshots"]) == 2


# ── AWS ──────────────────────────────────────────────────────────────────


async def test_aws_snapshot_reads_volumes_and_tags_each_snapshot() -> None:
    describe = (
        '<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item>'
        "<blockDeviceMapping><item><ebs><volumeId>vol-boot</volumeId></ebs></item><item><ebs><volumeId>vol-data</volumeId></ebs></item>"
        "</blockDeviceMapping></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"
    )
    created = (
        '<CreateSnapshotResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><snapshotId>snap-1</snapshotId></CreateSnapshotResponse>'
    )
    calls: list[dict[str, str]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        form = dict(urllib.parse.parse_qsl(request.content.decode()))
        calls.append(form)
        return httpx.Response(200, text=describe if form["Action"] == "DescribeInstances" else created)

    client = AWSIAMClient(access_key_id="AKIAEXAMPLE", secret_access_key="unit-test-placeholder", region="eu-west-1")
    with respx.mock:
        respx.post("https://ec2.eu-west-1.amazonaws.com/").mock(side_effect=answer)
        volumes = await client.describe_instance_volumes(instance_id="i-1")
        result = await client.create_snapshot(volume_id=volumes[0], description="AiSOC evidence for i-1", label="req1")
    assert volumes == ["vol-boot", "vol-data"]
    assert result == {"volume_id": "vol-boot", "snapshot_id": "snap-1"}
    assert calls[-1]["TagSpecification.1.ResourceType"] == "snapshot"
    assert (calls[-1]["TagSpecification.1.Tag.1.Key"], calls[-1]["TagSpecification.1.Tag.1.Value"]) == ("aisoc-evidence", "req1")
