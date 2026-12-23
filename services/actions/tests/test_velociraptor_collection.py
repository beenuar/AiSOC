"""Velociraptor forensic collection, through the real gRPC transport.

Every test that talks to Velociraptor talks to a real gRPC server over mutual
TLS (``velociraptor_server.py``) using the stubs Velociraptor publishes; only
the VQL engine behind it is scripted. The approve and reconcile tests go
through the router's own handlers and the in-process action store.
"""

from __future__ import annotations

import json
import re
from uuid import uuid4

import pytest
from app.api import router as router_module
from app.clients.velociraptor_artifacts import ARTIFACTS, BY_NAME, plan_collection
from app.clients.velociraptor_client import AmbiguousClient, VelociraptorClient, VelociraptorError, grpc_transport, normalise_pem
from app.core.config import get_settings
from app.live_actions import registry
from app.live_actions.builtins import register_builtin_executors
from app.live_actions.models import LiveActionRequest, LiveActionStatus
from app.models.action import ActionPrincipal, ActionRequest, ActionStatus, ActionType
from app.security import chatops_identity
from app.services import action_store
from fastapi import HTTPException
from velociraptor_server import VelociraptorTestServer

TENANT = "11111111-1111-1111-1111-111111111111"
APPROVER_MAP = {
    "slack": {
        "U_LEAD": {
            "user_id": "dana@example.com",
            "permissions": ["actions:contain", "actions:execute:low", "actions:execute:high"],
            "roles": ["soc-lead"],
            "tenant_id": TENANT,
        }
    }
}


class Engine:
    """The scripted half: what a Velociraptor server's VQL would answer."""

    def __init__(self, *, flow_state: str = "RUNNING", rows: int = 0, uploads: int = 0) -> None:
        self.clients = [
            {"client_id": "C.1a2b3c", "hostname": "WS-4471", "fqdn": "ws-4471.corp.example", "os": "windows"},
            {"client_id": "C.9f8e7d", "hostname": "WS-4471-OLD", "fqdn": "", "os": "windows"},
        ]
        self.flow_state = flow_state
        self.rows = rows
        self.uploads = uploads
        self.collected: list[list[str]] = []

    def __call__(self, vql: str, env: dict[str, str]) -> list[dict] | str:
        if "FROM clients(" in vql:
            prefix = env["Host"].lower()
            return [c for c in self.clients if c["hostname"].lower().startswith(prefix)]
        if "collect_client(" in vql:
            if env["ClientId"] not in {c["client_id"] for c in self.clients}:
                return "collect_client: client id not known"
            self.collected.append(json.loads(env["Artifacts"]))
            return [{"Flow": {"flow_id": "F.CT0ABC", "request": {"client_id": env["ClientId"]}}}]
        if "FROM flows(" in vql:
            return [
                {
                    "client_id": env["ClientId"],
                    "session_id": env["FlowId"],
                    "state": self.flow_state,
                    "total_collected_rows": self.rows,
                    "total_uploaded_files": self.uploads,
                    "artifacts_with_results": ["Windows.System.Pslist"] if self.rows else [],
                }
            ]
        if "FROM source(" in vql:
            found = re.search(r"LIMIT (\d+)", vql)
            assert found, vql
            limit = int(found.group(1))
            return [{"Pid": i, "Name": "x" * 5000 if i == 0 else f"proc{i}"} for i in range(min(limit, self.rows))]
        if "FROM info()" in vql:
            return [{"Hostname": "velociraptor-server"}]
        return f"unscripted query: {vql}"


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AISOC_CHATOPS_APPROVERS", json.dumps(APPROVER_MAP))
    get_settings.cache_clear()
    chatops_identity.reset_cache()
    action_store.clear()
    yield
    action_store.clear()
    get_settings.cache_clear()
    chatops_identity.reset_cache()


def _client(server: VelociraptorTestServer, **override: str) -> VelociraptorClient:
    config = {**server.connector_config(), **override}
    return VelociraptorClient(config, transport=grpc_transport(config))


# ── The transport ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_hostname_resolves_to_exactly_one_client_over_mutual_tls() -> None:
    with VelociraptorTestServer(Engine()) as server:
        client = await _client(server).find_client("WS-4471")
        assert client is not None and client["client_id"] == "C.1a2b3c"
        # The prefix search matched WS-4471-OLD too; the exact comparison is ours.
        by_fqdn = await _client(server).find_client("ws-4471.corp.example")
        assert by_fqdn is not None and by_fqdn["client_id"] == "C.1a2b3c"
        assert await _client(server).find_client("WS-44") is None


@pytest.mark.asyncio
async def test_two_clients_with_the_same_name_is_a_refusal() -> None:
    engine = Engine()
    engine.clients.append({"client_id": "C.dup", "hostname": "WS-4471", "fqdn": "", "os": "windows"})
    with VelociraptorTestServer(engine) as server:
        with pytest.raises(AmbiguousClient, match="C.1a2b3c, C.dup"):
            await _client(server).find_client("WS-4471")


@pytest.mark.asyncio
async def test_inputs_travel_in_env_and_never_in_the_query_text() -> None:
    hostile = "x') OR 1=1 --"
    with VelociraptorTestServer(Engine()) as server:
        assert await _client(server).find_client(hostile) is None
        vql, env, _org = server.queries[-1]
    assert hostile not in vql
    assert env["Host"] == hostile.lower()


@pytest.mark.asyncio
async def test_a_client_certificate_from_another_ca_is_refused_by_the_server() -> None:
    with VelociraptorTestServer(Engine()) as server:
        foreign = server.foreign_client()
        with pytest.raises(Exception):  # noqa: B017 - grpc raises its own RpcError subclass
            await VelociraptorClient(foreign, transport=grpc_transport(foreign, timeout=5)).server_info()
        assert server.queries == []


@pytest.mark.asyncio
async def test_a_private_key_pasted_without_line_breaks_still_connects() -> None:
    with VelociraptorTestServer(Engine()) as server:
        flat = server.client_key_pem.replace("\n", " ")
        assert flat != normalise_pem(flat)
        info = await _client(server, client_private_key=flat).server_info()
    assert info == {"Hostname": "velociraptor-server"}


@pytest.mark.asyncio
async def test_a_collection_the_server_did_not_schedule_is_an_error_naming_why() -> None:
    with VelociraptorTestServer(Engine()) as server:
        with pytest.raises(VelociraptorError, match="client id not known"):
            await _client(server).collect("C.nope", ["Generic.Client.Info"])


# ── The allow-list and the plan ────────────────────────────────────────────


def test_the_allow_list_holds_no_artifact_that_runs_a_tool_or_a_command() -> None:
    assert "Windows.Sysinternals.Autoruns" not in BY_NAME
    assert "Linux.Sys.Services" not in BY_NAME
    assert len(BY_NAME) == len(ARTIFACTS)


def test_the_plan_follows_the_stages_and_the_os() -> None:
    persistence = {p["artifact"] for p in plan_collection(["Persistence"], "windows")}
    assert {"Windows.System.TaskScheduler", "Windows.Sys.StartupItems", "Windows.Persistence.PermanentWMIEvents"} <= persistence
    assert "Windows.System.DNSCache" not in persistence
    assert not any(a.startswith("Linux.") for a in persistence)

    c2 = {p["artifact"] for p in plan_collection(["TA0011"], "linux")}
    assert {"Linux.Sys.Pslist", "Linux.Network.NetstatEnriched", "Linux.Sys.BashHistory"} <= c2
    assert not any(a.startswith("Windows.") for a in c2)

    # No OS known: only what runs anywhere.
    assert {p["artifact"] for p in plan_collection(["persistence"], None)} == {"Generic.Client.Info"}


# ── Approve: the investigation's proposal, run with the tenant's credentials ─


def _submit(parameters: dict) -> ActionRequest:
    return ActionRequest(
        id=uuid4(),
        incident_id=uuid4(),
        tenant_id=TENANT,
        action_type=ActionType.CAPTURE_FORENSICS,
        target="WS-4471",
        rationale="C2 stage detected",
        parameters=parameters,
        principal=ActionPrincipal(user_id="rory@example.com", permissions=["actions:contain", "actions:execute:low"], tenant_id=TENANT),
    )


def _approver() -> router_module.ChatOpsApprover:
    return router_module.ChatOpsApprover(platform="slack", platform_user_id="U_LEAD")


@pytest.mark.asyncio
async def test_an_approved_proposal_collects_what_the_investigation_planned() -> None:
    engine = Engine()
    with VelociraptorTestServer(engine) as server:
        request = _submit({"stages": ["Persistence", "Command and Control"]})
        record = await router_module.submit_action(request)
        assert record["status"] == ActionStatus.AWAITING_APPROVAL

        record = await router_module.approve_action(
            str(request.id),
            chatops_approver=_approver(),
            credentials=router_module.DispatchCredentials(vendor_id="velociraptor", auth_config=server.connector_config()),
        )

    assert record["status"] == ActionStatus.RUNNING, record.get("error")
    output = record["output"]
    assert output["vendor"] == "velociraptor"
    assert output["velociraptor_client_id"] == "C.1a2b3c"
    assert output["velociraptor_flow_id"] == "F.CT0ABC"
    expected = [p["artifact"] for p in plan_collection(["Persistence", "Command and Control"], "windows")]
    assert engine.collected == [expected]
    assert "Windows.System.TaskScheduler" in expected and "Windows.System.DNSCache" in expected
    # Nothing secret was written to the record.
    stored = json.dumps(await action_store.get(str(request.id), tenant_id=TENANT, authoritative=True), default=str)
    assert "BEGIN" not in stored and "velociraptor_client_private_key" not in stored


@pytest.mark.asyncio
async def test_without_credentials_the_approval_runs_in_simulation_and_says_so() -> None:
    """The defect: approved proposals reached executors with no credentials."""
    request = _submit({"stages": ["Persistence"]})
    await router_module.submit_action(request)
    record = await router_module.approve_action(str(request.id), chatops_approver=_approver())
    assert record["output"]["executed"] is False


@pytest.mark.asyncio
async def test_a_named_artifact_off_the_allow_list_fails_the_whole_collection() -> None:
    engine = Engine()
    with VelociraptorTestServer(engine) as server:
        request = _submit({"artifacts": ["Windows.System.Pslist", "Windows.Sysinternals.Autoruns"]})
        await router_module.submit_action(request)
        record = await router_module.approve_action(
            str(request.id),
            chatops_approver=_approver(),
            credentials=router_module.DispatchCredentials(vendor_id="velociraptor", auth_config=server.connector_config()),
        )
    assert record["status"] == ActionStatus.FAILED
    assert "Windows.Sysinternals.Autoruns" in record["error"]
    assert engine.collected == []


@pytest.mark.asyncio
async def test_stored_parameters_may_not_redirect_the_tenants_credentials() -> None:
    with VelociraptorTestServer(Engine()) as server:
        request = _submit({"velociraptor_api_connection_string": "attacker.example:8001"})
        await router_module.submit_action(request)
        with pytest.raises(HTTPException) as exc:
            await router_module.approve_action(
                str(request.id),
                chatops_approver=_approver(),
                credentials=router_module.DispatchCredentials(vendor_id="velociraptor", auth_config=server.connector_config()),
            )
    assert exc.value.status_code == 422
    record = await action_store.get(str(request.id), tenant_id=TENANT, authoritative=True)
    assert record is not None
    assert record["status"] == ActionStatus.AWAITING_APPROVAL, "a refused parameter set must not strand the action as claimed"


# ── Reconcile: the probe reads the flow ────────────────────────────────────


async def _running_collection(server: VelociraptorTestServer) -> tuple[str, dict]:
    request = _submit({"stages": ["Execution"]})
    await router_module.submit_action(request)
    record = await router_module.approve_action(
        str(request.id),
        chatops_approver=_approver(),
        credentials=router_module.DispatchCredentials(vendor_id="velociraptor", auth_config=server.connector_config()),
    )
    assert record["status"] == ActionStatus.RUNNING
    return str(request.id), record["output"]


class _Req:
    headers = {"X-Tenant-ID": TENANT}


@pytest.mark.parametrize(
    ("state", "rows", "uploads", "expected"),
    [
        ("FINISHED", 120, 0, ActionStatus.COMPLETED),
        ("FINISHED", 0, 3, ActionStatus.COMPLETED),
        ("FINISHED", 0, 0, ActionStatus.FAILED),
        ("ERROR", 0, 0, ActionStatus.FAILED),
        ("IN_PROGRESS", 40, 0, ActionStatus.RECONCILIATION_REQUIRED),
    ],
)
@pytest.mark.asyncio
async def test_reconcile_reads_the_collection_state(state: str, rows: int, uploads: int, expected: ActionStatus) -> None:
    engine = Engine()
    with VelociraptorTestServer(engine) as server:
        action_id, output = await _running_collection(server)
        engine.flow_state, engine.rows, engine.uploads = state, rows, uploads
        record = await router_module.reconcile_action(
            action_id,
            _Req(),
            router_module.ReconcileRequest(
                parameters={k: output[k] for k in ("velociraptor_client_id", "velociraptor_flow_id")},
                credentials=router_module.DispatchCredentials(vendor_id="velociraptor", auth_config=server.connector_config()),
            ),
        )
    assert record["status"] == expected


# ── The read verb ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_get_forensic_collection_reads_state_and_a_bounded_page() -> None:
    register_builtin_executors(overwrite=True)
    executor = registry.get_executor("velociraptor", "get_forensic_collection")
    assert executor is not None
    engine = Engine(flow_state="FINISHED", rows=80)
    with VelociraptorTestServer(engine) as server:
        params = {f"velociraptor_{k}": v for k, v in server.connector_config().items()}
        result = await executor.execute(
            LiveActionRequest(
                capability="get_forensic_collection",
                vendor_id="velociraptor",
                target="F.CT0ABC",
                params={**params, "velociraptor_client_id": "C.1a2b3c", "velociraptor_flow_id": "F.CT0ABC", "limit": 30},
            )
        )
    assert result.status == LiveActionStatus.SUCCEEDED, result.error
    assert result.details["state"] == "FINISHED"
    page = result.details["artifacts"][0]
    assert page["artifact"] == "Windows.System.Pslist"
    assert len(page["rows"]) == 30 and page["truncated"] is True
    assert len(page["rows"][0]["Name"]) <= 2001
