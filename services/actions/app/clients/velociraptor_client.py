"""Velociraptor API client: find a client, start a collection, read it back.

Velociraptor's automation surface is its gRPC API server, which runs VQL on
the server and streams rows back. Authentication is mutual TLS with the
certificate bundle ``velociraptor config api_client`` writes. Everything this
module does is one VQL query:

* ``clients(search='host:...')`` resolves a hostname to a client id.
* ``collect_client(...)`` schedules artifacts on that client and answers
  ``{flow_id, request}``.
* ``flows(client_id, flow_id)`` reads the collection's state
  (``RUNNING`` / ``WAITING`` / ``IN_PROGRESS`` / ``UNRESPONSIVE`` /
  ``FINISHED`` / ``ERROR``) and its row and upload counts.
* ``source(client_id, flow_id, artifact)`` reads the rows one artifact
  produced.

No value reaches a query as text
--------------------------------
Hostnames, client ids, flow ids and artifact names come from alerts and from
people. Each one is passed in the query's ``env`` and referenced by name, so
the VQL itself is a constant and a hostname like ``x') OR 1=1 --`` is a
hostname that matches nothing. The one number in a query, the row limit, is
an ``int`` formatted by this module.

Field names are Velociraptor's own: collection records are serialised with
their protobuf field names and enum names (``total_collected_rows``,
``state: "FINISHED"``), verified against ``flows/proto/artifact_collector.proto``
and ``json/protobuf.go`` in the Velociraptor source.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

#: ``(vql, env) -> rows``. The production transport is gRPC; tests pass a
#: function. The signature is the whole contract, so the client never knows
#: which it has.
Transport = Callable[[str, dict[str, str]], list[dict[str, Any]]]

#: The api_client config Velociraptor writes, as four connector fields.
CONFIG_KEYS = ("api_connection_string", "ca_certificate", "client_cert", "client_private_key")

#: The name the server certificate is issued to. Velociraptor's own example
#: client overrides the TLS target name to this, because the API is usually
#: reached by an address the self-signed certificate does not name.
_SERVER_NAME = "VelociraptorServer"

#: Flow states with no more work to do, and the ones that are still going.
FINISHED = "FINISHED"
ERROR = "ERROR"
IN_FLIGHT = frozenset({"UNSET", "RUNNING", "WAITING", "IN_PROGRESS", "UNRESPONSIVE"})

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)


class VelociraptorError(RuntimeError):
    """The server answered, and the answer was not what the call needed."""


class AmbiguousClient(VelociraptorError):
    """A hostname matched more than one enrolled client."""


def normalise_pem(text: str) -> str:
    """Rebuild PEM blocks whose line breaks were lost in a password field.

    A private key pasted into a single-line input arrives as one line, and
    gRPC's TLS stack rejects it. The base64 body is the only part that
    matters, so every block is rewrapped at 64 columns between its own
    header and footer. Text with no PEM block is returned unchanged, which
    makes the failure the TLS library's own message rather than a guess here.
    """
    blocks = []
    for label, body in _PEM.findall(text or ""):
        compact = "".join(body.split())
        lines = [compact[i : i + 64] for i in range(0, len(compact), 64)]
        blocks.append("\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]))
    return "\n".join(blocks) + "\n" if blocks else (text or "")


def grpc_transport(config: dict[str, str], *, org_id: str = "", timeout: int = 60) -> Transport:
    """The real transport: one ``API.Query`` call per query, over mutual TLS."""

    def run(vql: str, env: dict[str, str]) -> list[dict[str, Any]]:
        # Imported here so the module loads, and its tests run, without the
        # gRPC wheels; the image installs them from poetry.lock.
        import grpc
        from pyvelociraptor import api_pb2, api_pb2_grpc

        creds = grpc.ssl_channel_credentials(
            root_certificates=normalise_pem(config["ca_certificate"]).encode(),
            private_key=normalise_pem(config["client_private_key"]).encode(),
            certificate_chain=normalise_pem(config["client_cert"]).encode(),
        )
        options = (("grpc.ssl_target_name_override", _SERVER_NAME),)
        request = api_pb2.VQLCollectorArgs(
            org_id=org_id,
            max_wait=1,
            max_row=1000,
            timeout=timeout,
            Query=[api_pb2.VQLRequest(Name="aisoc", VQL=vql)],
            env=[api_pb2.VQLEnv(key=k, value=v) for k, v in env.items()],
        )
        rows: list[dict[str, Any]] = []
        logs: list[str] = []
        with grpc.secure_channel(config["api_connection_string"], creds, options) as channel:
            for response in api_pb2_grpc.APIStub(channel).Query(request, timeout=timeout + 5):
                if response.Response:
                    rows.extend(json.loads(response.Response))
                elif response.log:
                    logs.append(response.log)
        if not rows and logs:
            # A VQL function that fails logs and returns NULL, so an empty
            # answer with a log is an error the caller must see, not "no rows".
            rows.append({"_log": logs[-1]})
        return rows

    return run


@dataclass
class FlowState:
    """What a collection has done so far."""

    client_id: str
    flow_id: str
    state: str
    status: str = ""
    total_collected_rows: int = 0
    total_uploaded_files: int = 0
    total_uploaded_bytes: int = 0
    artifacts_with_results: list[str] = field(default_factory=list)

    @property
    def finished(self) -> bool:
        return self.state == FINISHED

    @property
    def failed(self) -> bool:
        return self.state == ERROR

    def as_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "flow_id": self.flow_id,
            "state": self.state,
            "status": self.status,
            "total_collected_rows": self.total_collected_rows,
            "total_uploaded_files": self.total_uploaded_files,
            "total_uploaded_bytes": self.total_uploaded_bytes,
            "artifacts_with_results": list(self.artifacts_with_results),
        }


class VelociraptorClient:
    """The four queries above, with the refusals that keep them honest."""

    def __init__(self, config: dict[str, str], *, transport: Transport | None = None, org_id: str = "") -> None:
        missing = [k for k in CONFIG_KEYS if not str(config.get(k) or "").strip()]
        if missing and transport is None:
            raise VelociraptorError(f"Velociraptor API config is missing {', '.join(missing)}")
        self._transport = transport or grpc_transport(config, org_id=org_id)

    async def _query(self, vql: str, env: dict[str, str] | None = None) -> list[dict[str, Any]]:
        rows = await asyncio.to_thread(self._transport, vql, dict(env or {}))
        return [r for r in rows if isinstance(r, dict)]

    async def server_info(self) -> dict[str, Any]:
        rows = await self._query("SELECT * FROM info()")
        return rows[0] if rows else {}

    async def find_client(self, host: str) -> dict[str, Any] | None:
        """The one enrolled client whose hostname or FQDN is ``host``.

        ``clients(search='host:...')`` is a prefix search, so ``web`` matches
        ``web01`` and ``web02``. The exact comparison happens here, and two
        exact matches (a reinstalled host enrolled twice) is a refusal: a
        collection against the wrong one of two machines with the same name
        is the data-handling event the capability contract warns about.
        """
        wanted = (host or "").strip().lower()
        if not wanted:
            return None
        rows = await self._query(
            "SELECT client_id, os_info.hostname AS hostname, os_info.fqdn AS fqdn, "
            "os_info.system AS os, last_seen_at FROM clients(search='host:' + Host)",
            {"Host": wanted.split(".")[0]},
        )
        exact = [
            r for r in rows if r.get("client_id") and wanted in {str(r.get("hostname") or "").lower(), str(r.get("fqdn") or "").lower()}
        ]
        if len(exact) > 1:
            ids = ", ".join(sorted(str(r["client_id"]) for r in exact))
            raise AmbiguousClient(f"{host} matches more than one Velociraptor client ({ids}); name the client id")
        return exact[0] if exact else None

    async def collect(self, client_id: str, artifacts: Sequence[str]) -> str:
        """Schedule ``artifacts`` on ``client_id`` and return the flow id."""
        if not artifacts:
            raise VelociraptorError("a collection needs at least one artifact")
        rows = await self._query(
            "SELECT collect_client(client_id=ClientId, artifacts=parse_json_array(data=Artifacts)) AS Flow FROM scope()",
            {"ClientId": client_id, "Artifacts": json.dumps(list(artifacts))},
        )
        flow = (rows[0].get("Flow") if rows else None) or {}
        flow_id = str(flow.get("flow_id") or "") if isinstance(flow, dict) else ""
        if not flow_id:
            # collect_client logs and returns NULL on an unknown client, an
            # unknown artifact, or a principal without COLLECT_CLIENT.
            reason = (rows[0].get("_log") if rows else "") or "the server scheduled nothing"
            raise VelociraptorError(f"Velociraptor did not start the collection: {reason}")
        return flow_id

    async def flow(self, client_id: str, flow_id: str) -> FlowState:
        rows = await self._query(
            "SELECT * FROM flows(client_id=ClientId, flow_id=FlowId)",
            {"ClientId": client_id, "FlowId": flow_id},
        )
        row = next((r for r in rows if r.get("session_id") or r.get("state")), None)
        if row is None:
            raise VelociraptorError(f"Velociraptor has no collection {flow_id} on {client_id}")
        return FlowState(
            client_id=client_id,
            flow_id=flow_id,
            state=str(row.get("state") or "UNSET"),
            status=str(row.get("status") or ""),
            total_collected_rows=int(row.get("total_collected_rows") or 0),
            total_uploaded_files=int(row.get("total_uploaded_files") or 0),
            total_uploaded_bytes=int(row.get("total_uploaded_bytes") or 0),
            artifacts_with_results=[str(a) for a in row.get("artifacts_with_results") or []],
        )

    async def results(self, client_id: str, flow_id: str, artifact: str, *, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        return await self._query(
            f"SELECT * FROM source(client_id=ClientId, flow_id=FlowId, artifact=Artifact) LIMIT {limit}",
            {"ClientId": client_id, "FlowId": flow_id, "Artifact": artifact},
        )
