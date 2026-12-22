"""Velociraptor: alerts in, and the integration forensic collection runs through.

Velociraptor is an endpoint visibility and forensics platform: an agent on
each host, a server that schedules VQL artifact collections on them, and a
gRPC API for automation authenticated with mutual TLS. The tenant creates an
API identity with ``velociraptor config api_client`` and pastes its four
fields here.

Two things use this integration:

* **This connector** reads ``Server.Internal.Alerts``, the server's stream of
  ``alert()`` calls made by client and server artifacts, so detections a
  Velociraptor deployment already runs arrive as AiSOC alerts.
* **The actions service** uses the same stored credentials for
  ``capture_forensics`` (a collection planned from the investigation) and
  ``get_forensic_collection`` (reading it back). Those verbs live there;
  they are listed as capabilities here so the registry and the console know
  this integration performs them.

Every query keeps its inputs in the gRPC request's ``env`` rather than in the
VQL text, and every field name below is the one Velociraptor's own alert
service emits: ``client_id``, ``name``, ``timestamp``, ``event_data``,
``artifact``, ``artifact_type``, ``flow_id``.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime
from typing import Any

import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger(__name__)

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)
_SERVER_NAME = "VelociraptorServer"
_ALERTS_ARTIFACT = "Server.Internal.Alerts"
_MAX_ALERTS = 1000


def normalise_pem(text: str) -> str:
    """Rewrap PEM blocks that lost their line breaks in a single-line field."""
    blocks = []
    for label, body in _PEM.findall(text or ""):
        compact = "".join(body.split())
        lines = [compact[i : i + 64] for i in range(0, len(compact), 64)]
        blocks.append("\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]))
    return "\n".join(blocks) + "\n" if blocks else (text or "")


class VelociraptorConnector(BaseConnector):
    connector_id = "velociraptor"
    connector_name = "Velociraptor"
    connector_category = "edr"

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (
            Capability.PULL_ALERTS,
            Capability.CAPTURE_FORENSICS,
            Capability.GET_FORENSIC_COLLECTION,
        )

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Velociraptor endpoint forensics. Ingests the server's alert stream and runs forensic "
                "collections an investigation plans, over the gRPC API with mutual TLS."
            ),
            docs_url="/docs/connectors/velociraptor",
            fields=[
                Field(
                    "api_connection_string",
                    "string",
                    "API address",
                    placeholder="velociraptor.example.com:8001",
                    help_text="api_connection_string from the api_client config (host:port of the gRPC API).",
                ),
                Field(
                    "ca_certificate",
                    "textarea",
                    "CA certificate",
                    help_text="ca_certificate from the api_client config (PEM).",
                ),
                Field(
                    "client_cert",
                    "textarea",
                    "Client certificate",
                    help_text="client_cert from the api_client config (PEM).",
                ),
                Field(
                    "client_private_key",
                    "secret",
                    "Client private key",
                    help_text=(
                        "client_private_key from the api_client config (PEM). Line breaks may be lost when pasting; they are restored."
                    ),
                ),
                Field(
                    "org_id",
                    "string",
                    "Org ID",
                    required=False,
                    help_text="Velociraptor org to act in, for multi-org servers. Leave empty for the root org.",
                ),
            ],
        )

    def __init__(
        self,
        api_connection_string: str,
        ca_certificate: str,
        client_cert: str,
        client_private_key: str,
        org_id: str = "",
        transport: Any = None,
    ) -> None:
        self._config = {
            "api_connection_string": api_connection_string.strip(),
            "ca_certificate": ca_certificate,
            "client_cert": client_cert,
            "client_private_key": client_private_key,
        }
        self._org_id = (org_id or "").strip()
        self._transport = transport or self._grpc_query

    def _grpc_query(self, vql: str, env: dict[str, str]) -> list[dict[str, Any]]:
        import grpc
        from pyvelociraptor import api_pb2, api_pb2_grpc

        creds = grpc.ssl_channel_credentials(
            root_certificates=normalise_pem(self._config["ca_certificate"]).encode(),
            private_key=normalise_pem(self._config["client_private_key"]).encode(),
            certificate_chain=normalise_pem(self._config["client_cert"]).encode(),
        )
        request = api_pb2.VQLCollectorArgs(
            org_id=self._org_id,
            max_wait=1,
            max_row=_MAX_ALERTS,
            timeout=60,
            Query=[api_pb2.VQLRequest(Name="aisoc", VQL=vql)],
            env=[api_pb2.VQLEnv(key=k, value=v) for k, v in env.items()],
        )
        rows: list[dict[str, Any]] = []
        options = (("grpc.ssl_target_name_override", _SERVER_NAME),)
        with grpc.secure_channel(self._config["api_connection_string"], creds, options) as channel:
            for response in api_pb2_grpc.APIStub(channel).Query(request, timeout=65):
                if response.Response:
                    rows.extend(json.loads(response.Response))
        return rows

    async def _query(self, vql: str, env: dict[str, str] | None = None) -> list[dict[str, Any]]:
        rows = await asyncio.to_thread(self._transport, vql, dict(env or {}))
        return [r for r in rows if isinstance(r, dict)]

    async def test_connection(self) -> dict[str, Any]:
        try:
            rows = await self._query("SELECT * FROM info()")
        except Exception as exc:  # noqa: BLE001 - every transport failure is a failed test
            return {"success": False, "connector": self.connector_id, "error": f"could not query the Velociraptor API: {exc}"}
        if not rows:
            return {"success": False, "connector": self.connector_id, "error": "the API answered with no server information"}
        return {"success": True, "connector": self.connector_id}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        """Alerts raised on the server since ``since_seconds`` ago.

        A failed read raises rather than returning ``[]``: an empty poll and
        an unreachable server are different facts, and the scheduler records
        the second as an error.
        """
        start = int(datetime.now(UTC).timestamp()) - max(int(since_seconds), 0)
        rows = await self._query(
            (
                f"SELECT * FROM monitoring(client_id='server', artifact='{_ALERTS_ARTIFACT}', "
                f"start_time=int(int=StartTime)) LIMIT {_MAX_ALERTS}"
            ),
            {"StartTime": str(start)},
        )
        return [self.normalize(row) for row in rows if row.get("name")]

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        event_data = raw.get("event_data")
        details: dict[str, Any] = event_data if isinstance(event_data, dict) else {}
        hostname = str(details.get("Hostname") or details.get("Fqdn") or details.get("hostname") or "")
        client_id = str(raw.get("client_id") or "")
        name = str(raw.get("name") or "")
        timestamp = raw.get("timestamp") or raw.get("_ts")
        return {
            "source": self.connector_id,
            "category": "endpoint",
            "event_type": "velociraptor_alert",
            "severity": "medium",
            "title": f"Velociraptor alert: {name}",
            "description": f"{name} raised by {raw.get('artifact') or 'an artifact'} on {client_id or 'the server'}",
            "alert_id": f"{client_id}::{raw.get('flow_id') or ''}::{name}::{timestamp or ''}",
            "external_id": raw.get("flow_id") or None,
            "timestamp": timestamp,
            "hostname": hostname or None,
            "host": hostname or None,
            "velociraptor_client_id": client_id or None,
            "artifact": raw.get("artifact"),
            "raw_event": raw,
        }
