"""The Velociraptor connector, against a real gRPC API server over mutual TLS."""

from __future__ import annotations

import pytest
from app.connectors import get_connector_class
from app.connectors.velociraptor import VelociraptorConnector

from tests.velociraptor_server import VelociraptorTestServer

ALERT = {
    "client_id": "C.1a2b3c",
    "name": "Suspicious Mutant",
    "timestamp": "2026-12-22T09:00:00Z",
    "event_data": {"Hostname": "WS-4471", "Name": "Global\\\\evil"},
    "artifact": "Windows.Events.Mutants",
    "artifact_type": "CLIENT_EVENT",
    "flow_id": "F.MONITORING",
}


def _engine(vql: str, env: dict[str, str]):
    if "FROM info()" in vql:
        return [{"Hostname": "velociraptor-server"}]
    if "monitoring(" in vql:
        assert "Server.Internal.Alerts" in vql
        assert env["StartTime"].isdigit()
        return [ALERT, {"_ts": 1}]
    return f"unscripted: {vql}"


def test_the_connector_is_registered_under_its_id() -> None:
    assert get_connector_class("velociraptor") is VelociraptorConnector


@pytest.mark.asyncio
async def test_alerts_arrive_from_the_server_alert_stream() -> None:
    with VelociraptorTestServer(_engine) as server:
        connector = VelociraptorConnector(**server.connector_config())
        assert (await connector.test_connection())["success"] is True
        alerts = await connector.fetch_alerts(since_seconds=600)
    assert len(alerts) == 1, "a row with no alert name is not an alert"
    alert = alerts[0]
    assert alert["title"] == "Velociraptor alert: Suspicious Mutant"
    assert alert["hostname"] == "WS-4471"
    assert alert["velociraptor_client_id"] == "C.1a2b3c"
    assert alert["raw_event"] == ALERT


@pytest.mark.asyncio
async def test_a_foreign_client_certificate_fails_the_connection_test() -> None:
    with VelociraptorTestServer(_engine) as server:
        result = await VelociraptorConnector(**server.foreign_client()).test_connection()
    assert result["success"] is False


@pytest.mark.asyncio
async def test_an_unreachable_server_raises_rather_than_reporting_no_alerts() -> None:
    with VelociraptorTestServer(_engine) as server:
        config = server.connector_config()
    connector = VelociraptorConnector(**config)
    with pytest.raises(Exception):  # noqa: B017 - grpc raises its own RpcError subclass
        await connector.fetch_alerts()
