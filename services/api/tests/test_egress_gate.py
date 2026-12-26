"""The offline profile's egress gate forwards only to the routes an operator listed (#2592).

In the offline profile every service sits on a Docker network with no route
out. The gate is the one container with a second network, and it is how a
connector still reaches an internal SIEM. These run the real gate on a real
socket and point it at real local servers: an allowed route must carry
traffic, anything else must be refused before a connection is opened.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from app.scripts import egress_gate

pytestmark = pytest.mark.asyncio


class _Target:
    """A TCP service that records every connection and answers HTTP or echoes."""

    def __init__(self) -> None:
        self.connections = 0
        self.server: asyncio.base_events.Server | None = None
        self.port = 0

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        first = await reader.read(4096)
        if first.startswith(b"GET "):
            body = b"siem says hello"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        else:
            writer.write(b"echo:" + first)
        await writer.drain()
        writer.close()

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()


@pytest_asyncio.fixture
async def target() -> AsyncIterator[_Target]:
    t = _Target()
    await t.start()
    try:
        yield t
    finally:
        await t.stop()


async def _gate(routes: str) -> tuple[asyncio.base_events.Server, int]:
    server = await egress_gate.serve(egress_gate.parse_routes(routes), host="127.0.0.1", port=0)
    return server, server.sockets[0].getsockname()[1]


async def _exchange(gate_port: int, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", gate_port)
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(65536), timeout=5)
    writer.close()
    return data


async def test_an_allowed_route_is_tunnelled(target: _Target) -> None:
    server, port = await _gate(f"127.0.0.1/32:{target.port}")
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"CONNECT 127.0.0.1:{target.port} HTTP/1.1\r\nHost: 127.0.0.1:{target.port}\r\n\r\n".encode())
        await writer.drain()
        status = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert status.startswith(b"HTTP/1.1 200"), status
        writer.write(b"telemetry")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(100), timeout=5) == b"echo:telemetry"
        writer.close()
    finally:
        server.close()
    assert target.connections == 1


async def test_an_unlisted_destination_is_refused_before_any_connection(target: _Target) -> None:
    server, port = await _gate(f"127.0.0.1/32:{target.port + 1}")
    try:
        reply = await _exchange(port, f"CONNECT 127.0.0.1:{target.port} HTTP/1.1\r\n\r\n".encode())
    finally:
        server.close()
    assert reply.startswith(b"HTTP/1.1 403"), reply
    assert target.connections == 0, "the gate opened a connection to a destination nobody listed"


async def test_no_routes_means_nothing_leaves(target: _Target) -> None:
    server, port = await _gate("")
    try:
        reply = await _exchange(port, f"CONNECT 127.0.0.1:{target.port} HTTP/1.1\r\n\r\n".encode())
    finally:
        server.close()
    assert reply.startswith(b"HTTP/1.1 403")
    assert target.connections == 0


async def test_plain_http_to_an_allowed_host_is_forwarded(target: _Target, monkeypatch: pytest.MonkeyPatch) -> None:
    _resolve(monkeypatch, {"siem.corp.test": "127.0.0.1"})
    server, port = await _gate(f"siem.corp.test:{target.port}")
    try:
        reply = await _exchange(
            port, f"GET http://siem.corp.test:{target.port}/services/search HTTP/1.1\r\nHost: siem.corp.test\r\n\r\n".encode()
        )
    finally:
        server.close()
    assert reply.startswith(b"HTTP/1.1 200") and reply.endswith(b"siem says hello"), reply


async def test_a_hostname_route_does_not_admit_a_different_hostname(target: _Target, monkeypatch: pytest.MonkeyPatch) -> None:
    _resolve(monkeypatch, {"siem.corp.test": "127.0.0.1", "exfil.example": "127.0.0.1"})
    server, port = await _gate(f"siem.corp.test:{target.port}")
    try:
        reply = await _exchange(port, f"CONNECT exfil.example:{target.port} HTTP/1.1\r\n\r\n".encode())
    finally:
        server.close()
    assert reply.startswith(b"HTTP/1.1 403")
    assert target.connections == 0


async def test_a_cidr_route_checks_the_address_a_name_resolves_to(target: _Target, monkeypatch: pytest.MonkeyPatch) -> None:
    _resolve(monkeypatch, {"inside.corp.test": "127.0.0.1", "outside.corp.test": "203.0.113.9"})
    server, port = await _gate(f"127.0.0.0/8:{target.port}")
    try:
        inside = await _exchange(port, f"CONNECT inside.corp.test:{target.port} HTTP/1.1\r\n\r\n".encode())
        outside = await _exchange(port, f"CONNECT outside.corp.test:{target.port} HTTP/1.1\r\n\r\n".encode())
    finally:
        server.close()
    assert inside.startswith(b"HTTP/1.1 200")
    assert outside.startswith(b"HTTP/1.1 403")


async def test_cloud_metadata_is_refused_even_inside_a_listed_range() -> None:
    server, port = await _gate("169.254.0.0/16:80")
    try:
        reply = await _exchange(port, b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n")
    finally:
        server.close()
    assert reply.startswith(b"HTTP/1.1 403")


@pytest.mark.parametrize("bad", ["siem.corp.test", "10.0.0.0/8", "siem:notaport", "10.0.0.0/33:443", ":443"])
def test_a_malformed_route_stops_the_gate_rather_than_being_skipped(bad: str) -> None:
    with pytest.raises(ValueError):
        egress_gate.parse_routes(bad)


def _resolve(monkeypatch: pytest.MonkeyPatch, names: dict[str, str]) -> None:
    real = socket.getaddrinfo

    def fake(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        if name in names:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (names[name], port or 0))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
