"""The offline profile's egress gate: an HTTP proxy that forwards only to listed routes.

In ``infra/compose/docker-compose.offline.yml`` every service sits on a Docker
network created with ``internal: true``, which has no route out of the host.
This gate is the one container that also sits on a network that does, and it
is how a connector still reaches the systems an air-gapped SOC legitimately
talks to: an internal SIEM, an EDR console on the same LAN. Everything else is
refused with 403 before a connection is opened.

Routes come from ``AISOC_OFFLINE_ROUTES``, a comma-separated list of::

    siem.corp.example:8089     a hostname and port, matched exactly
    10.20.0.0/16:443           a CIDR and port, matched against the address
                               the destination resolves to
    [fd00::/8]:443             the same for IPv6

A malformed entry stops the gate instead of being skipped: a skipped entry is a
route the operator believes exists. The cloud metadata address is refused even
inside a listed range.

The gate resolves a destination once and connects to the address it checked,
so a second DNS answer cannot redirect an authorised connection. It speaks
``CONNECT`` (HTTPS, any TCP) and absolute-URI HTTP requests, which is what an
``HTTPS_PROXY``/``HTTP_PROXY`` environment makes the common clients send. It
uses only the standard library, so it runs from the API image with nothing
else installed.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit

logger = logging.getLogger("aisoc.egress_gate")

ROUTES_VAR = "AISOC_OFFLINE_ROUTES"
DEFAULT_PORT = 3128
_MAX_HEAD = 16 * 1024
_CONNECT_TIMEOUT = 10.0
_METADATA = (ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254"))
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class Route:
    port: int
    host: str | None = None
    network: IPNetwork | None = None

    def describe(self) -> str:
        return f"{self.host or self.network}:{self.port}"


def parse_routes(raw: str | None) -> list[Route]:
    """The routes in ``raw``, or :class:`ValueError` naming the first bad entry."""
    routes: list[Route] = []
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        match = re.match(r"^\[(?P<v6>[^\]]+)\]:(?P<port>\d+)$", entry) or re.match(r"^(?P<target>[^:\[\]]+):(?P<port>\d+)$", entry)
        if not match:
            raise ValueError(f"{ROUTES_VAR}: {entry!r} is not host:port, cidr:port or [ipv6-cidr]:port")
        port = int(match.group("port"))
        if not 0 < port < 65536:
            raise ValueError(f"{ROUTES_VAR}: {entry!r} has no valid port")
        target = (match.groupdict().get("v6") or match.groupdict().get("target") or "").strip().lower()
        if "/" in target or _is_ip(target):
            try:
                routes.append(Route(port=port, network=ipaddress.ip_network(target, strict=False)))
            except ValueError as exc:
                raise ValueError(f"{ROUTES_VAR}: {entry!r}: {exc}") from exc
        elif _HOSTNAME.match(target):
            routes.append(Route(port=port, host=target))
        else:
            raise ValueError(f"{ROUTES_VAR}: {entry!r} names neither a hostname nor an address range")
    return routes


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


async def authorize(routes: list[Route], host: str, port: int) -> tuple[str | None, str]:
    """``(address to connect to, reason)``; the address is ``None`` when refused."""
    host = host.strip().lower().strip("[]")
    candidates = [r for r in routes if r.port == port]
    if not candidates:
        return None, f"no route lists port {port}"
    if _is_ip(host):
        addresses: list[IPAddress] = [ipaddress.ip_address(host)]
    else:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=1)
        except OSError as exc:
            return None, f"could not resolve {host}: {exc}"
        addresses = []
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]))
            except ValueError:
                continue
        if not addresses:
            return None, f"{host} resolved to no usable address"
    for address in addresses:
        if address in _METADATA:
            return None, "the cloud metadata address is never a route"
    for route in candidates:
        if route.host is not None and route.host == host:
            return str(addresses[0]), f"route {route.describe()}"
    for address in addresses:
        for route in candidates:
            if route.network is not None and address in route.network:
                return str(address), f"route {route.describe()}"
    return None, f"{host}:{port} is not on a listed route"


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copy one direction until either side goes away.

    A peer that drops the connection is how a tunnel ends, not a fault, so
    those two errors end the copy quietly; anything else propagates.
    """
    try:
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
    finally:
        # Closing a socket the peer already dropped can itself raise.
        with contextlib.suppress(OSError, RuntimeError):
            writer.close()


def _log(decision: str, host: str, port: int, reason: str) -> None:
    logger.info(json.dumps({"event": "egress_gate", "decision": decision, "host": host, "port": port, "reason": reason}))


async def _refuse(writer: asyncio.StreamWriter, status: int, reason: str) -> None:
    body = (reason + "\n").encode()
    phrase = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}[status]
    writer.write(
        f"HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )
    try:
        await writer.drain()
    finally:
        writer.close()


def _handler(routes: list[Route]):  # noqa: ANN202 - an asyncio stream callback
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            await _refuse(writer, 400, "incomplete or oversized request head")
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            await _refuse(writer, 400, "malformed request line")
            return
        method, target, version = parts
        if method.upper() == "CONNECT":
            host, _, port_text = target.rpartition(":")
            forward_head = None
        else:
            url = urlsplit(target)
            if url.scheme.lower() != "http" or not url.hostname:
                await _refuse(writer, 400, "only absolute http:// requests and CONNECT are proxied")
                return
            host, port_text = url.hostname, str(url.port or 80)
            path = url.path or "/"
            if url.query:
                path = f"{path}?{url.query}"
            kept = [line for line in lines[1:] if line and not line.lower().startswith(("proxy-", "connection:"))]
            forward_head = "\r\n".join([f"{method} {path} {version}", *kept, "Connection: close", "", ""]).encode("latin-1")
        try:
            port = int(port_text)
        except ValueError:
            await _refuse(writer, 400, "no port in the destination")
            return
        address, reason = await authorize(routes, host, port)
        if address is None:
            _log("refused", host, port, reason)
            await _refuse(writer, 403, f"egress refused: {reason}")
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=_CONNECT_TIMEOUT)
        except (OSError, TimeoutError) as exc:
            _log("unreachable", host, port, str(exc))
            await _refuse(writer, 502, f"could not reach {host}:{port}")
            return
        _log("allowed", host, port, reason)
        if forward_head is None:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
        else:
            upstream_writer.write(forward_head)
            await upstream_writer.drain()
        await asyncio.gather(_pipe(reader, upstream_writer), _pipe(upstream_reader, writer))

    return handle


async def serve(routes: list[Route], *, host: str = "0.0.0.0", port: int = DEFAULT_PORT) -> asyncio.base_events.Server:  # noqa: S104 - a proxy listens on its network
    return await asyncio.start_server(_handler(routes), host, port, limit=_MAX_HEAD)


async def _main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    try:
        routes = parse_routes(os.getenv(ROUTES_VAR))
    except ValueError as exc:
        logger.error(json.dumps({"event": "egress_gate", "error": str(exc)}))
        return 2
    logger.info(json.dumps({"event": "egress_gate", "routes": [r.describe() for r in routes] or "none: everything is refused"}))
    server = await serve(routes, port=int(os.getenv("AISOC_EGRESS_GATE_PORT", str(DEFAULT_PORT))))
    async with server:
        await server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
