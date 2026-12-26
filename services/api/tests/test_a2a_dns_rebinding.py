"""A remote agent's hostname cannot be re-resolved to an internal address.

The SSRF guard resolves a hostname and checks every address. If the HTTP
client then resolves the name again to connect, a hostname whose DNS the
remote party controls can answer with a public address for the check and
with an internal one for the connection (DNS rebinding), and the request lands
on whatever listens there. A remote agent's address is exactly such a name: it
is typed in by an operator or read from a card the remote party serves.

These run the real client functions over the real httpx transport against a
real HTTP server on 127.0.0.1, standing in for an internal service. Only name
resolution is scripted, by patching ``socket.getaddrinfo``, which is what both
the guard and the transport call.
"""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from app.services import a2a

pytestmark = pytest.mark.asyncio

CARD = {
    "name": "Remote triage agent",
    "supportedInterfaces": [{"url": "http://agent.rebind.test/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
}


class _Internal(BaseHTTPRequestHandler):
    """An internal service that must never hear from the A2A client."""

    received: list[tuple[str, str, str]] = []

    def _answer(self) -> None:
        _Internal.received.append((self.command, self.path, self.headers.get("Host", "")))
        body = json.dumps(CARD if self.command == "GET" else {"jsonrpc": "2.0", "id": "1", "result": {"ok": True}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        self._answer()

    def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._answer()

    def log_message(self, *_args: Any) -> None:
        return


@pytest.fixture
def internal() -> Iterator[int]:
    _Internal.received = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Internal)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _dns(monkeypatch: pytest.MonkeyPatch, host: str, answers: list[str]) -> list[str]:
    """Answer ``host`` with ``answers`` in turn (the last repeats); everything else as usual."""
    real = socket.getaddrinfo
    asked: list[str] = []

    def fake(name: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        # The transport asks with the IDNA-encoded bytes, the guard with str.
        if (name.decode() if isinstance(name, bytes) else name) != host:
            return real(name, port, *args, **kwargs)
        address = answers[min(len(asked), len(answers) - 1)]
        asked.append(address)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return asked


async def test_a_card_fetch_is_not_rebound_to_an_internal_address(internal: int, monkeypatch: pytest.MonkeyPatch) -> None:
    _dns(monkeypatch, "agent.rebind.test", ["93.184.216.34", "127.0.0.1"])

    with pytest.raises(a2a.A2aClientError):
        await a2a.fetch_card(f"http://agent.rebind.test:{internal}/.well-known/agent-card.json")

    assert _Internal.received == [], f"a rebound hostname reached an internal service: {_Internal.received}"


async def test_a_message_is_not_rebound_to_an_internal_address(internal: int, monkeypatch: pytest.MonkeyPatch) -> None:
    _dns(monkeypatch, "agent.rebind.test", ["93.184.216.34", "127.0.0.1"])

    with pytest.raises(a2a.A2aClientError):
        await a2a.call(
            endpoint_url=f"http://agent.rebind.test:{internal}/a2a",
            protocol_version="1.0",
            token="delegation-token-for-this-test",
            method="message/send",
            params={},
        )

    assert _Internal.received == [], "a delegation token was sent to an internal service through a rebound hostname"


async def test_an_allowed_host_is_reached_at_the_address_checked_with_its_own_name(internal: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pinning must not break a legitimate agent: the request carries the hostname, not the address."""
    monkeypatch.setenv("AISOC_SSRF_ALLOW_HOSTS", "agent.rebind.test")
    asked = _dns(monkeypatch, "agent.rebind.test", ["127.0.0.1"])

    card = await a2a.fetch_card(f"http://agent.rebind.test:{internal}/.well-known/agent-card.json")

    assert card.name == "Remote triage agent"
    assert _Internal.received == [("GET", "/.well-known/agent-card.json", f"agent.rebind.test:{internal}")]
    # The address that was checked is the address connected to: the transport
    # never looks the name up again, so there is no second answer to rebind.
    assert asked == ["127.0.0.1"], f"the hostname was resolved {len(asked)} times"


def _tls_material(tmp_path: Any, hostname: str) -> tuple[str, str, str]:
    """A throwaway CA and a server certificate for ``hostname`` signed by it."""
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def _key() -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(ec.SECP256R1())

    now = datetime.now(UTC)
    ca_key, leaf_key = _key(), _key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test ca")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path, cert_path, key_path = tmp_path / "ca.pem", tmp_path / "cert.pem", tmp_path / "key.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(ca_path), str(cert_path), str(key_path)


async def test_https_to_a_pinned_address_still_verifies_the_certificate_for_the_hostname(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pinned connection presents the hostname as the TLS server name and checks the certificate against it."""
    import ssl

    import httpx

    ca, cert, key = _tls_material(tmp_path, "agent.rebind.test")
    _Internal.received = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Internal)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert, key)
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("AISOC_SSRF_ALLOW_HOSTS", "agent.rebind.test,other.rebind.test")
    _dns(monkeypatch, "agent.rebind.test", ["127.0.0.1"])
    client_ctx = ssl.create_default_context(cafile=ca)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        async with httpx.AsyncClient(verify=client_ctx, follow_redirects=False) as client:
            card = await a2a.fetch_card(f"https://agent.rebind.test:{port}/.well-known/agent-card.json", client=client)
        assert card.name == "Remote triage agent"

        # A certificate for one name does not satisfy a request for another,
        # even though both are pinned to the same address.
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))])
        async with httpx.AsyncClient(verify=client_ctx, follow_redirects=False) as client:
            with pytest.raises(a2a.A2aClientError):
                await a2a.fetch_card(f"https://other.rebind.test:{port}/.well-known/agent-card.json", client=client)
    finally:
        server.shutdown()
        server.server_close()
