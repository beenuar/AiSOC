"""A real Velociraptor-shaped gRPC API server for tests.

Not a mock of the client: the actions service's own gRPC transport connects
to this over mutual TLS, sends ``proto.API/Query`` with the stubs Velociraptor
publishes, and reads streamed ``VQLResponse`` messages back. Only the VQL
engine behind it is scripted: ``handler(vql, env)`` returns the rows a query
would produce, or a string to send as a query log (what a failing VQL
function does).

Certificates are minted per server: a CA, a server certificate issued to
``VelociraptorServer`` (the name Velociraptor's own API certificates carry),
and a client certificate from the same CA. ``foreign_client()`` mints one from
a different CA, so tests can show the server refuses it.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable
from concurrent import futures
from typing import Any

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pyvelociraptor import api_pb2, api_pb2_grpc

Handler = Callable[[str, dict[str, str]], list[dict[str, Any]] | str]


def _pem_key(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _pem_cert(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _issue(
    cn: str, issuer_key: Any, issuer_name: x509.Name | None, *, ca: bool = False, server: bool = False
) -> tuple[Any, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name or name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return key, cert


class _Servicer(api_pb2_grpc.APIServicer):
    def __init__(self, server: VelociraptorTestServer) -> None:
        self._server = server

    def Query(self, request: Any, context: Any) -> Any:  # noqa: N802 - the gRPC method name
        env = {e.key: e.value for e in request.env}
        for q in request.Query:
            self._server.queries.append((q.VQL, env, request.org_id))
            answer = self._server.handler(q.VQL, env)
            if isinstance(answer, str):
                yield api_pb2.VQLResponse(log=answer, Query=q)
            else:
                yield api_pb2.VQLResponse(Response=json.dumps(answer), Query=q, total_rows=len(answer))


class VelociraptorTestServer:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.queries: list[tuple[str, dict[str, str], str]] = []
        ca_key, ca_cert = _issue("Velociraptor CA", None, None, ca=True)
        server_key, server_cert = _issue("VelociraptorServer", ca_key, ca_cert.subject, server=True)
        client_key, client_cert = _issue("aisoc", ca_key, ca_cert.subject)
        self.ca_pem = _pem_cert(ca_cert)
        self.client_cert_pem = _pem_cert(client_cert)
        self.client_key_pem = _pem_key(client_key)
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
        api_pb2_grpc.add_APIServicer_to_server(_Servicer(self), self._server)
        creds = grpc.ssl_server_credentials(
            [(_pem_key(server_key).encode(), _pem_cert(server_cert).encode())],
            root_certificates=self.ca_pem.encode(),
            require_client_auth=True,
        )
        self.port = self._server.add_secure_port("localhost:0", creds)

    def __enter__(self) -> VelociraptorTestServer:
        self._server.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.stop(grace=None)

    def connector_config(self) -> dict[str, str]:
        """The four api_client fields, in connector schema names."""
        return {
            "api_connection_string": f"localhost:{self.port}",
            "ca_certificate": self.ca_pem,
            "client_cert": self.client_cert_pem,
            "client_private_key": self.client_key_pem,
        }

    def foreign_client(self) -> dict[str, str]:
        """A client identity this server's CA never issued."""
        other_ca_key, other_ca = _issue("Somebody else's CA", None, None, ca=True)
        key, cert = _issue("aisoc", other_ca_key, other_ca.subject)
        return {**self.connector_config(), "client_cert": _pem_cert(cert), "client_private_key": _pem_key(key)}
