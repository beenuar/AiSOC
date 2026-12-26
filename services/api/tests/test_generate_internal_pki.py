"""The encrypted-transport profile's certificates are usable and contained (#2591).

Each certificate is checked the way its consumer will use it: a real TLS
handshake between a server and a client built from the generated files, with
hostname verification on, and client authentication required.
"""

from __future__ import annotations

import socket
import ssl
import stat
import threading
from pathlib import Path
from typing import cast

import pytest
from app.scripts import generate_internal_pki as pki
from cryptography import x509


@pytest.fixture
def root(tmp_path: Path) -> Path:
    pki.generate(tmp_path)
    return tmp_path


def _handshake(root: Path, server: str, client: str, *, server_hostname: str, client_cert: bool = True) -> str:
    """A real TLS handshake on 127.0.0.1; returns the client CN the server saw, or raises."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(root / server / "cert.pem", root / server / "key.pem")
    server_ctx.load_verify_locations(root / server / "ca.pem")
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    seen: dict[str, str] = {}

    def serve() -> None:
        conn, _ = listener.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True) as tls:
                peer = tls.getpeercert()
                if peer is None:
                    raise ssl.SSLError("the client presented no certificate")
                # `getpeercert()` types every value as a union; "subject" is
                # always relative distinguished names of (attribute, value).
                rdns = cast("tuple[tuple[tuple[str, str], ...], ...]", peer["subject"])
                seen["cn"] = dict(rdn[0] for rdn in rdns)["commonName"]
                tls.sendall(b"ok")
        except (ssl.SSLError, OSError) as exc:
            seen["error"] = str(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client_ctx = ssl.create_default_context(cafile=str(root / client / "ca.pem"))
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if client_cert:
        client_ctx.load_cert_chain(root / client / "cert.pem", root / client / "key.pem")
    try:
        with socket.create_connection(listener.getsockname()) as raw, client_ctx.wrap_socket(raw, server_hostname=server_hostname) as tls:
            tls.recv(2)
    finally:
        thread.join(timeout=5)
        listener.close()
    if "error" in seen:
        raise ssl.SSLError(seen["error"])
    return seen["cn"]


@pytest.mark.parametrize("server", ["postgres", "redis", "kafka"])
def test_each_service_authenticates_to_each_datastore_by_name(root: Path, server: str) -> None:
    assert _handshake(root, server, "fusion", server_hostname=server) == "fusion"


def test_a_datastore_certificate_does_not_answer_for_another_name(root: Path) -> None:
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(root, "redis", "api", server_hostname="postgres")


def test_a_client_without_a_certificate_is_refused(root: Path) -> None:
    with pytest.raises((ssl.SSLError, ConnectionResetError, OSError)):
        _handshake(root, "kafka", "api", server_hostname="kafka", client_cert=False)


def test_a_certificate_from_another_authority_is_refused(root: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    other = tmp_path_factory.mktemp("other")
    pki.generate(other)
    for name in ("cert.pem", "key.pem"):
        (root / "api" / name).write_bytes((other / "api" / name).read_bytes())
    with pytest.raises((ssl.SSLError, ConnectionResetError, OSError)):
        _handshake(root, "postgres", "api", server_hostname="postgres")


def test_the_authority_key_stays_in_the_authority_volume(root: Path) -> None:
    ca_key = (root / "authority" / "ca-key.pem").read_bytes()
    for consumer in pki.CONSUMERS:
        for path in (root / consumer.name).iterdir():
            assert ca_key not in path.read_bytes(), f"{path} carries the CA's key"


def test_keys_are_not_readable_by_others(root: Path) -> None:
    for consumer in pki.CONSUMERS:
        mode = stat.S_IMODE((root / consumer.name / "key.pem").stat().st_mode)
        assert mode & 0o007 == 0, f"{consumer.name} key is {oct(mode)}"
    assert stat.S_IMODE((root / "authority" / "ca-key.pem").stat().st_mode) == 0o600


def test_the_trust_bundle_keeps_the_public_roots(root: Path) -> None:
    trust = (root / "api" / "trust.pem").read_bytes()
    assert trust.count(b"BEGIN CERTIFICATE") > 50, "a service trusting only the internal CA could not call a vendor over HTTPS"
    assert (root / "api" / "ca.pem").read_bytes() in trust


def test_rerunning_keeps_the_authority_and_valid_certificates(root: Path) -> None:
    ca_before = (root / "authority" / "ca.pem").read_bytes()
    cert_before = (root / "api" / "cert.pem").read_bytes()

    outcome = pki.generate(root)

    assert (root / "authority" / "ca.pem").read_bytes() == ca_before
    assert (root / "api" / "cert.pem").read_bytes() == cert_before
    assert set(outcome.values()) == {"kept"}


def test_a_certificate_signed_by_a_replaced_authority_is_reissued(root: Path) -> None:
    for name in ("ca.pem", "ca-key.pem"):
        (root / "authority" / name).unlink()

    outcome = pki.generate(root)

    assert set(outcome.values()) == {"issued"}
    ca = x509.load_pem_x509_certificate((root / "authority" / "ca.pem").read_bytes())
    leaf = x509.load_pem_x509_certificate((root / "kafka" / "cert.pem").read_bytes())
    leaf.verify_directly_issued_by(ca)


def test_the_kafka_keystore_is_key_then_chain(root: Path) -> None:
    keystore = (root / "kafka" / "keystore.pem").read_text()
    assert keystore.index("PRIVATE KEY") < keystore.index("BEGIN CERTIFICATE")
    assert keystore.count("BEGIN CERTIFICATE") == 2


def test_an_empty_public_root_bundle_stops_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A trust.pem with only the internal CA would break every public HTTPS call later, far from here."""
    import certifi

    empty = tmp_path / "empty.pem"
    empty.write_bytes(b"")
    monkeypatch.setattr(certifi, "where", lambda: str(empty))
    with pytest.raises(RuntimeError, match="holds no certificates"):
        pki.generate(tmp_path / "pki")
    assert not (tmp_path / "pki" / "api" / "trust.pem").exists()


def test_nothing_in_the_tree_is_readable_by_anyone_but_its_owner(root: Path) -> None:
    exposed = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and stat.S_IMODE(p.stat().st_mode) & 0o077]
    assert exposed == []


def test_a_file_is_owner_only_from_its_first_byte(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Under a permissive umask the key is already 0600 when its bytes are written."""
    seen: list[int] = []
    real_write = pki.os.write

    def spy(fd: int, data: bytes) -> int:
        seen.append(stat.S_IMODE(pki.os.fstat(fd).st_mode))
        return real_write(fd, data)

    monkeypatch.setattr(pki.os, "write", spy)
    old = pki.os.umask(0)
    try:
        pki._write(tmp_path / "key.pem", b"secret", uid=0, gid=0)
    finally:
        pki.os.umask(old)
    assert seen == [0o600]
    assert stat.S_IMODE((tmp_path / "key.pem").stat().st_mode) == 0o600


def test_rewriting_a_wider_file_narrows_it(tmp_path: Path) -> None:
    """A file left from an older layout (0644) is narrowed, not reused with its old mode."""
    target = tmp_path / "cert.pem"
    target.write_bytes(b"old")
    target.with_suffix(".pem.tmp").write_bytes(b"stale")
    target.with_suffix(".pem.tmp").chmod(0o644)
    pki._write(target, b"new", uid=0, gid=0)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600 and target.read_bytes() == b"new"
