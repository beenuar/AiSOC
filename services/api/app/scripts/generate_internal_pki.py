"""Issue the certificates the encrypted-transport profile runs on (#2591).

Runs as the ``pki-init`` one-shot service in
``infra/compose/docker-compose.tls.yml``, before anything that needs a
certificate. It creates a private certificate authority, a server certificate
for each datastore, and a client certificate for each service that talks to
them, and writes each into the volume of the one consumer that needs it:

* ``<root>/authority``: the CA's key. Mounted into this service alone; no
  other container ever holds it.
* ``<root>/<consumer>``: ``ca.pem``, the consumer's ``cert.pem`` and
  ``key.pem`` (Kafka also gets ``keystore.pem``, key and chain in one file,
  which is how a broker takes a PEM keystore), and ``trust.pem``: the public
  roots plus this CA, so a service that trusts the internal CA still verifies
  the vendors it calls over HTTPS.

Each key is owned by the user its image runs as and readable by no one else.
Re-running is safe: an existing CA is kept, and a leaf certificate is reissued
only if it is missing, signed by another CA, or within 30 days of expiry.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 3650
LEAF_DAYS = 397
RENEW_WITHIN = dt.timedelta(days=30)


@dataclass(frozen=True)
class Consumer:
    """One volume, and the certificate it holds."""

    name: str
    dns_names: tuple[str, ...]
    server: bool
    uid: int
    gid: int
    keystore: bool = False


#: The datastores serve TLS; the services are their clients. The uids are the
#: users the images run as: postgres:16-alpine (70; Postgres accepts a key its
#: own user owns at 0600), redis:7-alpine (999), confluentinc/cp-kafka
#: (1000), and the AiSOC service images, which run as root.
CONSUMERS: tuple[Consumer, ...] = (
    Consumer("postgres", ("postgres", "localhost"), server=True, uid=70, gid=70),
    Consumer("redis", ("redis", "localhost"), server=True, uid=999, gid=999),
    Consumer("kafka", ("kafka", "localhost"), server=True, uid=1000, gid=1000, keystore=True),
    *(
        Consumer(service, (service,), server=False, uid=0, gid=0)
        for service in ("api", "ingest-worker", "fusion", "agents", "actions", "connectors", "threatintel", "realtime")
    ),
)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


#: Every file is owner-only: each volume belongs to the one consumer that
#: reads it, so nothing here needs group or other access, keys or not.
OWNER_ONLY = 0o600


def _write(path: Path, data: bytes, *, uid: int, gid: int) -> None:
    """Write atomically and owner-only from the first byte.

    Creating the file through ``write_bytes`` and tightening it afterwards
    left every private key readable under the process umask for the moment
    in between, so the file is created with its final mode and never widened.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, OWNER_ONLY)
    try:
        # O_CREAT's mode is ignored for a file that already exists.
        os.fchmod(fd, OWNER_ONLY)
        os.write(fd, data)
    finally:
        os.close(fd)
    if os.geteuid() == 0:
        os.chown(tmp, uid, gid)
    tmp.replace(path)


def load_or_create_ca(authority: Path) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key_path, cert_path = authority / "ca-key.pem", authority / "ca.pem"
    if key_path.is_file() and cert_path.is_file():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        return key, x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = _key()
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AiSOC"), x509.NameAttribute(NameOID.COMMON_NAME, "AiSOC internal CA")])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write(key_path, _pem_key(key), uid=0, gid=0)
    _write(cert_path, cert.public_bytes(serialization.Encoding.PEM), uid=0, gid=0)
    return key, cert


def _needs_issue(cert_path: Path, ca: x509.Certificate) -> bool:
    if not cert_path.is_file():
        return True
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    if cert.issuer != ca.subject:
        return True
    try:
        cert.verify_directly_issued_by(ca)
    except (ValueError, TypeError, Exception):  # noqa: BLE001 - any verification failure means reissue
        return True
    return cert.not_valid_after_utc - _now() < RENEW_WITHIN


def issue(consumer: Consumer, ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate) -> tuple[bytes, bytes]:
    key = _key()
    now = _now()
    sans: list[x509.GeneralName] = [x509.DNSName(n) for n in consumer.dns_names]
    if consumer.server:
        sans.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    usages = [ExtendedKeyUsageOID.CLIENT_AUTH]
    if consumer.server:
        # A broker is also a client of itself on the inter-broker listener.
        usages.insert(0, ExtendedKeyUsageOID.SERVER_AUTH)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AiSOC"), x509.NameAttribute(NameOID.COMMON_NAME, consumer.name)])
        )
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=LEAF_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return _pem_key(key), cert.public_bytes(serialization.Encoding.PEM)


def public_roots() -> bytes:
    """The public roots every client keeps trusting alongside the internal CA.

    Not optional. A ``trust.pem`` holding only the internal CA would leave
    every service that points ``SSL_CERT_FILE`` at it unable to reach any
    public endpoint (a connector calling its vendor, an intel feed), and it
    would fail later and far from here. So a missing bundle stops generation.
    ``certifi`` is in the API's locked set through httpx.
    """
    import certifi  # noqa: PLC0415 - only the PKI init container needs it

    roots = Path(certifi.where()).read_bytes()
    if b"BEGIN CERTIFICATE" not in roots:
        raise RuntimeError(f"the public root bundle at {certifi.where()} holds no certificates")
    return roots


def generate(root: Path) -> dict[str, str]:
    """Issue whatever is missing or due. Returns ``consumer -> issued|kept``."""
    ca_key, ca = load_or_create_ca(root / "authority")
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    trust = public_roots().rstrip(b"\n") + b"\n" + ca_pem
    outcome: dict[str, str] = {}
    for consumer in CONSUMERS:
        directory = root / consumer.name
        cert_path = directory / "cert.pem"
        public = {"uid": consumer.uid, "gid": consumer.gid}
        _write(directory / "ca.pem", ca_pem, **public)
        _write(directory / "trust.pem", trust, **public)
        if not _needs_issue(cert_path, ca):
            outcome[consumer.name] = "kept"
            continue
        key_pem, cert_pem = issue(consumer, ca_key, ca)
        _write(directory / "key.pem", key_pem, uid=consumer.uid, gid=consumer.gid)
        _write(cert_path, cert_pem + ca_pem, **public)
        if consumer.keystore:
            _write(directory / "keystore.pem", key_pem + cert_pem + ca_pem, uid=consumer.uid, gid=consumer.gid)
        outcome[consumer.name] = "issued"
    return outcome


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "/pki")
    for name, what in generate(root).items():
        print(f"aisoc pki: {name}: {what}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
