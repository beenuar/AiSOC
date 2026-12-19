"""The evidence bundle's public-key signer, kept outside the API process.

#2432 (c). The HMAC on an evidence bundle is tamper-evidence: anyone who
holds the deployment's secret can produce one, and the API process holds
it. A public-key signature is only worth more than that if the private
key is somewhere the API process cannot read. So this module never sees a
private key. It sends a short statement (see
:func:`app.services.evidence_bundle.signing_statement`) to a signer that
holds the key, gets back a signature and the public key, checks the
signature itself, and attaches it.

The signer
----------
Anything that implements :class:`EvidenceSigner`. The one shipped here is
:class:`HttpEvidenceSigner`, which speaks a small JSON contract to a
sidecar on the deployment's own network; a KMS or Vault transit key that
supports Ed25519 sits behind such a sidecar. The contract, version 1::

    POST <EVIDENCE_SIGNER_URL>
    {"purpose": "aisoc-evidence-bundle", "message": "<base64 statement>"}

    200 {"algorithm": "Ed25519", "key_uid": "<key id>",
         "public_key": "<base64, 32 bytes>", "signature": "<base64, 64 bytes>"}

What the sidecar sees is a payload digest, the deployment's authority
name and the run's chain position: no alert, no prompt, no hostname. A
sidecar may parse the statement and refuse anything that is not one,
which is how it avoids becoming a general signing oracle.

The key is pinned
-----------------
The deployment names the one key its signer may use, in
``EVIDENCE_SIGNER_KEY_UID`` and ``EVIDENCE_SIGNER_PUBLIC_KEY``, and both
are required once ``EVIDENCE_SIGNER_URL`` is set. A signer that answers
with any other key fails the export, so a signer URL pointed at the
wrong service (or a sidecar that was swapped) is caught by the
deployment at export time, not by an auditor holding a key that no
bundle matches.

Failure is loud. A configured signer that is down, slow, answers with a
key other than the pinned one or with a signature that does not verify
fails the export rather than quietly producing an HMAC-only bundle,
because a deployment that promised a public-key signature and silently
dropped it would mislead exactly the reader who relies on it. A missing
or malformed pin fails it the same way, before the signer is called.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from app.services.evidence_bundle import PUBLIC_KEY_ALGORITHM, attach_public_key_signature, signing_statement

__all__ = [
    "SIGNER_PURPOSE",
    "EvidenceSigner",
    "HttpEvidenceSigner",
    "SignerError",
    "SignerPin",
    "SignerResult",
    "countersign",
    "signer_pin",
]

#: Sent with every request so a sidecar that serves more than one caller
#: can tell what it is being asked to sign.
SIGNER_PURPOSE = "aisoc-evidence-bundle"


class SignerError(RuntimeError):
    """The external signer could not produce a usable signature."""


@dataclass(frozen=True)
class SignerResult:
    algorithm: str
    key_uid: str
    public_key: bytes
    signature: bytes


@dataclass(frozen=True)
class SignerPin:
    """The one key this deployment's signer is allowed to sign with."""

    key_uid: str
    public_key: bytes


#: Raw Ed25519 public keys are 32 bytes.
_ED25519_PUBLIC_KEY_BYTES = 32


def signer_pin(key_uid: str, public_key: str) -> SignerPin:
    """Read the pin from ``EVIDENCE_SIGNER_KEY_UID`` and ``EVIDENCE_SIGNER_PUBLIC_KEY``.

    Both are required when a signer is configured: without them the
    export would accept whatever key answers at the signer URL. A missing
    or malformed value raises :class:`SignerError`, which the export
    route turns into a 503 naming the setting.
    """
    if not key_uid:
        raise SignerError("EVIDENCE_SIGNER_URL is set but EVIDENCE_SIGNER_KEY_UID is empty; pin the signer's key_uid")
    if not public_key:
        raise SignerError("EVIDENCE_SIGNER_URL is set but EVIDENCE_SIGNER_PUBLIC_KEY is empty; pin the signer's public key")
    try:
        raw = base64.b64decode(public_key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError("EVIDENCE_SIGNER_PUBLIC_KEY is not standard base64") from exc
    if len(raw) != _ED25519_PUBLIC_KEY_BYTES:
        raise SignerError(f"EVIDENCE_SIGNER_PUBLIC_KEY must be a raw {_ED25519_PUBLIC_KEY_BYTES}-byte Ed25519 key; got {len(raw)} bytes")
    return SignerPin(key_uid=key_uid, public_key=raw)


class EvidenceSigner(Protocol):
    """Signs a statement with a key the caller never holds."""

    async def sign(self, message: bytes) -> SignerResult: ...


def _decode(value: Any, *, what: str) -> bytes:
    if not isinstance(value, str):
        raise SignerError(f"signer response has no {what}")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError(f"signer response {what} is not standard base64") from exc


class HttpEvidenceSigner:
    """A sidecar that holds the Ed25519 key, reached over HTTP."""

    def __init__(self, url: str, *, timeout_seconds: float = 5.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        if not url:
            raise ValueError("HttpEvidenceSigner needs the signer's URL")
        self._url = url
        self._timeout = timeout_seconds
        self._transport = transport

    async def sign(self, message: bytes) -> SignerResult:
        body = {"purpose": SIGNER_PURPOSE, "message": base64.b64encode(message).decode("ascii")}
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                response = await client.post(self._url, json=body)
        except httpx.HTTPError as exc:
            raise SignerError(f"evidence signer unreachable: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise SignerError(f"evidence signer answered HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise SignerError("evidence signer answered with something that is not JSON") from exc
        if not isinstance(data, dict):
            raise SignerError("evidence signer answered with JSON that is not an object")
        algorithm = data.get("algorithm")
        if algorithm != PUBLIC_KEY_ALGORITHM:
            raise SignerError(f"evidence signer used {algorithm!r}; only {PUBLIC_KEY_ALGORITHM} is accepted")
        key_uid = data.get("key_uid")
        if not isinstance(key_uid, str) or not key_uid:
            raise SignerError("evidence signer response has no key_uid")
        return SignerResult(
            algorithm=algorithm,
            key_uid=key_uid,
            public_key=_decode(data.get("public_key"), what="public_key"),
            signature=_decode(data.get("signature"), what="signature"),
        )


async def countersign(bundle: dict[str, Any], signer: EvidenceSigner, *, pin: SignerPin) -> dict[str, Any]:
    """Add the signer's public-key signature beside the bundle's HMAC.

    The signer must answer with the pinned key, and the signature is
    verified against the statement before it is attached, so a signer
    returning another key or the wrong bytes fails here.
    """
    result = await signer.sign(signing_statement(bundle["integrity"]))
    if result.key_uid != pin.key_uid:
        raise SignerError(f"evidence signer answered with key_uid {result.key_uid!r}; EVIDENCE_SIGNER_KEY_UID pins {pin.key_uid!r}")
    if result.public_key != pin.public_key:
        raise SignerError("evidence signer answered with a public key other than the one EVIDENCE_SIGNER_PUBLIC_KEY pins")
    try:
        return attach_public_key_signature(
            bundle,
            algorithm=result.algorithm,
            key_uid=result.key_uid,
            public_key=result.public_key,
            signature=result.signature,
        )
    except ValueError as exc:
        raise SignerError(str(exc)) from exc
