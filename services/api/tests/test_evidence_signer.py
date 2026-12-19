"""Evidence bundles countersigned with Ed25519 by a signer outside the API.

#2432 (c). The signer here is a real HTTP server on a loopback port, run
on a thread, holding a key this test generates. It stands in for the
sidecar, so the client is exercised over a real socket and a real HTTP
exchange rather than a mock transport; the private key exists only in
the test's sidecar, which is the arrangement the design asks for.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from app.services.evidence_bundle import (
    PUBLIC_KEY_ALGORITHM,
    BundleVerificationError,
    build_bundle,
    serialize_bundle,
    signing_statement,
    verify_bundle,
)
from app.services.evidence_signer import SIGNER_PURPOSE, HttpEvidenceSigner, SignerError, SignerPin, countersign, signer_pin
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEY = "evidence_bundle_ci_secret_at_least_32_chars"
RUN_ID = uuid.UUID("11111111-2222-3333-4444-555555555555")
WHEN = datetime(2026, 10, 2, 12, 0, 0, tzinfo=UTC)
API_APP = Path(__file__).resolve().parents[1] / "app"


def _raw_public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class _Sidecar:
    """The signer, as a deployment would run it beside the API."""

    def __init__(self, private: Ed25519PrivateKey, *, key_uid: str = "evidence-signer-1", mode: str = "ok") -> None:
        self.private = private
        self.key_uid = key_uid
        self.mode = mode
        self.requests: list[dict] = []
        sidecar = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                sidecar.requests.append(body)
                message = base64.b64decode(body["message"])
                if sidecar.mode == "error":
                    self._reply(500, {"error": "key unavailable"})
                    return
                signature = sidecar.private.sign(message)
                if sidecar.mode == "wrong-signature":
                    signature = sidecar.private.sign(message + b"x")
                self._reply(
                    200,
                    {
                        "algorithm": PUBLIC_KEY_ALGORITHM,
                        "key_uid": sidecar.key_uid,
                        "public_key": base64.b64encode(_raw_public(sidecar.private)).decode(),
                        "signature": base64.b64encode(signature).decode(),
                    },
                )

            def _reply(self, code: int, data: dict) -> None:
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1/sign"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sidecar() -> Iterator[_Sidecar]:
    running = _Sidecar(Ed25519PrivateKey.generate())
    yield running
    running.close()


def _bundle(*, authority_uid: str | None = "aisoc-prod-eu-1") -> dict:
    events = [
        {
            "id": uuid.UUID(int=seq),
            "seq": seq,
            "kind": "tool_call",
            "agent": "aisoc-recon",
            "summary": f"step {seq}",
            "ts": WHEN,
            "duration_ms": 10,
            "input_hash": None,
            "output_hash": None,
            "payload": {"prompt": "SYSTEM: secret estate WIN-FIN-02", "rows": seq},
        }
        for seq in (1, 2)
    ]
    run = {"id": RUN_ID, "tenant_id": uuid.UUID(int=1), "case_id": "CASE-1", "status": "completed", "started_at": WHEN}
    return build_bundle(run=run, events=events, signing_key=KEY, authority_uid=authority_uid)


def _pin(sidecar: _Sidecar) -> SignerPin:
    """The pin a deployment running this sidecar would configure."""
    return SignerPin(key_uid=sidecar.key_uid, public_key=_raw_public(sidecar.private))


async def _signed(sidecar: _Sidecar, **kwargs: object) -> dict:
    return await countersign(_bundle(**kwargs), HttpEvidenceSigner(sidecar.url), pin=_pin(sidecar))  # type: ignore[arg-type]


def _trusted(sidecar: _Sidecar) -> dict[str, bytes]:
    return {sidecar.key_uid: _raw_public(sidecar.private)}


class TestVerificationAcceptsEitherKey:
    async def test_a_public_key_alone_verifies_it(self, sidecar: _Sidecar) -> None:
        """The point of the change: an auditor with no access to the
        deployment's secret can check the bundle."""
        bundle = await _signed(sidecar)
        reparsed = json.loads(serialize_bundle(bundle))
        assert verify_bundle(reparsed, public_keys=_trusted(sidecar))["run"]["id"] == str(RUN_ID)

    async def test_the_hmac_alone_still_verifies_it(self, sidecar: _Sidecar) -> None:
        bundle = await _signed(sidecar)
        assert verify_bundle(json.loads(serialize_bundle(bundle)), signing_key=KEY)["run"]["id"] == str(RUN_ID)

    async def test_both_together_verify_it(self, sidecar: _Sidecar) -> None:
        bundle = await _signed(sidecar)
        assert verify_bundle(bundle, signing_key=KEY, public_keys=_trusted(sidecar))

    def test_neither_is_refused_rather_than_passed(self) -> None:
        with pytest.raises(BundleVerificationError, match="nothing to verify against"):
            verify_bundle(_bundle())

    def test_an_hmac_only_bundle_does_not_pass_a_public_key_check(self, sidecar: _Sidecar) -> None:
        """Absent is not valid: no signature by a trusted key is a
        failure, not a skip."""
        with pytest.raises(BundleVerificationError, match="no Ed25519 signature by a key you trust"):
            verify_bundle(_bundle(), public_keys=_trusted(sidecar))


class TestTheEnvelopeDoesNotMove:
    async def test_the_hmac_and_digest_are_unchanged(self, sidecar: _Sidecar) -> None:
        plain, signed = _bundle(), await _signed(sidecar)
        assert signed["payload"] == plain["payload"]
        assert signed["integrity"]["signature"] == plain["integrity"]["signature"]
        assert signed["integrity"]["payload_sha256"] == plain["integrity"]["payload_sha256"]

    async def test_the_signature_is_appended_to_the_existing_list(self, sidecar: _Sidecar) -> None:
        signatures = (await _signed(sidecar))["integrity"]["attestation_list"][0]["signatures"]
        assert [s["algorithm"] for s in signatures] == ["HMAC-SHA256", "Ed25519"]
        assert signatures[1]["algorithm_id"] == 99
        assert "statement" in signatures[1]["serialization"].lower()

    async def test_two_exports_are_still_byte_identical(self, sidecar: _Sidecar) -> None:
        """Ed25519 is deterministic, so countersigning keeps the
        round-trip property the format rests on."""
        assert serialize_bundle(await _signed(sidecar)) == serialize_bundle(await _signed(sidecar))

    async def test_a_pre_chain_bundle_still_verifies_with_the_hmac(self) -> None:
        raw = (Path(__file__).parent / "fixtures" / "evidence_bundle_pre_chain.bundle.json").read_bytes()
        assert verify_bundle(json.loads(raw), signing_key=KEY)["run"]["id"] == str(RUN_ID)


class TestTheKeyStaysOutOfTheApi:
    async def test_the_signer_sees_a_statement_not_the_payload(self, sidecar: _Sidecar) -> None:
        """What leaves for the signer is a digest, an authority and a
        chain position: no alert, no prompt, no hostname."""
        await _signed(sidecar)
        [request] = sidecar.requests
        assert request["purpose"] == SIGNER_PURPOSE
        statement = json.loads(base64.b64decode(request["message"]))
        assert set(statement) == {"statement", "payload_sha256", "authority_uid", "chain_uid", "prev_event"}
        assert b"WIN-FIN-02" not in base64.b64decode(request["message"])

    def test_the_api_never_holds_an_ed25519_private_key(self) -> None:
        """A static fence around the design: the API signs evidence
        through the signer or not at all. No API module names the Ed25519
        private-key type, and the export path loads no private key of any
        kind. (Other modules legitimately load keys for other purposes,
        such as cloud model authentication, so the loader check is scoped
        to the evidence path.)"""
        anywhere = [str(p.relative_to(API_APP)) for p in API_APP.rglob("*.py") if "Ed25519PrivateKey" in p.read_text(encoding="utf-8")]
        export_path = ("services/evidence_bundle.py", "services/evidence_signer.py", "api/v1/endpoints/investigations.py")
        loaders = ("private_key", "PrivateKey")
        on_export_path = [rel for rel in export_path if any(name in (API_APP / rel).read_text(encoding="utf-8") for name in loaders)]
        assert anywhere == []
        assert on_export_path == []


class TestWhatTheHmacAloneCannotSee:
    """The documented limit, pinned so it cannot drift: a verifier with
    only the HMAC key cannot tell that the Ed25519 signature was
    stripped. A verifier with the public key can."""

    async def test_a_stripped_signature_passes_an_hmac_only_check(self, sidecar: _Sidecar) -> None:
        bundle = await _signed(sidecar)
        integrity = bundle["integrity"]
        del integrity["public_key_signatures"], integrity["public_key_note"]
        integrity["attestation_list"][0]["signatures"].pop()
        assert verify_bundle(bundle, signing_key=KEY)["run"]["id"] == str(RUN_ID)
        with pytest.raises(BundleVerificationError, match="no Ed25519 signature by a key you trust"):
            verify_bundle(bundle, public_keys=_trusted(sidecar))


class TestWhatThePublicKeySignatureCovers:
    async def test_an_edited_payload_is_caught_without_the_hmac_key(self, sidecar: _Sidecar) -> None:
        bundle = await _signed(sidecar)
        bundle["payload"]["run"]["status"] = "failed"
        with pytest.raises(BundleVerificationError, match="digest mismatch"):
            verify_bundle(bundle, public_keys=_trusted(sidecar))

    async def test_a_recomputed_digest_does_not_get_past_it(self, sidecar: _Sidecar) -> None:
        """Edit the payload and its digest together: the HMAC catches
        this for whoever has the secret; the Ed25519 signature catches it
        for everyone else."""
        from app.services.evidence_bundle import _digest  # noqa: PLC0415

        bundle = await _signed(sidecar)
        bundle["payload"]["run"]["status"] = "failed"
        bundle["integrity"]["payload_sha256"] = _digest(bundle["payload"])
        bundle["integrity"]["attestation_list"][0]["fingerprint"]["value"] = bundle["integrity"]["payload_sha256"]
        with pytest.raises(BundleVerificationError, match="does not verify"):
            verify_bundle(bundle, public_keys=_trusted(sidecar))

    async def test_an_edited_authority_is_caught(self, sidecar: _Sidecar) -> None:
        """The HMAC does not cover the envelope; the statement does."""
        bundle = await _signed(sidecar)
        bundle["integrity"]["attestation_list"][0]["authority_uid"] = "someone-else"
        verify_bundle(bundle, signing_key=KEY)  # the HMAC cannot see this edit
        with pytest.raises(BundleVerificationError, match="does not verify"):
            verify_bundle(bundle, public_keys=_trusted(sidecar))

    async def test_a_bundle_resigned_under_another_key_with_the_right_label_is_refused(self, sidecar: _Sidecar) -> None:
        """The carried public key finds the trusted one; it is never
        trusted itself."""
        bundle = await _signed(sidecar)
        impostor = Ed25519PrivateKey.generate()
        entry = bundle["integrity"]["public_key_signatures"][0]
        entry["public_key"] = base64.b64encode(_raw_public(impostor)).decode()
        entry["value"] = base64.b64encode(impostor.sign(signing_statement(bundle["integrity"]))).decode()
        with pytest.raises(BundleVerificationError, match="different public key"):
            verify_bundle(bundle, public_keys=_trusted(sidecar))

    async def test_a_key_you_do_not_trust_is_not_enough(self, sidecar: _Sidecar) -> None:
        bundle = await _signed(sidecar)
        with pytest.raises(BundleVerificationError, match="no Ed25519 signature by a key you trust"):
            verify_bundle(bundle, public_keys={"another-key": _raw_public(Ed25519PrivateKey.generate())})

    async def test_the_statement_caption_rebuilds_the_signed_bytes(self, sidecar: _Sidecar) -> None:
        """Following STATEMENT_SERIALIZATION with an ordinary JSON
        library and an ordinary Ed25519 verifier is enough."""
        bundle = await _signed(sidecar)
        attestation = bundle["integrity"]["attestation_list"][0]
        statement = {
            "statement": "aisoc-evidence-attestation-v1",
            "payload_sha256": hashlib.sha256(
                json.dumps(bundle["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            ).hexdigest(),
            **{k: attestation[k] for k in ("authority_uid", "chain_uid", "prev_event") if k in attestation},
        }
        raw = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        value = base64.b64decode(bundle["integrity"]["public_key_signatures"][0]["value"])
        sidecar.private.public_key().verify(value, raw)


class TestASignerThatCannotSignFailsTheExport:
    async def test_a_signer_returning_a_bad_signature_is_refused(self) -> None:
        broken = _Sidecar(Ed25519PrivateKey.generate(), mode="wrong-signature")
        try:
            with pytest.raises(SignerError, match="does not verify"):
                await countersign(_bundle(), HttpEvidenceSigner(broken.url), pin=_pin(broken))
        finally:
            broken.close()

    async def test_a_signer_error_is_refused(self) -> None:
        broken = _Sidecar(Ed25519PrivateKey.generate(), mode="error")
        try:
            with pytest.raises(SignerError, match="HTTP 500"):
                await countersign(_bundle(), HttpEvidenceSigner(broken.url), pin=_pin(broken))
        finally:
            broken.close()

    async def test_an_unreachable_signer_is_refused(self) -> None:
        gone = _Sidecar(Ed25519PrivateKey.generate())
        url = gone.url
        gone.close()
        with pytest.raises(SignerError, match="unreachable"):
            await countersign(_bundle(), HttpEvidenceSigner(url, timeout_seconds=1.0), pin=_pin(gone))


class TestTheSignersKeyIsPinned:
    """The deployment names the one key its signer may use. A signer
    answering with any other key fails the export, so a wrong signer URL
    is caught by the deployment and not later by an auditor."""

    async def test_a_signer_answering_with_the_pinned_key_passes(self, sidecar: _Sidecar) -> None:
        pin = signer_pin(sidecar.key_uid, base64.b64encode(_raw_public(sidecar.private)).decode())
        bundle = await countersign(_bundle(), HttpEvidenceSigner(sidecar.url), pin=pin)
        assert verify_bundle(bundle, public_keys=_trusted(sidecar))

    async def test_a_signer_answering_with_another_key_uid_is_refused(self, sidecar: _Sidecar) -> None:
        bundle = _bundle()
        pin = SignerPin(key_uid="evidence-signer-2", public_key=_raw_public(sidecar.private))
        with pytest.raises(SignerError, match="EVIDENCE_SIGNER_KEY_UID pins 'evidence-signer-2'"):
            await countersign(bundle, HttpEvidenceSigner(sidecar.url), pin=pin)
        assert [s["algorithm"] for s in bundle["integrity"]["attestation_list"][0]["signatures"]] == ["HMAC-SHA256"]

    async def test_a_signer_answering_with_another_public_key_is_refused(self, sidecar: _Sidecar) -> None:
        """The case the pin exists for: a signer that signs correctly,
        under the expected label, with a key nobody trusts. Without the
        pin this bundle would ship and fail every verifier later."""
        bundle = _bundle()
        pin = SignerPin(key_uid=sidecar.key_uid, public_key=_raw_public(Ed25519PrivateKey.generate()))
        with pytest.raises(SignerError, match="public key other than the one EVIDENCE_SIGNER_PUBLIC_KEY pins"):
            await countersign(bundle, HttpEvidenceSigner(sidecar.url), pin=pin)
        assert "public_key_signatures" not in bundle["integrity"]

    @pytest.mark.parametrize(
        ("key_uid", "public_key", "message"),
        [
            ("", base64.b64encode(bytes(32)).decode(), "EVIDENCE_SIGNER_KEY_UID is empty"),
            ("evidence-signer-1", "", "EVIDENCE_SIGNER_PUBLIC_KEY is empty"),
            ("evidence-signer-1", "not base64!", "not standard base64"),
            ("evidence-signer-1", base64.b64encode(bytes(31)).decode(), "got 31 bytes"),
        ],
    )
    def test_the_pin_is_required_and_must_be_a_raw_key(self, key_uid: str, public_key: str, message: str) -> None:
        with pytest.raises(SignerError, match=message):
            signer_pin(key_uid, public_key)
