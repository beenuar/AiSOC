"""Export one investigation as a signed, replayable evidence bundle.

Parity 3.7.

What a bundle is for
---------------------
An auditor, a regulator or a customer's own security team asks: *what did
this thing decide, on what evidence, and can I check that nobody edited
the answer afterwards?* The Investigation Ledger already holds the
answer; a bundle is that answer made portable and tamper-evident.

Three properties, and each one is a decision rather than a default.

**Byte-for-byte replayable.** Two exports of the same run produce
identical bytes, so a bundle can be diffed, re-hashed and checked by
somebody who does not trust the exporter. That rules out everything that
makes JSON non-deterministic: key order is sorted, separators are fixed,
timestamps are the ledger's own rather than `now()`, and nothing records
the host that produced it. :func:`verify_bundle` recomputes the digest
from the payload rather than trusting the one in the file.

**Prompts travel as hashes, never as text.** A prompt carries the alert,
and an alert carries a customer's hostnames, usernames and IP addresses.
A bundle is the artefact most likely to leave the customer's control, so
the one thing it must not do is carry their estate in clear text. The
hash still proves *which* prompt ran: re-hash the prompt and compare.

**Absent is not zero.** A run with no cost telemetry exports
``total_cost_usd: null``, not ``0.0``. A zero says the run was free; null
says nobody measured. This repository has published the first while
meaning the second before.

The OCSF mapping, and the version it honestly declares
--------------------------------------------------------
The spec asks for the ``ai_agent`` object, the ``ai_operation`` profile
and the record-integrity profile. Each was checked against the published
schema before being used here, and the result decided the version this
bundle declares:

===================  =======  =======  =======
Thing                1.1.0    1.8.0    1.9.0
===================  =======  =======  =======
``ai_agent``         absent   absent   present
``ai_operation``     absent   present  present
``record_integrity`` absent   —        present
===================  =======  =======  =======

The ingest spine emits **1.1.0** — that is the contract its normalizer
has with connectors, and it is not changed here. A bundle is a different
artefact with a different audience, and it declares **1.9.0**, because
1.9.0 is the first version containing every object it uses. Declaring
1.1.0 while emitting an `ai_agent` would be a false claim about a public
standard, which is worse than not mapping at all.

Field names are taken from the schema rather than invented:
``ai_agent`` has ``name``, ``uid``, ``type``, ``version``, ``ai_model``
and ``instance_uid``; ``ai_model`` has ``name``, ``uid``, ``version`` and
``ai_provider``; ``record_integrity`` carries ``attestation_list``, whose
``attestation`` objects have ``fingerprint``, ``signatures``,
``authority_uid`` and ``prev_event``; ``fingerprint`` and
``digital_signature`` each carry ``serialization_id``.

Naming the serialization
------------------------
:func:`canonical_bytes` is sorted-key compact JSON with
``ensure_ascii=False``. That is close to JCS (RFC 8785) but not JCS: it
differs for some numbers and for the order of non-ASCII keys. So the
fingerprint and the signature declare ``serialization_id: 99`` (Other)
and say what the scheme is, rather than claiming ``2`` (JCS). Switching
the bytes to real JCS would change the digest of every run and break
every verifier that already rebuilds them; naming what is there breaks
nothing.

One chain per investigation run
-------------------------------
OCSF chains attestations: every attestation in one append-only log
shares a ``chain_uid``, and each links to its predecessor through
``prev_event``. Here the log is the Investigation Ledger and the chain is
one run: ``chain_uid`` is the run id, and the entries are the run's steps
in the order the bundle already sorts them, ``(seq, id)``.

Each step gets a link fingerprint, SHA-256 over the canonical bytes of
``{"chain_uid": ..., "prev": <previous link or null>, "step": <the step
as exported>}``. A bundle is the newest entry in its run's chain, so its
attestation's ``prev_event`` names the last step it covers (``uid`` is
``<run id>/<seq>``) and carries that step's link fingerprint. A run with
no steps is a chain's genesis, and ``prev_event`` is absent, as OCSF says
it is for the first entry.

``prev_event`` is a pure function of the steps in the bundle, never of
which export happened to run before this one. That is the property the
chain rests on: re-export a run mid-way and the bundle chains to the same
``prev_event`` it chained to before; two exports racing each other cannot
reorder the chain, because neither reads anything the other wrote. When a
run grows, the later bundle's chain passes through the earlier bundle's
``prev_event`` fingerprint (:func:`chain_extends` checks it), so an
auditor holding both can show the earlier one was a prefix of the later.

Both attributes sit in the envelope, outside the signed payload, but
neither is taken on trust: :func:`verify_bundle` recomputes them from the
payload whenever a bundle carries them, the same way it recomputes the
digest. A bundle exported before they existed carries neither and is
verified exactly as before.

The envelope is not inside the signature
----------------------------------------
OCSF computes an attestation over the whole event, including its own
``authority_uid``. Here the integrity envelope sits beside the signed
payload, so ``authority_uid`` and the ``serialization`` fields describe
the signature and are not covered by it. A verifier rebuilds the signed
bytes from ``payload`` alone, exactly as before.

Signing
-------
HMAC-SHA256 over the canonical payload, keyed from the deployment's own
secret. That is a *tamper-evidence* control, not a non-repudiation one:
anyone who can read the key can forge a bundle, so it proves the bundle
has not been altered in transit, not that AiSOC and only AiSOC produced
it. :data:`SIGNATURE_ALGORITHM` says so in the bundle itself, because an
auditor who assumes a public-key signature from the word "signed" has
been misled by us rather than by the format.

A public-key signature beside the HMAC
--------------------------------------
A deployment that sets ``EVIDENCE_SIGNER_URL`` gets a second signature:
Ed25519, produced by a signer outside the API process (a sidecar, or a
KMS behind one), so the API never holds the private key. It is appended
to the same ``signatures`` list; the HMAC stays first and unchanged.

The signer is sent a short *statement*, never the payload: the payload
digest and the attestation attributes that describe it
(``authority_uid``, ``chain_uid``, ``prev_event``). So the signer sees no
customer data, and unlike the HMAC the public-key signature does cover
the envelope's authority and chain. :func:`signing_statement` builds the
bytes; :data:`STATEMENT_SERIALIZATION` says how, for a verifier who does
not read this module. Ed25519 is deterministic, so two exports of one run
are still byte-identical.

What it is worth: anyone with the public key can check it without the
deployment's secret, and a compromise of the API process cannot take the
key away. It can still get statements signed while it is compromised,
which is why the signer's own log matters. :func:`verify_bundle` accepts
the HMAC key, trusted public keys, or both.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "CHAIN_SCHEME",
    "OCSF_VERSION",
    "PUBLIC_KEY_ALGORITHM",
    "SERIALIZATION",
    "SERIALIZATION_ID",
    "SIGNATURE_ALGORITHM",
    "STATEMENT_SERIALIZATION",
    "BundleVerificationError",
    "attach_public_key_signature",
    "build_bundle",
    "canonical_bytes",
    "chain_extends",
    "chain_links",
    "serialize_bundle",
    "sign_envelope",
    "signing_statement",
    "verify_bundle",
]

#: This format's own version, independent of OCSF's. Bumped when the
#: payload shape changes in a way a reader must notice.
# 1.1: optional `resolution` section — the customer-facing summary built
# from the persisted resolution facts and the case root-cause record,
# present only when the run's case carries them.
BUNDLE_SCHEMA_VERSION = "1.1"

#: The first OCSF version containing every object this bundle uses. See
#: the module docstring for why it is not the 1.1.0 the ingest spine
#: emits.
OCSF_VERSION = "1.9.0"

#: Named in the bundle so a reader cannot mistake tamper-evidence for
#: non-repudiation.
SIGNATURE_ALGORITHM = "HMAC-SHA256"

#: OCSF 1.9.0 ``serialization_id`` for the bytes :func:`canonical_bytes`
#: produces. 99 is ``Other``: the scheme is JCS-adjacent, not JCS, and
#: claiming ``2`` (JCS) would send a verifier to the wrong bytes.
SERIALIZATION_ID = 99

#: What ``Other`` means here, in the ``serialization`` caption OCSF
#: leaves to the producer for that value. Enough for a verifier to
#: rebuild the signed bytes without reading this module.
SERIALIZATION = (
    "AiSOC canonical JSON v1: json.dumps(sort_keys=True, separators=(',', ':'), "
    "ensure_ascii=False), UTF-8, no trailing newline. Not RFC 8785 (JCS)."
)

#: How a bundle's ``prev_event`` fingerprint is computed, carried in the
#: envelope so a verifier can rebuild the chain without reading this module.
CHAIN_SCHEME = (
    "AiSOC evidence chain v1: one chain per investigation run, chain_uid = run id. "
    "For each payload.steps entry in order, link = SHA-256 of the AiSOC canonical JSON v1 bytes of "
    '{"chain_uid": <run id>, "prev": <previous link hex, null for the first step>, "step": <the step>}. '
    "prev_event names the last step (uid <run id>/<seq>) and carries its link; absent when there are no steps."
)

#: The public-key signature an external signer adds beside the HMAC.
PUBLIC_KEY_ALGORITHM = "Ed25519"

#: What the public-key signature is computed over: the statement
#: :func:`signing_statement` builds, never the payload itself.
STATEMENT_SERIALIZATION = (
    "AiSOC signed statement v1: AiSOC canonical JSON v1 of "
    '{"statement": "aisoc-evidence-attestation-v1", "payload_sha256": <payload digest hex>, '
    'plus "authority_uid", "chain_uid" and "prev_event" exactly as the first attestation carries them, '
    "each only when present}. Ed25519 (RFC 8032) over those bytes."
)

#: `ai_agent.type_id` for a security-analysis agent. OCSF 1.9.0 defines
#: the enum; 99 is `Other`, which is the honest choice until this tree
#: has checked that a more specific member means what it appears to.
AI_AGENT_TYPE_ID = 99
AI_AGENT_TYPE = "Security investigation agent"


class BundleVerificationError(RuntimeError):
    """A bundle failed verification. Carries why, never just False."""


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    """The one byte representation a signature is computed over.

    Sorted keys, no inserted whitespace, UTF-8, no trailing newline. Two
    exports of one run must produce identical bytes or the round-trip
    property this format is built on does not hold, and a signature
    computed over a different serialisation than the one verified is a
    signature that fails for no reason a reader can see.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _sign(payload: dict[str, Any], key: str) -> str:
    return hmac.new(key.encode("utf-8"), canonical_bytes(payload), hashlib.sha256).hexdigest()


def _fingerprint(value: str) -> dict[str, Any]:
    """An OCSF ``fingerprint`` over :func:`canonical_bytes` output."""
    return {
        "algorithm": "SHA-256",
        "algorithm_id": 3,
        "serialization": SERIALIZATION,
        "serialization_id": SERIALIZATION_ID,
        "value": value,
    }


def chain_links(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The run's chain as one link per exported step, oldest first.

    Each link is ``{"uid": "<run id>/<seq>", "fingerprint": <hex>}``.
    Computed from the payload alone, so the exporter and any verifier
    reach the same answer from the same bytes. See :data:`CHAIN_SCHEME`.
    """
    run = payload.get("run")
    steps = payload.get("steps")
    if not isinstance(run, dict) or not isinstance(steps, list):
        raise BundleVerificationError("payload has no run and steps to chain")
    chain_uid = str(run.get("id") or "")
    links: list[dict[str, Any]] = []
    prev: str | None = None
    for index, step in enumerate(steps):
        prev = hashlib.sha256(canonical_bytes({"chain_uid": chain_uid, "prev": prev, "step": step})).hexdigest()
        seq = step.get("seq") if isinstance(step, dict) else None
        links.append({"uid": f"{chain_uid}/{seq if seq is not None else index}", "fingerprint": prev})
    return links


def _chain_attributes(payload: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    """``chain_uid`` and ``prev_event`` for a bundle payload."""
    chain_uid = str(payload["run"].get("id") or "")
    links = chain_links(payload)
    if not links:
        return chain_uid, None
    return chain_uid, {"uid": links[-1]["uid"], "fingerprint": _fingerprint(links[-1]["fingerprint"])}


def chain_extends(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    """Whether ``later`` is the same run's chain grown from ``earlier``.

    True when both name the same chain and ``earlier``'s ``prev_event``
    is a link on ``later``'s chain, at the same position. Either bundle
    should be verified first; this compares chains, not signatures. A
    genesis bundle (no steps) is extended by any bundle of its run.
    """

    def _attestation(bundle: dict[str, Any]) -> dict[str, Any]:
        return ((bundle.get("integrity") or {}).get("attestation_list") or [{}])[0]

    first, second = _attestation(earlier), _attestation(later)
    if not first.get("chain_uid") or first.get("chain_uid") != second.get("chain_uid"):
        return False
    prev = first.get("prev_event")
    if prev is None:
        return True
    links = chain_links(later["payload"])
    position = len(earlier["payload"]["steps"]) - 1
    return 0 <= position < len(links) and links[position] == {
        "uid": prev.get("uid"),
        "fingerprint": (prev.get("fingerprint") or {}).get("value"),
    }


def sign_envelope(
    payload: dict[str, Any],
    *,
    signing_key: str,
    authority_uid: str | None = None,
    chain_uid: str | None = None,
    prev_event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The integrity block for any signed payload this tree exports.

    Public, and the only producer of one, so a second bundle format cannot
    arrive with a signature computed over a different serialisation than
    :func:`verify_bundle` recomputes. The replay evidence bundle carries a
    different payload shape and the same envelope for exactly that reason.

    Refuses an empty key rather than signing with one. An HMAC over the
    empty string is a valid signature that anybody can forge, and a bundle
    carrying one looks signed to every reader who does not check.

    ``authority_uid`` names the deployment that produced the attestation.
    It is omitted, not emptied, when the caller has none: an empty string
    would read as an authority whose name is blank. Nothing added here
    changes the payload, its digest or its signature, so every bundle
    signed before these fields existed still verifies.

    ``chain_uid`` and ``prev_event`` place the attestation in a chain.
    Only the investigation bundle has one (see :func:`build_bundle`);
    other callers pass neither and their envelopes are unchanged.
    """
    if not signing_key:
        raise ValueError(
            "refusing to sign with an empty key: the result would verify for anyone, which is worse "
            "than an unsigned bundle because it reads as tamper-evident"
        )
    digest = _digest(payload)
    attestation: dict[str, Any] = {
        "fingerprint": _fingerprint(digest),
        "signatures": [
            {
                "algorithm": SIGNATURE_ALGORITHM,
                "algorithm_id": 99,
                "serialization": SERIALIZATION,
                "serialization_id": SERIALIZATION_ID,
            }
        ],
    }
    if authority_uid:
        attestation["authority_uid"] = authority_uid
    if chain_uid:
        attestation["chain_uid"] = chain_uid
        if prev_event is not None:
            attestation["prev_event"] = prev_event
    envelope: dict[str, Any] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "algorithm_note": (
            "Tamper-evidence, not non-repudiation. Anyone holding the deployment's signing "
            "key can produce a valid signature, so this proves the bundle was not altered "
            "after export — not that AiSOC and only AiSOC produced it."
        ),
        "payload_sha256": digest,
        "signature": _sign(payload, signing_key),
        # The OCSF record-integrity view of the same two values.
        "attestation_list": [attestation],
    }
    if chain_uid:
        envelope["chain_scheme"] = CHAIN_SCHEME
    return envelope


_STATEMENT_ATTRIBUTES = ("authority_uid", "chain_uid", "prev_event")


def signing_statement(integrity: dict[str, Any]) -> bytes:
    """The bytes a public-key signature is computed over.

    The payload digest plus the attributes the first attestation carries
    about it. Short and free of customer data, so it can be handed to a
    signer outside the API process. See :data:`STATEMENT_SERIALIZATION`.
    """
    attestation = (integrity.get("attestation_list") or [{}])[0]
    statement: dict[str, Any] = {
        "statement": "aisoc-evidence-attestation-v1",
        "payload_sha256": integrity.get("payload_sha256"),
    }
    for name in _STATEMENT_ATTRIBUTES:
        if name in attestation:
            statement[name] = attestation[name]
    return canonical_bytes(statement)


def _b64decode(value: Any, *, what: str, size: int) -> bytes:
    if not isinstance(value, str):
        raise BundleVerificationError(f"{what} is missing or not a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BundleVerificationError(f"{what} is not standard base64") from exc
    if len(raw) != size:
        raise BundleVerificationError(f"{what} is {len(raw)} bytes; {PUBLIC_KEY_ALGORITHM} uses {size}")
    return raw


def _ed25519_valid(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return False
    return True


def attach_public_key_signature(
    bundle: dict[str, Any], *, key_uid: str, public_key: bytes, signature: bytes, algorithm: str = PUBLIC_KEY_ALGORITHM
) -> dict[str, Any]:
    """Add an external signer's signature to a bundle's envelope.

    The signature is checked against the statement before it is attached,
    so a signer that returns the wrong bytes fails the export instead of
    producing a bundle that will fail every verifier later. The HMAC,
    the digest and the payload are not touched.

    The OCSF ``signatures`` entry describes the signature; the value and
    the key sit in ``public_key_signatures`` beside it, because
    ``digital_signature.value`` arrives in OCSF 1.10.0 and this bundle
    declares 1.9.0.
    """
    if algorithm != PUBLIC_KEY_ALGORITHM:
        raise ValueError(f"unsupported public-key algorithm {algorithm!r}; only {PUBLIC_KEY_ALGORITHM} is accepted")
    if not key_uid:
        raise ValueError("a public-key signature needs a key_uid so a verifier can pick the key it trusts")
    if len(public_key) != 32 or len(signature) != 64:
        raise ValueError(f"{PUBLIC_KEY_ALGORITHM} keys are 32 bytes and signatures 64; got {len(public_key)} and {len(signature)}")
    integrity = bundle["integrity"]
    if not _ed25519_valid(public_key, signature, signing_statement(integrity)):
        raise ValueError("the signer's signature does not verify over this bundle's statement under the key it returned")

    integrity["attestation_list"][0]["signatures"].append(
        {
            "algorithm": PUBLIC_KEY_ALGORITHM,
            "algorithm_id": 99,
            "serialization": STATEMENT_SERIALIZATION,
            "serialization_id": SERIALIZATION_ID,
        }
    )
    integrity.setdefault("public_key_signatures", []).append(
        {
            "algorithm": PUBLIC_KEY_ALGORITHM,
            "key_uid": key_uid,
            "public_key": base64.b64encode(public_key).decode("ascii"),
            "value": base64.b64encode(signature).decode("ascii"),
        }
    )
    integrity["public_key_note"] = (
        "Ed25519 by a signer outside the API process, over the payload digest and the attestation's "
        "authority and chain. Checkable by anyone holding the public key named by key_uid; worth as much "
        "as the custody of its private key."
    )
    return bundle


def _verify_public_key_signatures(integrity: dict[str, Any], public_keys: Mapping[str, bytes]) -> None:
    """At least one signature by a trusted key, and every trusted one valid.

    The key that checks a signature is always the caller's, looked up by
    ``key_uid``. The key the bundle carries is a convenience for finding
    it, never a reason to trust it: a bundle re-signed under another key
    and labelled with the right ``key_uid`` is refused here.
    """
    statement = signing_statement(integrity)
    trusted_found = 0
    for entry in integrity.get("public_key_signatures") or []:
        if not isinstance(entry, dict) or entry.get("key_uid") not in public_keys:
            continue
        if entry.get("algorithm") != PUBLIC_KEY_ALGORITHM:
            raise BundleVerificationError(f"unsupported public-key algorithm {entry.get('algorithm')!r}")
        trusted = public_keys[entry["key_uid"]]
        carried = _b64decode(entry.get("public_key"), what="public_key", size=32)
        if carried != trusted:
            raise BundleVerificationError(f"the bundle carries a different public key for {entry['key_uid']!r} than the one you trust")
        signature = _b64decode(entry.get("value"), what="signature value", size=64)
        if not _ed25519_valid(trusted, signature, statement):
            raise BundleVerificationError(
                f"{PUBLIC_KEY_ALGORITHM} signature by {entry['key_uid']!r} does not verify — the payload digest, "
                "authority or chain was altered after signing"
            )
        trusted_found += 1
    if not trusted_found:
        raise BundleVerificationError(f"no {PUBLIC_KEY_ALGORITHM} signature by a key you trust")


def _hash_prompt(text: str | None) -> str | None:
    """A prompt as a digest.

    `None` stays `None`: "there was no prompt" and "the prompt hashed to
    something" are different facts, and a hash of the empty string would
    quietly merge them.
    """
    if text is None:
        return None
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _iso(value: Any) -> str | None:
    """A timestamp as the ledger recorded it, never as `now()`.

    A bundle that stamps its own export time cannot reproduce byte for
    byte, which is the property the whole format rests on.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _float_or_none(value: Any) -> float | None:
    """`None` rather than `0.0` when nothing measured it."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _redact_event_payload(payload: Any) -> Any:
    """Keep an event's structure; replace prompt text with its hash.

    The ledger stores whole prompts so a decision can be replayed inside
    the deployment. A bundle leaves the deployment, so the text goes and
    the digest stays: enough to prove which prompt ran, not enough to
    reconstruct the customer's estate from it.
    """
    if not isinstance(payload, dict):
        return payload
    redacted: dict[str, Any] = {}
    for key, value in payload.items():
        if key in {"prompt", "messages", "system_prompt", "user_prompt", "input"} and value is not None:
            redacted[f"{key}_sha256"] = _hash_prompt(value if isinstance(value, str) else json.dumps(value, sort_keys=True))
        else:
            redacted[key] = value
    return redacted


def _ocsf_block(run: dict[str, Any], agent_names: list[str]) -> dict[str, Any]:
    """The OCSF `ai_operation` view of this run.

    Every field name here was read off schema.ocsf.io for 1.9.0. The
    bundle's own payload above is the authoritative record; this block
    exists so a SIEM that speaks OCSF can file the bundle without
    understanding AiSOC's format.
    """
    model = run.get("model_used")
    return {
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "AiSOC", "vendor_name": "AiSOC"},
            "profiles": ["ai_operation", "record_integrity"],
        },
        "ai_operation": {
            "ai_agent": {
                "name": agent_names[0] if agent_names else "aisoc-investigation",
                "uid": str(run.get("id") or ""),
                "type": AI_AGENT_TYPE,
                "type_id": AI_AGENT_TYPE_ID,
                "instance_uid": str(run.get("id") or ""),
                # `ai_model` is nested inside `ai_agent` in 1.9.0, and
                # `null` when the run recorded no model rather than a
                # placeholder name that would read as a real one.
                "ai_model": None if not model else {"name": str(model), "uid": str(model)},
            },
        },
    }


def build_bundle(
    *,
    run: dict[str, Any],
    events: list[dict[str, Any]],
    artifacts: list[dict[str, Any]] | None = None,
    approvals: list[dict[str, Any]] | None = None,
    resolution_summary: str | None = None,
    signing_key: str,
    authority_uid: str | None = None,
) -> dict[str, Any]:
    """Assemble and sign one investigation's bundle.

    `run`, `events`, `artifacts` and `approvals` are rows as the ledger
    holds them. Nothing here reaches back into the database: a bundle is
    a pure function of what it is handed, which is what lets a test build
    one without a deployment and lets two exports agree.
    """
    ordered_events = sorted(events, key=lambda e: (e.get("seq") if e.get("seq") is not None else 0, str(e.get("id") or "")))
    agent_names = sorted({str(e.get("agent")) for e in ordered_events if e.get("agent")})

    payload: dict[str, Any] = {
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "run": {
            "id": str(run.get("id") or ""),
            "tenant_id": str(run.get("tenant_id") or ""),
            "case_id": run.get("case_id"),
            "status": run.get("status"),
            "error": run.get("error"),
            "started_at": _iso(run.get("started_at")),
            "completed_at": _iso(run.get("completed_at")),
            "iterations": run.get("iterations"),
        },
        "alert": {
            "summary": run.get("alert_summary"),
            "raw": run.get("raw_alert"),
        },
        "model": {
            "id": run.get("model_used"),
            # Absent is not zero. A run with no telemetry exports null,
            # because 0.0 says the run was free.
            "total_tokens": run.get("total_tokens") if run.get("total_tokens") is not None else None,
            "total_cost_usd": _float_or_none(run.get("total_cost_usd")),
            "cost_provenance": (
                "measured" if run.get("total_cost_usd") is not None else "not measured — no cost telemetry was recorded for this run"
            ),
        },
        "steps": [
            {
                "seq": event.get("seq"),
                "kind": event.get("kind"),
                "agent": event.get("agent"),
                "summary": event.get("summary"),
                "ts": _iso(event.get("ts")),
                "duration_ms": event.get("duration_ms"),
                "input_hash": event.get("input_hash"),
                "output_hash": event.get("output_hash"),
                "payload": _redact_event_payload(event.get("payload")),
            }
            for event in ordered_events
        ],
        "artifacts": sorted(
            [
                {
                    "id": str(a.get("id") or ""),
                    "kind": a.get("kind"),
                    "label": a.get("label"),
                    "sha256": a.get("sha256"),
                }
                for a in (artifacts or [])
            ],
            key=lambda a: (str(a.get("kind") or ""), a["id"]),
        ),
        "approvals": sorted(
            [
                {
                    "id": str(a.get("id") or ""),
                    "action": a.get("action"),
                    "status": a.get("status"),
                    "approver": a.get("approver"),
                    "decided_at": _iso(a.get("decided_at")),
                }
                for a in (approvals or [])
            ],
            key=lambda a: a["id"],
        ),
    }
    if resolution_summary is not None:
        # Present only when the run's case carries resolution facts /
        # a root-cause record — an absent section is the honest state, never
        # an empty scaffold pretending something was recorded.
        payload["resolution"] = {"summary_markdown": resolution_summary}
    payload["ocsf"] = _ocsf_block(run, agent_names)

    chain_uid, prev_event = _chain_attributes(payload)
    return {
        "payload": payload,
        # The envelope is deliberately outside the signed payload: a
        # signature cannot cover itself.
        "integrity": sign_envelope(
            payload,
            signing_key=signing_key,
            authority_uid=authority_uid,
            chain_uid=chain_uid or None,
            prev_event=prev_event,
        ),
    }


def serialize_bundle(bundle: dict[str, Any]) -> bytes:
    """The bundle as bytes on disk or on the wire.

    Same canonicalisation as the signature, so a reader who recomputes
    the digest from the file gets the digest that was signed.
    """
    return canonical_bytes(bundle)


def verify_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: str | None = None,
    public_keys: Mapping[str, bytes] | None = None,
) -> dict[str, Any]:
    """Check a bundle has not been altered, or say exactly what is wrong.

    Recomputes both the digest and the signature from the payload rather
    than comparing the two values already in the file — which would pass
    for anyone who edited the payload and the digest together.

    Accepts either credential, or both. ``signing_key`` checks the HMAC,
    which needs the deployment's secret. ``public_keys`` maps ``key_uid``
    to a raw 32-byte Ed25519 public key the caller trusts, which needs no
    secret: at least one signature by a trusted key must be present and
    valid. Given both, both must pass.
    """
    if not signing_key and not public_keys:
        raise BundleVerificationError("nothing to verify against: pass the deployment's signing_key, trusted public_keys, or both")
    payload = bundle.get("payload")
    integrity = bundle.get("integrity") or {}
    if not isinstance(payload, dict):
        raise BundleVerificationError("bundle has no payload object")

    recomputed = _digest(payload)
    claimed = integrity.get("payload_sha256")
    if claimed != recomputed:
        raise BundleVerificationError(f"payload digest mismatch: the bundle claims {claimed!r} and its payload hashes to {recomputed!r}")

    if signing_key:
        expected = _sign(payload, signing_key)
        actual = integrity.get("signature")
        if not isinstance(actual, str) or not hmac.compare_digest(expected, actual):
            raise BundleVerificationError(
                "signature does not match this deployment's key — the bundle was altered, or it was produced by a different deployment"
            )

    _verify_chain(payload, integrity)
    if public_keys:
        _verify_public_key_signatures(integrity, public_keys)
    return payload


def _verify_chain(payload: dict[str, Any], integrity: dict[str, Any]) -> None:
    """Recompute ``chain_uid`` and ``prev_event`` when a bundle claims them.

    They sit outside the signature, so a claimed value that the payload
    does not reproduce is an edit to the envelope and is refused. A
    bundle that claims neither predates the chain and passes unchanged.
    """
    for attestation in integrity.get("attestation_list") or []:
        if not isinstance(attestation, dict) or not ({"chain_uid", "prev_event"} & attestation.keys()):
            continue
        chain_uid, prev_event = _chain_attributes(payload)
        if attestation.get("chain_uid") != chain_uid:
            raise BundleVerificationError(
                f"chain_uid mismatch: the attestation claims {attestation.get('chain_uid')!r} and the payload's run is {chain_uid!r}"
            )
        if attestation.get("prev_event") != prev_event:
            raise BundleVerificationError(
                "prev_event mismatch: the attestation's link to the previous step is not the one the payload's steps produce"
            )


def bundle_filename(run_id: str | uuid.UUID) -> str:
    """A stable name, so two exports of one run overwrite rather than accumulate."""
    return f"aisoc-investigation-{run_id}.bundle.json"
