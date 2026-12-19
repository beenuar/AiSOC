# Evidence bundles

An auditor, a regulator or a customer's own security team asks the same
three things about an automated decision: *what did it decide, on what
evidence, and can I check that nobody edited the answer afterwards?*

The [Investigation Ledger](README.md) already holds the answer. A bundle
is that answer made portable and tamper-evident, exported from
`GET /api/v1/investigations/{run_id}/bundle` or the **⤓ Evidence bundle**
control on the investigation timeline.

Implementation: [`services/api/app/services/evidence_bundle.py`](../../services/api/app/services/evidence_bundle.py).

## Three properties, each a decision

### Byte-for-byte replayable

Two exports of the same run produce identical bytes. That is what lets
somebody who does not trust the exporter diff a bundle, re-hash it and
check the signature themselves.

It rules out everything that makes JSON non-deterministic:

- keys are sorted and separators fixed;
- timestamps are the ledger's own, never `now()`;
- nothing records the host that produced it;
- events are sorted by sequence, so a ledger read that returns rows in a
  different order cannot change the digest — otherwise the signature
  becomes a property of the query plan.

The route serves the bundle as a **download**, not as a JSON body,
because a client that re-serialised a parsed body would change the bytes
and the signature would stop matching for a reason nobody could see.

`verify_bundle()` recomputes both the digest and the signature from the
payload rather than comparing the two values already in the file — which
would pass for anyone who edited the payload and the digest together.

### Prompts travel as hashes, never as text

A prompt carries the alert, and an alert carries your hostnames, your
usernames and your addresses. A bundle is the artefact most likely to
leave your control, so the one thing it must not do is carry your estate
in clear text.

The digest still proves *which* prompt ran: re-hash the prompt and
compare. A step with no prompt gains no hash field at all, because a hash
of the empty string would quietly merge "there was no prompt" with "the
prompt hashed to something".

### Absent is not zero

A run with no cost telemetry exports `total_cost_usd: null`, not `0.0`,
and a `cost_provenance` field saying which it was. A zero says the run
was free; null says nobody measured. This repository has published the
first while meaning the second before.

## The OCSF mapping, and the version it declares

The bundle declares **OCSF 1.9.0**. That is deliberate, and it differs
from the 1.1.0 the ingest spine emits.

Each object was checked against the published schema before being used:

| Object / profile | 1.1.0 | 1.8.0 | 1.9.0 |
|---|---|---|---|
| `ai_agent` | absent | absent | present |
| `ai_operation` | absent | present | present |
| `record_integrity` | absent | — | present |

The ingest spine stays at 1.1.0 because that is the contract its
normalizer has with connectors, and nothing here changes it. But a
bundle is a different artefact with a different audience, and 1.9.0 is
the first version containing every object it uses. **Declaring 1.1.0
while emitting an `ai_agent` would be a false claim about a public
standard**, which is worse than not mapping at all.

Field names come from the schema rather than from invention: `ai_model`
nested inside `ai_agent`; `record_integrity` carrying an
`attestation_list` whose entries have `fingerprint` and `signatures`.

### What the attestation says about itself

- **`serialization_id: 99` (Other)** on the fingerprint and on the
  signature, with a `serialization` caption that spells out the scheme.
  `canonical_bytes()` is sorted-key compact JSON with
  `ensure_ascii=False`: close to JCS (RFC 8785), but not JCS, because it
  differs for some numbers and for the order of non-ASCII keys. Claiming
  `2` (JCS) would send a verifier to the wrong bytes, and switching to
  real JCS would change every digest and break every existing verifier.
- **`authority_uid`** names the deployment that produced the bundle,
  from `EVIDENCE_AUTHORITY_UID`. Unset, the attribute is left out rather
  than written blank.

- **`chain_uid` and `prev_event`** place the bundle in its run's chain.
  One investigation run is one chain, so `chain_uid` is the run id. The
  chain's entries are the run's ledger steps in the order the bundle
  sorts them, each with a link fingerprint over the previous link and the
  step; the bundle is the newest entry, so `prev_event` names its last
  step (`<run id>/<seq>`) and carries that step's link. A run with no
  steps is a genesis and has no `prev_event`. The envelope's
  `chain_scheme` caption spells out the link computation.

  `prev_event` is computed from the steps in the bundle, never from the
  export that happened to run before it. A run re-exported mid-way
  chains to the same `prev_event` as before, two concurrent exports
  cannot reorder the chain, and when the run grows, the later bundle's
  chain passes through the earlier one's `prev_event` —
  `chain_extends(earlier, later)` checks that. If a lower `seq` lands in
  the ledger after a higher one was exported, the later chain no longer
  passes through the earlier head, and `chain_extends` says so rather
  than the chain quietly re-ordering.

All of them live in the integrity envelope, beside the signed payload
rather than inside it, and are not covered by the signature; verification
still rebuilds the signed bytes from `payload` alone, so a bundle
exported before these attributes existed verifies unchanged. The chain
attributes are not taken on trust either: when a bundle carries them,
`verify_bundle()` recomputes both from the payload and refuses a
mismatch.

## What the signature is worth

HMAC-SHA256 over the canonical payload, keyed from the deployment's own
secret. The bundle says in its own `algorithm_note` that this is
**tamper-evidence, not non-repudiation**: anyone holding the signing key
can produce a valid signature, so it proves the bundle was not altered
after export, not that AiSOC and only AiSOC produced it.

An auditor who assumes a public-key signature from the word "signed" has
been misled by us rather than by the format, which is why the
qualification travels inside every bundle instead of living only here.

## A public-key signature beside the HMAC

Set `EVIDENCE_SIGNER_URL` and every export is also signed with
**Ed25519**, by a signer that holds the key **outside the API process**:
a sidecar on the deployment's own network, or one fronting a KMS or
Vault transit key that supports Ed25519. The API never holds the private
key, so compromising the API cannot take the key away (it can still get
statements signed while it is compromised, which is why the signer's own
log matters).

The signer is sent a short statement, never the payload: the payload
digest plus the attestation's `authority_uid`, `chain_uid` and
`prev_event`. So it sees no alert, prompt or hostname, and, unlike the
HMAC, this signature covers the authority and chain in the envelope.
The bytes are described in the signature's `serialization` caption.

The signature is appended to the attestation's existing `signatures`
list, after the HMAC, which is unchanged. Its value and public key sit
in the envelope's `public_key_signatures`, because
`digital_signature.value` only arrives in OCSF 1.10.0 and the bundle
declares 1.9.0. Ed25519 is deterministic, so two exports of one run are
still byte-identical.

The signer's key is **pinned**. `EVIDENCE_SIGNER_KEY_UID` and
`EVIDENCE_SIGNER_PUBLIC_KEY` (the raw 32-byte public key, base64) are
required once `EVIDENCE_SIGNER_URL` is set, and the export checks the
`key_uid` and public key the signer answers with against them. A signer
URL pointed at the wrong service, or a sidecar holding another key, is
caught by the deployment at export time rather than by an auditor whose
trusted key matches no bundle. Verifiers should be given the same
public key.

A configured signer that is down, that answers with a key other than
the pinned one or with a signature that does not verify, or a pin that
is missing or malformed, fails the export with **503** rather than
producing an HMAC-only bundle, because a deployment that promised a
public-key signature and dropped it would mislead exactly the verifier
who relies on it.

The contract a signer implements, version 1:

```
POST <EVIDENCE_SIGNER_URL>
{"purpose": "aisoc-evidence-bundle", "message": "<base64 statement>"}

200 {"algorithm": "Ed25519", "key_uid": "<key id>",
     "public_key": "<base64, 32 bytes>", "signature": "<base64, 64 bytes>"}
```

## Verifying one

```python
from app.services.evidence_bundle import verify_bundle

payload = verify_bundle(json.loads(raw_bytes), signing_key=key)  # the deployment's HMAC key
payload = verify_bundle(json.loads(raw_bytes), public_keys={key_uid: raw_pub})  # no secret needed
```

Either credential works, or both (then both must pass). With
`public_keys`, at least one signature by a key you trust must be present
and valid; the public key a bundle carries is only used to find yours,
never trusted on its own.

**What each credential proves.** A verifier that holds only the HMAC
key cannot tell that an Ed25519 signature was stripped: remove the
`public_key_signatures` entry and its line in `signatures`, and the
bundle still passes an HMAC-only check. The HMAC also does not cover
`authority_uid` or the chain attributes (`chain_uid`, `prev_event`).
Edited chain attributes are still caught, because verification
recomputes them from the payload, but an edited `authority_uid` passes
an HMAC-only check, and so does a bundle with both chain attributes
removed (it reads as one exported before the chain existed). Only a
verifier that passes `public_keys` gets those guarantees: a bundle with
no signature by a trusted key fails, and the signed statement covers
the authority and the chain.

It raises `BundleVerificationError` with the specific reason — digest
mismatch, signature mismatch, chain mismatch, or no payload — rather
than returning `False`.

## Tests

- [`services/api/tests/test_evidence_bundle.py`](../../services/api/tests/test_evidence_bundle.py)
  — the format: determinism, tampering, prompt hashing, the OCSF block,
  the per-run chain.
- [`services/api/tests/test_evidence_signer.py`](../../services/api/tests/test_evidence_signer.py)
  — the Ed25519 countersignature, through a real HTTP signer on a
  loopback port.
- [`tests/isolation/test_evidence_bundle_live.py`](../../tests/isolation/test_evidence_bundle_live.py)
  — the route against real Postgres. UUIDs, timezone-aware datetimes,
  `Numeric` and `JSONB` all have reprs JSON cannot serialise, so a test
  that hands in dicts never finds out which way that goes.

Tenant scoping on the export was measured in both directions and the
result is worth knowing: removing the explicit `tenant_id` predicate
leaves the cross-tenant test **passing**, because the session runs as the
DML-only role and row-level security refuses the row anyway. Only
removing the predicate *and* connecting as the schema owner makes it
fail. The belt and braces are real — and a reader should not conclude
from a green run that the predicate alone is doing the work.
