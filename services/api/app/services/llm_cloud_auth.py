"""Credentials that are not tokens: Vertex service accounts and SigV4.

Two of the cloud families store something that cannot be sent as-is.
``google-vertex`` stores a service account, whose private key signs an
assertion that Google exchanges for an access token good for an hour.
``aws-bedrock`` may store an access-key pair, which signs each request
individually over its own headers and body.

Kept out of :mod:`llm_credential_transport` because that module is pure and
vendored byte-identical into another service; this one needs the network and
a clock. Both services import it by the same name, so a call site moving
between them does not change.

No new dependency. The assertion is RS256 over ``cryptography``, which the
credential vault already pulls in, and SigV4 is HMAC-SHA256 over
``hashlib``/``hmac`` from the standard library.

``botocore`` would sign for us and is already a dependency of *this* service
-- but not of the agents service, and a signing routine present in one image
and not the other is how two services come to disagree about whether a
tenant's model works. Measured before choosing, on an Apple-silicon dev
machine, importing each on top of what the agents service already loads:

    this module   0.6 ms marginal import (median of 7; range 0.6-1.1)
    botocore      22.9 ms marginal import (median of 7; range 22.5-29.4)

plus 20.3 MB of botocore on disk, 17.1 MB of it service-description JSON for
APIs the LLM path never calls. Signing itself costs 9.0 us per request here
(20,000 iterations), which is noise beside a network round trip.

Correctness is not taken on trust for having written it: four request shapes
are graded against ``botocore``'s own signature byte-for-byte in
``test_llm_cloud_auth.py``, including a percent-encoded path and a session
token. The library is the test oracle rather than the implementation.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

#: Google's token endpoint. Not configurable: an attacker-chosen token
#: endpoint would be handed a signed assertion for the tenant's own service
#: account, which is a credential-forwarding primitive rather than a feature.
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"

#: What the exchanged token is allowed to do. Vertex inference only.
VERTEX_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

#: Google issues hour-long tokens. Refresh early so a token cannot expire
#: between the check and the request it was fetched for.
_TOKEN_SKEW_SECONDS = 300

#: An assertion is a bearer credential in its own right for as long as it is
#: valid, so it is minted short.
_ASSERTION_LIFETIME_SECONDS = 3600

_TOKEN_TIMEOUT_SECONDS = 10.0


def _setting(settings: Mapping[str, Any] | None, name: str) -> str:
    """One non-secret string field, or ``""``. Anything else reads as absent."""
    if not settings:
        return ""
    value = settings.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else ""


class CloudAuthError(Exception):
    """A stored cloud credential could not be turned into a usable one.

    Carries no provider response body: a token-endpoint error can quote the
    assertion back, and this message reaches logs and the console.
    """


@dataclass(frozen=True)
class _CachedToken:
    token: str
    expires_at: float


#: Keyed by the service account's client email plus a digest of its private
#: key, so a rotated key is never served from the cache of the old one.
_TOKEN_CACHE: dict[str, _CachedToken] = {}

#: Minted per process and never persisted. The cache key digests private-key
#: material, and a bare hash of a secret is reversible by anyone who can both
#: read the key and guess the input -- so it is HMAC'd under a value that only
#: exists in this process's memory, the same way the MFA throttle keys its
#: principal digest. Restarting the process empties the cache, which is
#: correct: the tokens it held are not valid across one anyway.
_CACHE_HMAC_KEY = secrets.token_bytes(32)


def _account_fingerprint(private_key: str) -> str:
    """A stable in-process identifier for one key, revealing nothing."""
    # CodeQL's `py/weak-sensitive-data-hashing` reports the key reaching
    # SHA-256 and asks for a slow password hash. That query is about secrets
    # at rest, where an attacker holding the digest can brute-force the input.
    # This is not that: HMAC under a 32-byte process-random key is a PRF, so
    # the digest cannot be reversed by guessing the key without also reading
    # `_CACHE_HMAC_KEY` out of this process's memory -- and anyone who can do
    # that can read the private key itself. The value is a dict key that never
    # leaves the process and never outlives it. Same disposition, and the same
    # marker, as the Cortex XDR request signature.
    return hmac.new(_CACHE_HMAC_KEY, private_key.encode("utf-8"), hashlib.sha256).hexdigest()  # lgtm[py/weak-sensitive-data-hashing]


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse_service_account(document: str) -> dict[str, str]:
    """Validate a service-account JSON document and return the fields used.

    Raises :class:`CloudAuthError` with a message naming what is missing.
    A service account arrives by paste, so the common failure is a truncated
    document or the wrong file entirely, and both should say so.
    """
    try:
        parsed = json.loads(document)
    except (TypeError, ValueError) as exc:
        raise CloudAuthError("the service account is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise CloudAuthError("the service account must be a JSON object")
    if parsed.get("type") != "service_account":
        raise CloudAuthError("that JSON is not a service account key (its `type` is not `service_account`)")
    missing = [f for f in ("client_email", "private_key", "project_id") if not parsed.get(f)]
    if missing:
        raise CloudAuthError(f"the service account is missing {', '.join(missing)}")
    return {
        "client_email": str(parsed["client_email"]),
        "private_key": str(parsed["private_key"]),
        "project_id": str(parsed["project_id"]),
        "token_uri": str(parsed.get("token_uri") or GOOGLE_TOKEN_URI),
    }


def _signed_assertion(account: Mapping[str, str], *, now: int) -> str:
    """An RS256 JWT asserting this service account, for the token exchange."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: PLC0415
    except ImportError as exc:  # pragma: no cover - vault pulls this in
        raise CloudAuthError("cryptography is required to use a Vertex service account") from exc

    try:
        key = serialization.load_pem_private_key(account["private_key"].encode("utf-8"), password=None)
    except (ValueError, TypeError) as exc:
        raise CloudAuthError("the service account's private key could not be read") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CloudAuthError("the service account's private key is not an RSA key")

    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64url(
        json.dumps(
            {
                "iss": account["client_email"],
                "scope": VERTEX_SCOPE,
                "aud": GOOGLE_TOKEN_URI,
                "iat": now,
                "exp": now + _ASSERTION_LIFETIME_SECONDS,
            },
            separators=(",", ":"),
        ).encode()
    )
    body = f"{header}.{claims}".encode("ascii")
    signature = key.sign(body, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64url(signature)}"


async def vertex_access_token(
    service_account_json: str,
    *,
    client: httpx.AsyncClient | None = None,
    now: float | None = None,
) -> str:
    """Exchange a service account for a short-lived access token.

    Cached until shortly before expiry, keyed on the account identity and its
    key material, so rotating the key does not keep serving the old token.
    """
    account = parse_service_account(service_account_json)
    cache_key = f"{account['client_email']}:{_account_fingerprint(account['private_key'])}"
    clock = time.time() if now is None else now

    cached = _TOKEN_CACHE.get(cache_key)
    if cached is not None and cached.expires_at - _TOKEN_SKEW_SECONDS > clock:
        return cached.token

    assertion = _signed_assertion(account, now=int(clock))
    payload = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}

    async def _post(c: httpx.AsyncClient) -> httpx.Response:
        # No redirects: a 302 on the token endpoint would carry the signed
        # assertion to wherever it pointed.
        return await c.post(GOOGLE_TOKEN_URI, data=payload, timeout=_TOKEN_TIMEOUT_SECONDS)

    try:
        if client is not None:
            response = await _post(client)
        else:
            async with httpx.AsyncClient(timeout=_TOKEN_TIMEOUT_SECONDS, follow_redirects=False) as owned:
                response = await _post(owned)
    except httpx.HTTPError as exc:
        raise CloudAuthError(f"could not reach Google's token endpoint ({type(exc).__name__})") from exc

    if response.status_code != 200:
        # Status only. The body of a token-endpoint failure can echo the
        # assertion, which is itself a credential.
        raise CloudAuthError(
            f"Google refused the service account (HTTP {response.status_code}). "
            "Check that the account exists, has the Vertex AI User role, and that its key is current."
        )
    try:
        body = response.json()
        token = str(body["access_token"])
        lifetime = float(body.get("expires_in", 3600))
    except (ValueError, KeyError, TypeError) as exc:
        raise CloudAuthError("Google's token response did not contain an access token") from exc

    _TOKEN_CACHE[cache_key] = _CachedToken(token=token, expires_at=clock + lifetime)
    return token


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def sigv4_headers(
    *,
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None,
    region: str,
    service: str,
    method: str,
    url: str,
    body: bytes,
    now: dt.datetime | None = None,
) -> dict[str, str]:
    """Sign one request the way AWS requires, and return the headers to add.

    Implemented here rather than through ``botocore`` so both services can do
    it. ``botocore`` is a dependency of this service and not of the agents
    service, and adding it there puts a large import on the triage hot path
    for one request shape. The algorithm is fixed and published; this is the
    whole of it.

    Only the headers that are signed are returned, and they are exactly the
    ones the caller must send -- adding or dropping any of them after this
    returns invalidates the signature.
    """
    stamp = now or dt.datetime.now(dt.UTC)
    amz_date = stamp.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = stamp.strftime("%Y%m%d")

    parts = urlsplit(url)
    host = parts.netloc
    canonical_uri = quote(parts.path or "/", safe="/-_.~")
    # Query parameters must be sorted by name, and each name and value
    # encoded individually. The URLs here carry none, but an unsigned
    # parameter that appeared later would silently break every request.
    canonical_query = "&".join(sorted(parts.query.split("&"))) if parts.query else ""

    payload_hash = _sha256_hex(body)
    headers_to_sign = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    signed_names = ";".join(sorted(headers_to_sign))
    canonical_headers = "".join(f"{name}:{headers_to_sign[name]}\n" for name in sorted(headers_to_sign))
    canonical_request = "\n".join([method.upper(), canonical_uri, canonical_query, canonical_headers, signed_names, payload_hash])

    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha256_hex(canonical_request.encode("utf-8"))])

    signing_key = _hmac(
        _hmac(_hmac(_hmac(f"AWS4{secret_access_key}".encode(), date_stamp), region), service),
        "aws4_request",
    )
    signature = hmac.new(signing_key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(headers_to_sign)
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_names}, Signature={signature}"
    return out


def parse_aws_credential(stored: str) -> dict[str, Any]:
    """Read a stored Bedrock credential, which is one of two shapes.

    A Bedrock API key is a bearer token and is stored as itself. An access-key
    pair signs requests and is stored as JSON. Distinguishing them by shape
    rather than by a flag means a tenant pastes whichever they have.
    """
    text = (stored or "").strip()
    if not text:
        raise CloudAuthError("no AWS credential is stored")
    if not text.startswith("{"):
        return {"kind": "bearer", "token": text}
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise CloudAuthError("the AWS credential is neither a Bedrock API key nor valid JSON") from exc
    if not isinstance(parsed, dict):
        raise CloudAuthError("the AWS credential JSON must be an object")
    missing = [f for f in ("access_key_id", "secret_access_key") if not parsed.get(f)]
    if missing:
        raise CloudAuthError(f"the AWS credential is missing {', '.join(missing)}")
    return {
        "kind": "sigv4",
        "access_key_id": str(parsed["access_key_id"]),
        "secret_access_key": str(parsed["secret_access_key"]),
        "session_token": str(parsed["session_token"]) if parsed.get("session_token") else None,
    }


def region_from_base_url(base_url: str) -> str:
    """The region named in a Bedrock runtime host, or ``""``.

    SigV4 binds a signature to a region, and a signature for the wrong one is
    rejected with an error that does not say so. The host already carries it,
    so read it there rather than asking the tenant to repeat themselves.
    """
    host = (urlsplit(base_url or "").hostname or "").lower()
    for part in host.split("."):
        if part.startswith("bedrock-runtime-"):
            return part[len("bedrock-runtime-") :]
    pieces = host.split(".")
    if len(pieces) >= 3 and pieces[0].startswith("bedrock"):
        return pieces[1]
    return ""


def external_dependencies(provider: str) -> tuple[str, ...]:
    """Hosts a family must reach *besides* its own endpoint.

    Vertex cannot be used without talking to Google's token endpoint, which
    is a second destination the deployment's egress policy has a view on. An
    air-gapped deployment that allowlisted the Vertex host but not this one
    would otherwise discover the difference as a timeout at triage time.

    Returned rather than guarded here because the guard lives in each
    service's own core and this module is vendored into both.
    """
    return (GOOGLE_TOKEN_URI,) if provider == "google-vertex" else ()


async def resolve_request_headers(
    *,
    provider: str,
    api_key: str | None,
    url: str,
    body: bytes,
    default_headers: dict[str, str],
    settings: Mapping[str, Any] | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, str]:
    """Every family's credential headers for one specific request.

    The single place a call site asks "how do I authenticate this". Takes the
    URL and the exact body bytes because SigV4 signs both -- a signature
    computed over a body that is then re-serialised differently is invalid,
    and AWS's rejection does not say that is why.

    Pure families are answered with ``default_headers`` and no round trip.
    The caller supplies those rather than this module computing them, so
    there is exactly one definition of how each pure family authenticates
    and this file stays importable from either service's package layout.
    """
    if provider == "google-vertex":
        token = await vertex_access_token(api_key or "", client=client)
        return {"Authorization": f"Bearer {token}"}

    if provider == "aws-bedrock":
        credential = parse_aws_credential(api_key or "")
        if credential["kind"] == "bearer":
            return {"Authorization": f"Bearer {credential['token']}"}
        region = _setting(settings, "region") or region_from_base_url(url)
        if not region:
            raise CloudAuthError(
                "this AWS credential signs each request, which needs a region. "
                "Set `region` in the credential's settings, or use a regional "
                "Bedrock runtime endpoint that names it."
            )
        return sigv4_headers(
            access_key_id=credential["access_key_id"],
            secret_access_key=credential["secret_access_key"],
            session_token=credential["session_token"],
            region=region,
            service="bedrock",
            method="POST",
            url=url,
            body=body,
        )

    return default_headers


__all__ = [
    "GOOGLE_TOKEN_URI",
    "VERTEX_SCOPE",
    "CloudAuthError",
    "parse_aws_credential",
    "external_dependencies",
    "parse_service_account",
    "region_from_base_url",
    "resolve_request_headers",
    "sigv4_headers",
    "vertex_access_token",
]
