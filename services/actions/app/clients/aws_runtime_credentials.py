"""AWS credentials from the runtime instead of from stored keys.

A deployment on EC2 already has an identity: the instance profile. Before
this module the AWS response verbs accepted only static keys handed to them
in the request, so an operator running AiSOC on an instance with a narrowly
scoped role still had to mint a long-lived access key, store it in AiSOC and
rotate it by hand, or watch every AWS verb end in "credentials not
configured". That is the less safe of the two options, made mandatory.

Opt-in, by the operator, not the tenant
---------------------------------------
The runtime identity belongs to the host. On a deployment that serves more
than one tenant, letting any tenant's action fall back to it would let one
tenant act with the host's permissions in an account it does not own. So
the fallback is off unless whoever runs the actions service sets
``AISOC_AWS_RUNTIME_CREDENTIALS=1`` in its environment, which no request,
playbook or model can do. Static keys in a request still win.

Sources, in order
-----------------
1. ``AWS_ACCESS_KEY_ID`` / ``AWS_SECRET_ACCESS_KEY`` / ``AWS_SESSION_TOKEN``
   in the service's environment.
2. The EC2 instance metadata service, version 2 only: a session token from
   ``PUT /latest/api/token``, then the role name and its temporary
   credentials from ``/latest/meta-data/iam/security-credentials/``. IMDSv1
   is never attempted. A container needs a metadata hop limit of at least 2
   to reach it, which is an instance setting, not something set here.

  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html

Temporary credentials are cached until five minutes before they expire, so
a burst of actions makes one metadata round trip, and a long-running service
never signs with a key AWS has already rotated.
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass

import httpx
import structlog

logger = structlog.get_logger(__name__)

RUNTIME_CREDENTIALS_ENV = "AISOC_AWS_RUNTIME_CREDENTIALS"
IMDS_ENDPOINT = "http://169.254.169.254"
_TOKEN_TTL_SECONDS = "21600"
_REFRESH_BEFORE = dt.timedelta(minutes=5)


class RuntimeCredentialsUnavailable(RuntimeError):
    """No runtime identity could be found. The message says where we looked."""


@dataclass(frozen=True)
class AWSCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str | None
    expires_at: dt.datetime | None
    source: str


def runtime_credentials_enabled() -> bool:
    return os.environ.get(RUNTIME_CREDENTIALS_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


class RuntimeCredentialProvider:
    """Resolves and caches the runtime identity. One per process is enough."""

    def __init__(
        self,
        *,
        imds_endpoint: str = IMDS_ENDPOINT,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 2.0,
    ) -> None:
        self._imds = imds_endpoint.rstrip("/")
        self._transport = transport
        self._timeout = timeout
        self._cached: AWSCredentials | None = None

    async def get(self) -> AWSCredentials:
        now = dt.datetime.now(dt.UTC)
        cached = self._cached
        if cached is not None and (cached.expires_at is None or cached.expires_at - _REFRESH_BEFORE > now):
            return cached

        from_env = _from_environment()
        if from_env is not None:
            self._cached = from_env
            return from_env

        creds = await self._from_imds()
        self._cached = creds
        logger.info(
            "aws.runtime_credentials.resolved",
            source=creds.source,
            expires_at=creds.expires_at.isoformat() if creds.expires_at else None,
        )
        return creds

    async def _from_imds(self) -> AWSCredentials:
        base = f"{self._imds}/latest"
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                token_resp = await client.put(f"{base}/api/token", headers={"X-aws-ec2-metadata-token-ttl-seconds": _TOKEN_TTL_SECONDS})
                if token_resp.status_code != 200:
                    raise RuntimeCredentialsUnavailable(
                        f"instance metadata refused a session token (HTTP {token_resp.status_code}); IMDSv2 is required"
                    )
                headers = {"X-aws-ec2-metadata-token": token_resp.text.strip()}
                role_resp = await client.get(f"{base}/meta-data/iam/security-credentials/", headers=headers)
                role = role_resp.text.strip().splitlines()[0] if role_resp.status_code == 200 and role_resp.text.strip() else ""
                if not role:
                    raise RuntimeCredentialsUnavailable("this instance has no IAM role attached (no instance profile)")
                cred_resp = await client.get(f"{base}/meta-data/iam/security-credentials/{role}", headers=headers)
        except httpx.HTTPError as exc:
            raise RuntimeCredentialsUnavailable(
                f"instance metadata is not reachable ({type(exc).__name__}); from a container the metadata hop limit must be at least 2"
            ) from exc

        if cred_resp.status_code != 200:
            raise RuntimeCredentialsUnavailable(
                f"instance metadata did not return credentials for role {role} (HTTP {cred_resp.status_code})"
            )
        body = cred_resp.json()
        if body.get("Code") != "Success" or not body.get("AccessKeyId") or not body.get("SecretAccessKey"):
            raise RuntimeCredentialsUnavailable(
                f"instance metadata answered for role {role} without usable credentials (Code={body.get('Code')})"
            )
        expires = _parse_expiration(body.get("Expiration"))
        return AWSCredentials(
            access_key_id=str(body["AccessKeyId"]),
            secret_access_key=str(body["SecretAccessKey"]),
            session_token=str(body.get("Token") or "") or None,
            expires_at=expires,
            source=f"instance-profile:{role}",
        )


def _from_environment() -> AWSCredentials | None:
    key = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    if not (key and secret):
        return None
    return AWSCredentials(
        access_key_id=key,
        secret_access_key=secret,
        session_token=os.environ.get("AWS_SESSION_TOKEN", "").strip() or None,
        expires_at=None,
        source="environment",
    )


def _parse_expiration(raw: object) -> dt.datetime | None:
    if not raw:
        return None
    try:
        return dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None


_PROVIDER: RuntimeCredentialProvider | None = None


def default_provider() -> RuntimeCredentialProvider:
    global _PROVIDER
    if _PROVIDER is None:
        _PROVIDER = RuntimeCredentialProvider()
    return _PROVIDER
