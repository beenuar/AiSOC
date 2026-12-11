"""AWS response verbs on a deployment that runs with an instance profile.

Found running AiSOC on EC2 against a live account: the instance had a role
scoped to exactly ``iam:UpdateAccessKey`` on the one user under
investigation, and ``deactivate_access_key`` still ended "AWS credentials not
configured", because the verb accepted nothing but a static key pair in the
request. The only way through was to mint a long-lived key and store it.

These drive the registered executor and the real signing over httpx, with the
instance metadata service and IAM answered by ``respx`` in the shapes AWS
documents.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from app.clients import aws_runtime_credentials
from app.live_actions.cloud_saas_arms import AwsDeactivateAccessKey
from app.live_actions.models import LiveActionRequest, LiveActionStatus

IMDS = "http://169.254.169.254/latest"
IAM = "https://iam.amazonaws.com/"
_UPDATE_OK = '<UpdateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata></UpdateAccessKeyResponse>'


async def dispatch(request: LiveActionRequest):
    # The executor the dispatcher selects for ``aws/deactivate_access_key``,
    # called past the tenant autonomy gate, which has its own tests.
    return await AwsDeactivateAccessKey().execute(request)


@pytest.fixture(autouse=True)
def _fresh_provider(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(aws_runtime_credentials, "_PROVIDER", None)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV):
        monkeypatch.delenv(name, raising=False)
    yield


def _request(**overrides: Any) -> LiveActionRequest:
    body = {
        "capability": "deactivate_access_key",
        "vendor_id": "aws",
        "target": "AKIAR2NQCISQEXAMPLE1",
        "params": {"user_name": "cyberweekly-demo-attacker"},
    }
    body.update(overrides)
    return LiveActionRequest(**body)


def _mock_imds(router: respx.MockRouter, *, role: str = "aisoc-demo-role", seen: dict[str, Any]) -> None:
    def _token(request: httpx.Request) -> httpx.Response:
        seen["ttl_header"] = request.headers.get("X-aws-ec2-metadata-token-ttl-seconds")
        return httpx.Response(200, text="imds-session-token")

    def _with_token(response: httpx.Response):
        def _handler(request: httpx.Request) -> httpx.Response:
            seen.setdefault("imds_tokens", []).append(request.headers.get("X-aws-ec2-metadata-token"))
            return response

        return _handler

    router.put(f"{IMDS}/api/token").mock(side_effect=_token)
    router.get(f"{IMDS}/meta-data/iam/security-credentials/").mock(side_effect=_with_token(httpx.Response(200, text=role)))
    router.get(f"{IMDS}/meta-data/iam/security-credentials/{role}").mock(
        side_effect=_with_token(
            httpx.Response(
                200,
                json={
                    "Code": "Success",
                    "Type": "AWS-HMAC",
                    "AccessKeyId": "ASIAINSTANCEROLE0001",
                    "SecretAccessKey": "unit-test-placeholder-secret",
                    "Token": "instance-session-token",
                    "Expiration": "2099-01-01T00:00:00Z",
                },
            )
        )
    )


@pytest.mark.asyncio
async def test_deactivate_access_key_signs_with_the_instance_role_when_the_operator_allows_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV, "1")
    seen: dict[str, Any] = {}

    def _iam(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers["Authorization"]
        seen["security_token"] = request.headers.get("X-Amz-Security-Token")
        seen["body"] = request.content.decode()
        return httpx.Response(200, text=_UPDATE_OK)

    with respx.mock(assert_all_called=False) as router:
        _mock_imds(router, seen=seen)
        router.post(IAM).mock(side_effect=_iam)
        result = await dispatch(_request())

    assert result.status == LiveActionStatus.SUCCEEDED, result.error
    assert seen["authorization"].startswith("AWS4-HMAC-SHA256 Credential=ASIAINSTANCEROLE0001/")
    assert seen["security_token"] == "instance-session-token"
    assert "Action=UpdateAccessKey" in seen["body"] and "Status=Inactive" in seen["body"]
    assert "UserName=cyberweekly-demo-attacker" in seen["body"]
    # IMDSv2 only: a session token was requested and presented on every read.
    assert seen["ttl_header"] and seen["imds_tokens"] and set(seen["imds_tokens"]) == {"imds-session-token"}


@pytest.mark.asyncio
async def test_without_the_operator_switch_the_host_identity_is_never_touched() -> None:
    with respx.mock(assert_all_called=False) as router:
        token = router.put(f"{IMDS}/api/token").respond(200, text="t")
        iam = router.post(IAM).respond(200, text=_UPDATE_OK)
        result = await dispatch(_request())

    assert result.status == LiveActionStatus.FAILED
    assert "credentials" in (result.error or "").lower()
    assert not token.called and not iam.called


@pytest.mark.asyncio
async def test_a_dry_run_never_reaches_instance_metadata_even_when_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV, "1")
    with respx.mock(assert_all_called=False) as router:
        token = router.put(f"{IMDS}/api/token").respond(200, text="t")
        result = await dispatch(_request(dry_run=True))

    assert result.status == LiveActionStatus.SIMULATED
    assert not token.called


@pytest.mark.asyncio
async def test_static_keys_in_the_request_still_win(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV, "1")
    seen: dict[str, Any] = {}

    def _iam(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers["Authorization"]
        return httpx.Response(200, text=_UPDATE_OK)

    with respx.mock(assert_all_called=False) as router:
        token = router.put(f"{IMDS}/api/token").respond(200, text="t")
        router.post(IAM).mock(side_effect=_iam)
        params = {"user_name": "u", "aws_access_key_id": "AKIASTATICKEY0000001", "aws_secret_access_key": "unit-test-placeholder"}
        result = await dispatch(_request(params=params))

    assert result.status == LiveActionStatus.SUCCEEDED, result.error
    assert "Credential=AKIASTATICKEY0000001/" in seen["authorization"]
    assert not token.called


@pytest.mark.asyncio
async def test_an_instance_without_a_role_fails_with_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV, "1")
    with respx.mock(assert_all_called=False) as router:
        router.put(f"{IMDS}/api/token").respond(200, text="t")
        router.get(f"{IMDS}/meta-data/iam/security-credentials/").respond(404, text="")
        iam = router.post(IAM).respond(200, text=_UPDATE_OK)
        result = await dispatch(_request())

    assert result.status == LiveActionStatus.FAILED
    assert "no IAM role attached" in (result.error or "")
    assert not iam.called


@pytest.mark.asyncio
async def test_unreachable_metadata_names_the_hop_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(aws_runtime_credentials.RUNTIME_CREDENTIALS_ENV, "1")
    with respx.mock(assert_all_called=False) as router:
        router.put(f"{IMDS}/api/token").mock(side_effect=httpx.ConnectTimeout("timed out"))
        result = await dispatch(_request())

    assert result.status == LiveActionStatus.FAILED
    assert "hop limit" in (result.error or "")
