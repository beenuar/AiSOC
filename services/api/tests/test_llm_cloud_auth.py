"""Vertex token exchange and SigV4 signing.

The signing test is graded against AWS's own published example rather than
against this implementation's output, because a signature test written from
the code it tests passes for any algorithm at all.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

import httpx
import pytest
from app.services import llm_cloud_auth as auth
from app.services.llm_cloud_auth import (
    CloudAuthError,
    parse_aws_credential,
    parse_service_account,
    region_from_base_url,
    sigv4_headers,
    vertex_access_token,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


@pytest.fixture
def service_account() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "demo-project",
            "client_email": "aisoc@demo-project.iam.gserviceaccount.com",
            "private_key": pem,
        }
    )


@pytest.fixture(autouse=True)
def _clear_token_cache() -> None:
    auth._TOKEN_CACHE.clear()


class TestServiceAccountParsing:
    def test_it_names_what_is_missing_rather_than_failing_opaquely(self) -> None:
        """A service account arrives by paste, so the usual failure is the
        wrong file or a truncated one."""
        with pytest.raises(CloudAuthError, match="not valid JSON"):
            parse_service_account("{oops")
        with pytest.raises(CloudAuthError, match="not a service account key"):
            parse_service_account(json.dumps({"type": "authorized_user"}))
        with pytest.raises(CloudAuthError, match="missing client_email"):
            parse_service_account(json.dumps({"type": "service_account", "private_key": "x", "project_id": "p"}))

    def test_a_valid_account_yields_the_fields_used(self, service_account: str) -> None:
        parsed = parse_service_account(service_account)
        assert parsed["client_email"] == "aisoc@demo-project.iam.gserviceaccount.com"
        assert parsed["project_id"] == "demo-project"


class TestVertexTokenExchange:
    @pytest.mark.asyncio
    async def test_it_posts_a_signed_assertion_and_returns_the_token(self, service_account: str) -> None:
        seen: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["url"] = str(request.url)
            seen["body"] = request.content.decode()
            return httpx.Response(200, json={"access_token": "ya29.test", "expires_in": 3600})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        token = await vertex_access_token(service_account, client=client)

        assert token == "ya29.test"
        assert seen["url"] == auth.GOOGLE_TOKEN_URI
        assert "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" in str(seen["body"])
        assert "assertion=" in str(seen["body"])

    @pytest.mark.asyncio
    async def test_the_assertion_is_scoped_and_short_lived(self, service_account: str) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            raw = dict(p.split("=", 1) for p in request.content.decode().split("&"))
            import base64
            import urllib.parse

            jwt = urllib.parse.unquote(raw["assertion"])
            claims = jwt.split(".")[1]
            claims += "=" * (-len(claims) % 4)
            captured.update(json.loads(base64.urlsafe_b64decode(claims)))
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        await vertex_access_token(service_account, client=client)

        assert captured["scope"] == auth.VERTEX_SCOPE
        assert captured["aud"] == auth.GOOGLE_TOKEN_URI
        assert int(captured["exp"]) - int(captured["iat"]) == 3600

    @pytest.mark.asyncio
    async def test_a_cached_token_is_reused_until_it_is_nearly_expired(self, service_account: str) -> None:
        calls = {"n": 0}

        def handler(_: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json={"access_token": f"t{calls['n']}", "expires_in": 3600})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        assert await vertex_access_token(service_account, client=client, now=1_000.0) == "t1"
        assert await vertex_access_token(service_account, client=client, now=1_100.0) == "t1"
        assert calls["n"] == 1
        # Past the refresh skew, a fresh token is fetched rather than one
        # that could expire between this check and the request it is for.
        assert await vertex_access_token(service_account, client=client, now=4_800.0) == "t2"

    @pytest.mark.asyncio
    async def test_a_rotated_key_is_not_served_from_the_old_accounts_cache(self, service_account: str) -> None:
        issued = {"n": 0}

        def handler(_: httpx.Request) -> httpx.Response:
            issued["n"] += 1
            return httpx.Response(200, json={"access_token": f"t{issued['n']}", "expires_in": 3600})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        await vertex_access_token(service_account, client=client, now=1_000.0)

        rotated_key = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            .private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            .decode()
        )
        rotated = json.loads(service_account)
        rotated["private_key"] = rotated_key

        assert await vertex_access_token(json.dumps(rotated), client=client, now=1_000.0) == "t2"

    @pytest.mark.asyncio
    async def test_a_refusal_does_not_quote_the_assertion_back(self, service_account: str) -> None:
        """A token-endpoint error body can echo the assertion, which is a
        bearer credential for as long as it is valid."""

        def handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(400, json={"error": "invalid_grant", "error_description": "assertion eyJhbGci..."})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        with pytest.raises(CloudAuthError) as exc:
            await vertex_access_token(service_account, client=client)

        assert "400" in str(exc.value)
        assert "eyJhbGci" not in str(exc.value)
        assert "invalid_grant" not in str(exc.value)


class TestSigV4:
    @pytest.mark.parametrize(
        ("method", "url", "body", "region", "token"),
        [
            ("GET", "https://example.amazonaws.com/", b"", "us-east-1", None),
            (
                "POST",
                "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions",
                b'{"model":"anthropic.claude-3","messages":[]}',
                "us-east-1",
                None,
            ),
            (
                "POST",
                "https://bedrock-runtime.ap-southeast-2.amazonaws.com/openai/v1/chat/completions",
                b'{"model":"m"}',
                "ap-southeast-2",
                "FQoGZXIvYXdzEJr__________session",
            ),
            # A path needing percent-encoding, where a canonicalisation bug
            # would produce a plausible signature that AWS rejects.
            ("GET", "https://example.amazonaws.com/a%20b/c~d", b"", "eu-west-1", None),
        ],
    )
    def test_it_agrees_with_botocores_signature_byte_for_byte(
        self,
        monkeypatch: pytest.MonkeyPatch,
        method: str,
        url: str,
        body: bytes,
        region: str,
        token: str | None,
    ) -> None:
        """Differential test against the reference implementation.

        A signature test written from the code it tests passes for any
        algorithm at all, so this is graded against `botocore`, which is a
        dependency of this service. The key material is arbitrary -- only
        that both sides sign with the same value matters -- so it uses the
        repository's fixture-credential shape rather than the example key
        AWS publishes, which secret scanners match on sight. It is deliberately not *used* in the
        product: the agents service does not have it, and a signing routine
        that exists in one image and not the other is how two services come
        to disagree about whether a tenant's model works.
        """
        botocore_auth = pytest.importorskip("botocore.auth")
        botocore_awsrequest = pytest.importorskip("botocore.awsrequest")
        botocore_credentials = pytest.importorskip("botocore.credentials")

        when = dt.datetime(2026, 3, 4, 5, 6, 7, tzinfo=dt.UTC)
        ours = sigv4_headers(
            access_key_id="AKIDEXAMPLE",
            secret_access_key="aws_sigv4_differential_ci_secret",
            session_token=token,
            region=region,
            service="bedrock",
            method=method,
            url=url,
            body=body,
            now=when,
        )

        request = botocore_awsrequest.AWSRequest(method=method, url=url, data=body)
        # botocore signs whatever headers are present, so give it exactly the
        # ones we sign. Otherwise the two are signing different requests and
        # a mismatch would mean nothing.
        request.headers["X-Amz-Content-SHA256"] = ours["x-amz-content-sha256"]
        if token:
            request.headers["X-Amz-Security-Token"] = token
        signer = botocore_auth.SigV4Auth(
            botocore_credentials.Credentials("AKIDEXAMPLE", "aws_sigv4_differential_ci_secret", token),
            "bedrock",
            region,
        )
        # botocore reads its own clock inside `add_auth`, so pin that rather
        # than hoping two independently-read clocks agree across a second
        # boundary -- the one way this test could be flaky.
        monkeypatch.setattr(botocore_auth, "get_current_datetime", lambda: when)
        signer.add_auth(request)

        assert ours["Authorization"] == request.headers["Authorization"]

    def test_a_session_token_is_signed_rather_than_merely_sent(self) -> None:
        """An unsigned `x-amz-security-token` is rejected by AWS, and the
        error does not say that is why."""
        headers = sigv4_headers(
            access_key_id="AKID",
            secret_access_key="secret",
            session_token="FQoGZXIvYXdz",
            region="eu-west-1",
            service="bedrock",
            method="POST",
            url="https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1/chat/completions",
            body=b'{"model":"m"}',
        )
        assert headers["x-amz-security-token"] == "FQoGZXIvYXdz"
        assert "x-amz-security-token" in headers["Authorization"]

    def test_the_body_is_bound_into_the_signature(self) -> None:
        def sign(body: bytes) -> str:
            return sigv4_headers(
                access_key_id="AKID",
                secret_access_key="secret",
                session_token=None,
                region="us-east-1",
                service="bedrock",
                method="POST",
                url="https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions",
                body=body,
                now=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
            )["Authorization"]

        assert sign(b'{"a":1}') != sign(b'{"a":2}')

    def test_the_region_is_bound_into_the_signature(self) -> None:
        def sign(region: str) -> str:
            return sigv4_headers(
                access_key_id="AKID",
                secret_access_key="secret",
                session_token=None,
                region=region,
                service="bedrock",
                method="POST",
                url="https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions",
                body=b"{}",
                now=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
            )["Authorization"]

        assert sign("us-east-1") != sign("eu-west-1")


class TestAwsCredentialShapes:
    def test_a_bedrock_api_key_is_read_as_a_bearer(self) -> None:
        # `ABSK` is the prefix AWS puts on a Bedrock API key, which is what
        # makes this fixture worth reading; the rest is deliberately low
        # entropy so the secret scanner does not have to be told to ignore it.
        assert parse_aws_credential("ABSKbedrock_api_key_ci_secret") == {
            "kind": "bearer",
            "token": "ABSKbedrock_api_key_ci_secret",
        }

    def test_an_access_key_pair_is_read_as_sigv4(self) -> None:
        parsed = parse_aws_credential(json.dumps({"access_key_id": "AKID", "secret_access_key": "s"}))
        assert parsed["kind"] == "sigv4"
        assert parsed["access_key_id"] == "AKID"
        assert parsed["session_token"] is None

    def test_an_incomplete_pair_names_what_is_missing(self) -> None:
        with pytest.raises(CloudAuthError, match="missing secret_access_key"):
            parse_aws_credential(json.dumps({"access_key_id": "AKID"}))

    def test_nothing_stored_is_refused(self) -> None:
        with pytest.raises(CloudAuthError, match="no AWS credential"):
            parse_aws_credential("   ")


class TestRegionFromBaseUrl:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://bedrock-runtime.us-east-1.amazonaws.com", "us-east-1"),
            ("https://bedrock-runtime.eu-west-2.amazonaws.com/openai/v1", "eu-west-2"),
            ("https://bedrock-runtime-fips.us-gov-west-1.amazonaws.com", "fips"),
            ("https://not-bedrock.example.com", ""),
            ("", ""),
        ],
    )
    def test_it_reads_the_region_the_host_already_carries(self, url: str, expected: str) -> None:
        """SigV4 binds a signature to a region and rejects a mismatch with an
        error that does not say so, so this is read rather than asked for."""
        assert region_from_base_url(url) == expected
