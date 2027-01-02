"""Two loops that reported a permanent condition as a transient one.

Both are the same mistake with different blast radius, and the repository
already has the rule: a retry loop must be able to tell a condition that
will never resolve from one that might, and say which.

* `/contextual/action/stream` answered **"Streaming failed. Please try
  again."** to every failure, including the commonest one — this deployment
  has no model, so there is nothing a retry can reach. Advising a retry for
  a permanent condition is how a misconfiguration gets mistaken for
  flakiness.
* The hunt scheduler re-dialled ClickHouse on every 60-second tick on the
  CORE profile, where ClickHouse legitimately does not exist. Each attempt
  printed twelve lines of Python stack from `clickhouse_driver`'s own
  connect path plus a one-line warning, forever.
"""

from __future__ import annotations

import json

import pytest
from app.api import contextual
from app.hunt import scheduler
from app.security.tenant_scope import TenantPrincipal

#: The handler binds a principal to route the model call to the tenant's own
#: provider. An empty scope resolves no tenant, so the default route applies,
#: which is what these tests are about.
_NO_TENANT = TenantPrincipal()


def _frames(chunks: list[bytes]) -> list[dict]:
    out: list[dict] = []
    for chunk in chunks:
        for line in chunk.decode().splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


async def _drain(response) -> list[dict]:
    chunks = [chunk async for chunk in response.body_iterator]
    return _frames([c if isinstance(c, bytes) else c.encode() for c in chunks])


class TestTheStreamSaysWhetherARetryCanWork:
    @pytest.mark.asyncio
    async def test_no_model_configured_is_reported_as_permanent(self, monkeypatch):
        """Fails pre-fix: every failure answered "Please try again"."""

        async def _boom(*_a, **_kw):
            raise RuntimeError("no provider")
            yield  # pragma: no cover - makes this an async generator

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is False
        assert "try again" not in error["error"].lower()
        assert "retrying will not help" in error["error"].lower()

    @pytest.mark.asyncio
    async def test_a_model_that_broke_mid_answer_is_reported_as_retryable(self, monkeypatch):
        async def _boom(*_a, **_kw):
            raise RuntimeError("connection reset")
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is True
        assert "retrying may work" in error["error"].lower()
        # And it does not hand the caller the exception text. An exception
        # string from a model client carries gateway hostnames and request
        # ids; the stack belongs in the service log, which has it.
        assert "connection reset" not in error["error"]

    @pytest.mark.asyncio
    async def test_usage_limit_is_reported_as_non_retryable_with_the_reset_time(self, monkeypatch):
        """A spent usage quota is permanent until it resets — retrying only
        burns another refusal, and every model-group fallback hits the same
        exhausted key. The one safe thing to surface is the reset time; the
        rest of the client error carries gateway host and key and must not
        reach the console."""

        class _QuotaSpent(RuntimeError):
            # Anthropic's usage-cap arrives through the gateway as a 400 whose
            # *wording* is the only signal — no machine code survives the hop.
            status_code = 400

        async def _boom(*_a, **_kw):
            raise _QuotaSpent(
                "litellm.BadRequestError: host=gateway.internal:4000 key=sk-leakme "
                "You have reached your specified API usage limits. "
                "You will regain access on 2026-12-01 at 00:00 UTC."
            )
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is False
        assert "retrying may work" not in error["error"].lower()
        assert "quota" in error["error"].lower()
        # The reset time is the one safe thing to lift from the client error.
        assert "2026-12-01" in error["error"]
        # The rest of the client error must not leak.
        assert "sk-leakme" not in error["error"]
        assert "gateway.internal" not in error["error"]

    @pytest.mark.asyncio
    async def test_insufficient_quota_code_is_terminal_even_on_a_429(self, monkeypatch):
        """OpenAI ships its *spent monthly quota* as an HTTP 429 with the
        machine code ``insufficient_quota`` — the status says "rate limit" but
        the code says "billing cap". The structured code must decide, or the
        one quota error OpenAI actually sends would be advised retryable."""

        class _InsufficientQuota(RuntimeError):
            status_code = 429
            code = "insufficient_quota"

        async def _boom(*_a, **_kw):
            # Deliberately none of the wording signals: only the code carries it.
            raise _InsufficientQuota("Error code: 429 — request refused by upstream billing check")
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is False
        assert "quota" in error["error"].lower()

    @pytest.mark.asyncio
    async def test_credit_balance_too_low_is_terminal(self, monkeypatch):
        """Anthropic's billing-cap wording ("credit balance is too low") is the
        same terminal condition as its usage-limit wording — spent until the
        owner tops up — and it is the exact refusal this project has measured
        live. No reset date is published, so none is promised."""

        class _CreditSpent(RuntimeError):
            status_code = 400

        async def _boom(*_a, **_kw):
            raise _CreditSpent(
                "litellm.BadRequestError: Your credit balance is too low to "
                "access the Anthropic API. Please go to Plans & Billing to "
                "upgrade or purchase credits."
            )
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is False
        assert "quota" in error["error"].lower()
        assert "resets on" not in error["error"]

    @pytest.mark.asyncio
    async def test_quota_wording_without_a_provider_status_is_not_classified(self, monkeypatch):
        """The wording check is confined to the provider-error family (an
        exception carrying an HTTP ``status_code``). An arbitrary exception
        whose text happens to contain quota words — a wrapped application
        error, or text echoed from somewhere the provider never spoke — must
        not flip the console to "don't retry"."""

        async def _boom(*_a, **_kw):
            raise RuntimeError(
                "pipeline stage failed while summarizing document: '…you will regain access on 2099-01-01 once the usage limit resets…'"
            )
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is True
        assert "2099-01-01" not in error["error"]

    @pytest.mark.asyncio
    async def test_a_rate_limit_stays_retryable(self, monkeypatch):
        """A 429 rate limit is NOT the terminal usage-cap — it is the server
        asking to be asked again (408/425/429 are retryable per
        ``playbook/action_bridge._RETRYABLE_CLIENT_STATUSES``) and clears in
        seconds. It must stay on the transient branch, or we'd discourage the
        retry that would succeed — the inverse of the bug this file fixes."""

        class _RateLimited(RuntimeError):
            status_code = 429

        async def _boom(*_a, **_kw):
            raise _RateLimited("429 too many requests, please slow down")
            yield  # pragma: no cover

        monkeypatch.setattr(contextual, "_stream_llm", _boom)
        monkeypatch.setattr(contextual, "resolve_api_key", lambda _m: "sk-present")

        req = contextual.ContextualActionRequest(page="alerts", action="explain", entity_id="a1")
        frames = await _drain(await contextual.run_action_stream(req, _NO_TENANT))

        error = next(f for f in frames if "error" in f)
        assert error["retryable"] is True
        assert "quota resets" not in error["error"].lower()


class TestTheSchedulerStopsRedialingALakeThatIsNotThere:
    @pytest.fixture(autouse=True)
    def _fresh_backoff(self, monkeypatch):
        monkeypatch.setattr(scheduler, "_lake_backoff", scheduler._LakeBackoff())

    def test_a_failure_opens_a_window_in_which_no_call_is_made(self, monkeypatch):
        """Fails pre-fix: every tick called through and the driver logged a stack."""
        calls = {"n": 0}

        def _unreachable(_tenant):
            calls["n"] += 1
            raise OSError("Connection refused to clickhouse:9000")

        monkeypatch.setattr("app.hunt.lake_source.fetch_recent_events", _unreachable)
        monkeypatch.setenv("HUNT_TELEMETRY_PROVIDER", "lake")

        for _ in range(10):
            assert scheduler._load_telemetry("tenant-1") == []

        assert calls["n"] == 1, f"dialled an unreachable lake {calls['n']} times across 10 ticks"

    def test_the_window_grows_and_is_capped(self):
        backoff = scheduler._LakeBackoff()
        waits = [backoff.record_failure() for _ in range(12)]
        assert waits[0] == backoff.MIN_SECONDS
        assert waits[1] == backoff.MIN_SECONDS * 2
        assert max(waits) == backoff.MAX_SECONDS
        assert waits[-1] == backoff.MAX_SECONDS

    def test_only_the_first_failure_is_loud(self):
        backoff = scheduler._LakeBackoff()
        backoff.record_failure()
        assert backoff.first_failure is True
        backoff.record_failure()
        assert backoff.first_failure is False

    def test_recovery_clears_the_window(self, monkeypatch):
        """A lake that comes back is read again, and the recovery is announced.

        Without this, a window that only ever grows turns a slow start into
        a silent outage — and leaves the log claiming an outage that ended.
        """
        state = {"fail": True}

        def _flaky(_tenant):
            if state["fail"]:
                raise OSError("Connection refused")
            return [{"host": "ws-1"}]

        monkeypatch.setattr("app.hunt.lake_source.fetch_recent_events", _flaky)
        monkeypatch.setenv("HUNT_TELEMETRY_PROVIDER", "lake")

        assert scheduler._load_telemetry("tenant-1") == []
        assert scheduler._lake_backoff.suppressed() is True

        # The window elapses and the lake is back.
        state["fail"] = False
        scheduler._lake_backoff._next_attempt = 0.0
        assert scheduler._load_telemetry("tenant-1") == [{"host": "ws-1"}]
        assert scheduler._lake_backoff.suppressed() is False

    def test_an_unreachable_lake_never_substitutes_the_fixture_corpus(self, monkeypatch):
        """The standing rule, re-pinned because the backoff is a new branch.

        A hunt that quietly reports findings from synthetic telemetry is
        worse than one that reports nothing.
        """

        def _unreachable(_tenant):
            raise OSError("Connection refused")

        monkeypatch.setattr("app.hunt.lake_source.fetch_recent_events", _unreachable)
        monkeypatch.setenv("HUNT_TELEMETRY_PROVIDER", "lake")

        assert scheduler._load_telemetry("tenant-1") == []
        # And the suppressed tick is empty too, not a fixture read.
        assert scheduler._load_telemetry("tenant-1") == []
