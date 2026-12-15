"""Phase B1 — auto-triage worker tests.

Proves every fused alert is auto-triaged (deterministically, no LLM key — the
copilot / air-gapped / CI default), that triage is READ-ONLY (no response is
ever dispatched; proposed actions require approval), that the cost governor's
dedup + circuit-breaker paths are honored, and that state-mapping + fail-soft
behavior hold.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import AsyncMock

import pytest
from app.core.cost_governor import Decision, GovernorDecision
from app.core.cost_telemetry import current_cost_tracker
from app.security.llm_resolver import LlmConfig
from app.workers import fused_alert_consumer as worker_mod
from app.workers.fused_alert_consumer import FusedAlertTriageWorker, build_state

pytestmark = pytest.mark.asyncio

TENANT = "11111111-1111-1111-1111-111111111111"


def _fused(**alert_overrides) -> dict:
    alert = {
        "id": "22222222-2222-2222-2222-222222222222",
        "tenant_id": TENANT,
        "title": "Credential dumping via LSASS access",
        "severity": "critical",
        "hostname": "WIN-DC01",
        "username": "svc-backup",
        "src_ip": "10.20.30.40",
        "mitre_techniques": ["T1003"],
        "risk_score": 0.9,
        "raw_event": {"a": 1},
    }
    alert.update(alert_overrides)
    return {
        "id": "22222222-2222-2222-2222-222222222222",
        "tenant_id": TENANT,
        "incident_id": "33333333-3333-3333-3333-333333333333",
        "fusion_decision": "new_incident",
        "confidence_score": 0.8,
        "narrative": "Fusion correlated 3 signals.",
        "alert": alert,
    }


@pytest.fixture(autouse=True)
def _no_ledger_db(monkeypatch):
    # No DB in unit tests: the durable persist path no-ops. Stub it explicitly
    # so a stray DATABASE_URL in the CI env can't make tests hit a real DB.
    async def _noop(*args, **kwargs):  # noqa: ANN002, ANN003
        return None

    async def _persist_noop(*args, **kwargs):  # noqa: ANN002, ANN003
        return False

    monkeypatch.setattr(worker_mod.ledger_module, "start_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "complete_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _persist_noop)

    async def _claim(*args, **kwargs):  # noqa: ANN002, ANN003
        return True

    monkeypatch.setattr(worker_mod.ledger_module, "claim_auto_escalation", _claim)
    # Force the deterministic path unless a test overrides (no LLM key in CI).
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")
    # Escalation runs the full graph (external calls); off by default in unit
    # tests — the dedicated escalation tests enable it and stub run_escalation.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "0")


def _worker() -> FusedAlertTriageWorker:
    return FusedAlertTriageWorker(bootstrap_servers="unused")


# ── state mapping ─────────────────────────────────────────────────────────────


async def test_build_state_maps_fused_alert():
    state = build_state(_fused())
    assert str(state.tenant_id) == TENANT
    assert "Credential dumping" in state.alert_summary
    assert state.raw_alert["hostname"] == "WIN-DC01"
    assert state.raw_alert["mitre_techniques"] == ["T1003"]


async def test_build_state_rejects_non_alert():
    assert build_state({"tenant_id": TENANT}) is None
    assert build_state("nope") is None


# ── auto-triage (deterministic default) ──────────────────────────────────────


async def test_every_alert_is_triaged_deterministically_without_llm(monkeypatch):
    # No LLM key => deterministic tier.
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    result = await _worker().triage(_fused())
    assert result is not None
    assert result["tier"] == "deterministic"
    assert result["verdict"] is not None
    assert result["confidence"] >= 0.0


async def test_triage_is_read_only_no_response_dispatched(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    result = await _worker().triage(_fused())
    # Copilot default: never dispatches a response; a critical alert proposes an
    # isolate_host action but it REQUIRES approval.
    assert result["response_dispatched"] is False
    assert any(a["action_type"] == "isolate_host" and a["requires_approval"] for a in result["proposed_actions"])


async def test_deterministic_mode_forces_deterministic_even_with_key(monkeypatch):
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"


# ── cost governor integration ────────────────────────────────────────────────


async def test_dedup_cache_short_circuits(monkeypatch):
    cached = GovernorDecision(
        decision=Decision.DEDUPLICATED,
        reason="dup",
        remaining_usd=10.0,
        cached_verdict={"verdict": "true_positive", "confidence": 0.91},
    )
    monkeypatch.setattr(worker_mod, "get_governor", lambda: _FakeGovernor(cached))
    result = await _worker().triage(_fused())
    assert result["tier"] == "cached"
    assert result["verdict"] == "true_positive"
    assert result["confidence"] == 0.91


async def test_circuit_open_forces_deterministic(monkeypatch):
    open_decision = GovernorDecision(decision=Decision.CIRCUIT_OPEN, reason="budget", remaining_usd=0.0)
    monkeypatch.setattr(worker_mod, "get_governor", lambda: _FakeGovernor(open_decision))
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"


# ── #571: durable verdict, typed fallback, idempotency, DLQ ──────────────────


async def test_llm_failure_falls_back_to_deterministic_non_null_verdict(monkeypatch):
    # An LLM error must NOT produce a null verdict: the worker falls back to
    # deterministic triage (which always yields a verdict).
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")

    async def _raise(_state):
        raise RuntimeError("llm timeout")

    monkeypatch.setattr(worker_mod, "run_auto_triage", _raise)
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"
    assert result["verdict"] is not None


@pytest.fixture
def tenant_model_http():
    """A real local HTTP boundary; the worker/model factory are not replaced."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, dict(self.headers), payload))
            response = json.dumps(
                {
                    "id": "chatcmpl-worker-test",
                    "object": "chat.completion",
                    "created": 1,
                    "model": payload["model"],
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {"verdict": "true_positive", "confidence": 0.8, "rationale": "Credential dumping requires review."}
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1", requests
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


@pytest.mark.parametrize("resolved_key", [None, "paired-gateway-key"])
async def test_tenant_endpoint_keeps_resolved_auth_through_worker_and_http(monkeypatch, tenant_model_http, resolved_key):
    base_url, requests = tenant_model_http
    monkeypatch.setenv("OPENAI_API_KEY", "foreign-provider-key")
    monkeypatch.setenv("LITELLM_MASTER_KEY", "foreign-gateway-key")
    monkeypatch.setenv("LLM_GATEWAY_URL", "http://other-gateway:4000/v1")
    monkeypatch.setenv("AISOC_AIRGAPPED", "false")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr(
        worker_mod,
        "get_governor",
        lambda: _FakeGovernor(GovernorDecision(decision=Decision.ALLOW, reason="test", remaining_usd=10.0)),
    )

    async def resolve(_tenant):
        return LlmConfig(
            allowed=True,
            base_url=base_url,
            model="tenant-model",
            api_key=resolved_key,
            source="tenant",
            reason="",
            base_url_from_tenant=True,
            model_from_tenant=True,
            api_key_from_tenant=False,
        )

    monkeypatch.setattr(worker_mod, "resolve_llm_config", resolve)
    result = await _worker().triage(_fused())
    assert result["tier"] == "llm"
    assert result["verdict"] == "true_positive"
    assert len(requests) == 1
    path, headers, payload = requests[0]
    assert path == "/v1/chat/completions"
    assert payload["model"] == "tenant-model"
    headers = {name.lower(): value for name, value in headers.items()}
    assert headers["authorization"] == f"Bearer {resolved_key or 'aisoc-no-auth'}"
    assert "foreign-provider-key" not in str(headers)
    assert "foreign-gateway-key" not in str(headers)


async def test_null_verdict_defaults_to_needs_review(monkeypatch):
    # Even if a triage path leaves the verdict unset, we never complete null —
    # fail safe to needs_review (escalated, not auto-closed).
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))

    async def _null(state):
        state.verdict = None
        return state

    monkeypatch.setattr(worker_mod, "run_triage", _null)
    result = await _worker().triage(_fused())
    assert result["verdict"] == "needs_review"


async def test_deterministic_run_id_is_idempotent():
    # Same alert + workflow version ⇒ same run_id, so replays don't duplicate.
    a = build_state(_fused())
    b = build_state(_fused())
    assert a.run_id == b.run_id
    # A different alert id yields a different run.
    c = build_state(_fused() | {"id": "44444444-4444-4444-4444-444444444444", "alert_row_id": "44444444-4444-4444-4444-444444444444"})
    assert c.run_id != a.run_id


async def test_persist_failure_is_retried_then_dead_lettered(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))

    async def _boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise worker_mod.ledger_module.LedgerPersistError("db down")

    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _boom)

    sent: list[tuple[str, dict]] = []

    class _FakeProducer:
        async def send(self, topic, value):  # noqa: ANN001
            sent.append((topic, value))

    worker = FusedAlertTriageWorker(bootstrap_servers="unused", max_attempts=2)
    monkeypatch.setattr(worker, "_retry_backoff", lambda attempt: 0.0)

    async def _fake_producer():
        return _FakeProducer()

    monkeypatch.setattr(worker, "_ensure_producer", _fake_producer)

    ok = await worker._process_with_retry(_fused())
    assert ok is False  # exhausted retries → dead-lettered
    assert len(sent) == 1
    topic, record = sent[0]
    assert topic.endswith(".dlq")
    assert record["failure_stage"] == "persist"
    assert record["attempts"] == 2
    assert record["alert_id"] == "22222222-2222-2222-2222-222222222222"


async def test_successful_triage_returns_true_and_commits(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    worker = FusedAlertTriageWorker(bootstrap_servers="unused", max_attempts=2)
    # persist_auto_triage is stubbed to no-op by the autouse fixture.
    assert await worker._process_with_retry(_fused()) is True


# ── #569: escalation into the full investigation graph ───────────────────────


async def test_non_auto_closed_alert_escalates_to_full_graph(monkeypatch):
    # A critical cred-dump triages to a non-benign verdict (not auto-closed) →
    # it must enter the full investigation graph.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    called: dict = {}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        called["state"] = state
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    result = await _worker().triage(_fused())
    assert result["verdict"] not in ("false_positive", "benign", "benign_true_positive")
    assert "state" in called  # escalation ran


@pytest.mark.parametrize("decision", [Decision.DEDUPLICATED, Decision.CIRCUIT_OPEN])
async def test_governor_denial_never_enters_graph(monkeypatch, decision):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    cached = {"verdict": "needs_review", "confidence": 0.55} if decision is Decision.DEDUPLICATED else None
    monkeypatch.setattr(
        worker_mod,
        "get_governor",
        lambda: _FakeGovernor(GovernorDecision(decision=decision, reason="test", remaining_usd=0.0, cached_verdict=cached)),
    )

    async def forbidden(*args, **kwargs):  # noqa: ANN002, ANN003
        pytest.fail("governor denial must not enter escalation")

    monkeypatch.setattr(worker_mod, "run_escalation", forbidden)
    result = await _worker().triage(_fused())
    assert result["verdict"] is not None


async def test_unclaimed_escalation_never_prefetches_or_runs(monkeypatch):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))

    async def denied(*args, **kwargs):  # noqa: ANN002, ANN003
        return False

    async def forbidden(*args, **kwargs):  # noqa: ANN002, ANN003
        pytest.fail("unclaimed work must not start")

    monkeypatch.setattr(worker_mod.ledger_module, "claim_auto_escalation", denied)
    monkeypatch.setattr(worker_mod, "prefetch_context_bundle_dict", forbidden)
    monkeypatch.setattr(worker_mod, "run_escalation", forbidden)
    result = await _worker().triage(_fused())
    assert result["verdict"] is not None


@pytest.mark.parametrize("crossed_during", ["claim", "prefetch"])
async def test_budget_rechecked_before_graph_keeps_review_and_releases_unused_claim(monkeypatch, crossed_during):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setenv("AISOC_AGENT_RAISE_APPROVALS", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    governor = worker_mod.get_governor()
    receipt = datetime.now(UTC)

    async def claim(**kwargs):
        if crossed_during == "claim":
            governor.record_spend(TENANT, governor.config.hard_usd, 0)
        return receipt

    async def prefetch(**kwargs):
        governor.record_spend(TENANT, governor.config.hard_usd, 0)
        return {}

    ledger = worker_mod.ledger_module
    release, graph = AsyncMock(), AsyncMock()
    context = AsyncMock(side_effect=prefetch)
    monkeypatch.setattr(ledger, "claim_auto_escalation", claim)
    monkeypatch.setattr(ledger, "release_unused_auto_escalation", release)
    monkeypatch.setattr(ledger, "raise_approval", AsyncMock(return_value="queued"))
    monkeypatch.setattr(worker_mod, "prefetch_context_bundle_dict", context)
    monkeypatch.setattr(worker_mod, "run_escalation", graph)

    result = await _worker().triage(_fused())
    graph.assert_not_awaited()
    assert context.await_count == int(crossed_during == "prefetch")
    assert "queued" in result["approvals_raised"]
    release.assert_awaited_once_with(run_id=uuid.UUID(result["run_id"]), tenant_ref=TENANT, claimed_at=receipt)


async def test_failed_graph_keeps_claim_and_charges_tokens(monkeypatch):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    monkeypatch.setattr(worker_mod, "prefetch_context_bundle_dict", AsyncMock(return_value={}))
    release = AsyncMock()
    monkeypatch.setattr(worker_mod.ledger_module, "release_unused_auto_escalation", release)

    async def graph(*args, **kwargs):
        current_cost_tracker().record("unpriced", 17, 3, 5.0)
        raise RuntimeError("graph interrupted after a model call")

    monkeypatch.setattr(worker_mod, "run_escalation", graph)
    result = await _worker().triage(_fused())
    assert result["verdict"]
    release.assert_not_awaited()
    assert worker_mod.get_governor().spent_tokens(TENANT) == 20


async def test_high_confidence_auto_closed_does_not_escalate(monkeypatch):
    # A high-confidence FP that auto-closed must terminate WITHOUT enrichment.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))

    async def _auto_closed(state):
        state.verdict = "false_positive"
        state.status = worker_mod.AgentStatus.COMPLETED
        return state

    monkeypatch.setattr(worker_mod, "run_triage", _auto_closed)
    calls = {"n": 0}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        calls["n"] += 1
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    await _worker().triage(_fused())
    assert calls["n"] == 0


async def test_escalation_can_be_disabled_by_flag(monkeypatch):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "0")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    calls = {"n": 0}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        calls["n"] += 1
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    await _worker().triage(_fused())
    assert calls["n"] == 0


# ── fail-soft ─────────────────────────────────────────────────────────────────


async def test_unprocessable_message_returns_none():
    assert await _worker().triage({"garbage": True}) is None


async def test_worker_enabled_flag(monkeypatch):
    monkeypatch.delenv("KAFKA_BOOTSTRAP_SERVERS", raising=False)
    assert worker_mod.worker_enabled() is False
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    assert worker_mod.worker_enabled() is True
    monkeypatch.setenv("AISOC_AGENT_KAFKA_DISABLE", "1")
    assert worker_mod.worker_enabled() is False


# ── helpers ───────────────────────────────────────────────────────────────────


def _fake_llm_config(*, allowed: bool):
    class _Cfg:
        def __init__(self) -> None:
            self.allowed = allowed
            self.api_key = "sk-test" if allowed else None
            self.base_url = None
            self.model = "gpt-4o-mini"

    async def _resolve(_tenant):  # noqa: ANN001
        return _Cfg()

    return _resolve


class _FakeGovernor:
    def __init__(self, decision: GovernorDecision) -> None:
        self._decision = decision

    def evidence_fingerprint(self, tenant_id, alert):  # noqa: ANN001, ARG002
        return "fp-" + str(uuid.uuid4())

    def check(self, tenant_id, fingerprint):  # noqa: ANN001, ARG002
        return self._decision


async def _llm_raises_and_fallback_says(monkeypatch, verdict: str):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")

    async def _raise(_state):
        raise RuntimeError("litellm.Timeout: Connection timed out. Timeout passed=60.0")

    async def _fallback(state):
        state.verdict = verdict
        return state

    monkeypatch.setattr(worker_mod, "run_auto_triage", _raise)
    monkeypatch.setattr(worker_mod, "run_triage", _fallback)


@pytest.mark.parametrize("severity", ["critical", "high", "CRITICAL"])
async def test_llm_failure_never_closes_a_severe_alert(monkeypatch, severity):
    # A failed model call is not evidence. The fallback said likely_benign on a
    # critical ransomware alert once; it must be held for review instead.
    await _llm_raises_and_fallback_says(monkeypatch, "likely_benign")
    result = await _worker().triage(_fused(severity=severity))
    assert result["tier"] == "deterministic"
    assert result["verdict"] == "needs_review"


@pytest.mark.parametrize("severity", ["low", "medium", "info"])
async def test_llm_failure_on_a_minor_alert_keeps_the_fallback_verdict(monkeypatch, severity):
    await _llm_raises_and_fallback_says(monkeypatch, "benign")
    result = await _worker().triage(_fused(severity=severity))
    assert result["verdict"] == "benign"


async def test_llm_failure_does_not_downgrade_a_true_positive(monkeypatch):
    await _llm_raises_and_fallback_says(monkeypatch, "true_positive")
    result = await _worker().triage(_fused(severity="critical"))
    assert result["verdict"] == "true_positive"
