"""The shipped agentic containment playbook answers to the tenant's policy.

What is real here: the playbook store with the shipped corpus, the shipped
``agentic-intrusion-containment-v1`` playbook, the engine running it, and the
HTTP request the trigger sends for the decision (served by a transport that
answers what the API's ``/agentic/containment/decide`` answers, as pinned in
``services/api/tests/test_agentic_containment_live.py``).

* a scenario that is off withholds the playbook, and the alert says why;
* preview runs it as a dry run with the decision in its context; live runs it
  for real, whatever ``AISOC_ALERT_PLAYBOOKS_LIVE`` says;
* an unreachable or unreadable policy contains nothing;
* the shipped steps take exactly the actions the decision names, and the
  approval waits as long as the policy says and escalates when it says.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from app.playbook import alert_trigger, engine, store
from app.playbook.engine import PlaybookEngine, StepStatus
from app.playbook.models import PlaybookStep, StepType
from app.playbook.store import PlaybookStore

TENANT = "00000000-0000-0000-0000-0000000000c1"
PLAYBOOK = "agentic-intrusion-containment-v1"
_RealClient = httpx.AsyncClient


class _State:
    def __init__(self, raw: dict[str, Any]) -> None:
        self.tenant_id = TENANT
        self.incident_id = "a-1"
        self.raw_alert = raw
        self.severity = raw.get("severity")
        self.verdict = "true_positive"
        self.confidence = 0.9


WEB_SHELL = {
    "severity": "critical",
    "tags": ["agentic", "agentic-behaviour:web_shell_chain"],
    "rule_id": "agentic-web-shell-chain",
    "title": "Web shell upgrade chain on web-01",
    "src_ip": "192.0.2.10",
    "hostname": "web-01",
}


def _decision(mode: str, actions: list[str], *, approval: bool = True) -> dict[str, Any]:
    return {
        "scenario": "web_shell_chain",
        "mode": mode,
        "actions": actions if mode != "off" else [],
        "require_approval": approval,
        "approval": {"expires_hours": 0.25, "escalate_after_minutes": 5} if mode != "off" else None,
        "authorised_test": None,
        "reason": f"web_shell_chain is {mode} for this tenant",
    }


@pytest.fixture
def api(monkeypatch):  # noqa: ANN001, ANN201
    """Serve the decision endpoint; record every request the trigger sends."""
    state: dict[str, Any] = {"answer": _decision("off", []), "status": 200, "requests": []}

    def handler(request: httpx.Request) -> httpx.Response:
        state["requests"].append(request)
        if state["status"] == "down":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(state["status"], json=state["answer"])

    def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return _RealClient(*args, **kwargs)

    monkeypatch.setattr(alert_trigger.httpx, "AsyncClient", _client)
    monkeypatch.setenv(alert_trigger.ENABLED_ENV, "1")
    monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", "svc-token")
    monkeypatch.setenv("AISOC_API_URL", "http://api.test")
    monkeypatch.delenv(alert_trigger.LIVE_PLAYBOOKS_ENV, raising=False)
    return state


@pytest.fixture
def runs(monkeypatch):  # noqa: ANN001, ANN201
    """The engine's run call, recorded; the playbooks come from the real store."""
    seen: list[dict[str, Any]] = []

    class _Engine:
        async def run(self, playbook, context, *, dry_run=False):  # noqa: ANN001, ANN202
            seen.append({"id": playbook.id, "dry_run": dry_run, "context": context})

            class _Run:
                run_id = "r1"
                status = "completed"
                step_results: list = []

            return _Run()

    monkeypatch.setattr(engine, "PlaybookEngine", _Engine)
    real = PlaybookStore.default()
    real.seed_defaults()
    monkeypatch.setattr(store.PlaybookStore, "default", staticmethod(lambda: real))
    return seen


def _ours(seen: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [s for s in seen if s["id"] == PLAYBOOK]


@pytest.mark.asyncio
class TestThePolicyDecides:
    async def test_the_real_store_matches_it_on_an_agentic_alert_and_not_on_another(self) -> None:
        real = PlaybookStore.default()
        real.seed_defaults()
        context = alert_trigger.alert_context(_State(WEB_SHELL))
        assert context["rule_id"] == "agentic-web-shell-chain"
        matched: list[Any] = list(real.find_matching(alert_trigger.TRIGGER_EVENT, context, tenant_id=TENANT))
        assert PLAYBOOK in {pb.id for pb in matched}
        plain = alert_trigger.alert_context(_State({**WEB_SHELL, "tags": ["web"]}))
        unmatched: list[Any] = list(real.find_matching(alert_trigger.TRIGGER_EVENT, plain, tenant_id=TENANT))
        assert PLAYBOOK not in {pb.id for pb in unmatched}

    async def test_off_withholds_it_and_says_why(self, api, runs) -> None:  # noqa: ANN001
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        assert _ours(runs) == []
        withheld = [w for w in outcome.withheld if w["playbook_id"] == PLAYBOOK]
        assert withheld and "off for this tenant" in withheld[0]["reason"]
        assert outcome.as_dict()["withheld"] == outcome.withheld

        request = api["requests"][0]
        assert request.url.path == "/api/v1/agentic/containment/decide"
        assert request.headers["authorization"] == "Bearer svc-token"
        assert request.headers[alert_trigger.TENANT_HEADER] == TENANT
        assert json.loads(request.content) == {"rule_id": "agentic-web-shell-chain", "src_ip": "192.0.2.10", "hostname": "web-01"}

    async def test_the_deployment_live_list_does_not_turn_it_on(self, api, runs, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv(alert_trigger.LIVE_PLAYBOOKS_ENV, f"{TENANT}:{PLAYBOOK}")
        await alert_trigger.run_for_alert(_State(WEB_SHELL))
        assert _ours(runs) == []

    async def test_preview_is_a_dry_run_carrying_the_decision(self, api, runs) -> None:  # noqa: ANN001
        api["answer"] = _decision("preview", ["isolate_host"])
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        (run,) = _ours(runs)
        assert run["dry_run"] is True
        assert run["context"]["containment"]["actions"] == ["isolate_host"]
        record = next(r for r in outcome.previewed if r["playbook_id"] == PLAYBOOK)
        assert "set this containment scenario to preview" in record["reason"]

    async def test_live_acts_with_no_deployment_live_list(self, api, runs) -> None:  # noqa: ANN001
        api["answer"] = _decision("live", ["isolate_host", "block_ip"])
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        (run,) = _ours(runs)
        assert run["dry_run"] is False
        assert next(r for r in outcome.executed if r["playbook_id"] == PLAYBOOK)["containment"]["mode"] == "live"

    async def test_an_authorised_test_withholds_it(self, api, runs) -> None:  # noqa: ANN001
        api["answer"] = {
            **_decision("off", []),
            "authorised_test": {"id": "t1", "name": "Q1 purple team", "tester": "red", "ends_at": "2027-01-01T00:00:00+00:00"},
            "reason": "inside authorised test 'Q1 purple team' run by red; not contained",
        }
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        assert _ours(runs) == []
        withheld = next(w for w in outcome.withheld if w["playbook_id"] == PLAYBOOK)
        assert withheld["containment"]["authorised_test"]["name"] == "Q1 purple team"

    @pytest.mark.parametrize("failure", ["down", 500, "garbage"])
    async def test_an_unreadable_policy_contains_nothing(self, api, runs, failure) -> None:  # noqa: ANN001
        if failure == "garbage":
            api["answer"] = {"mode": "maximum"}
        else:
            api["status"] = failure
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        assert _ours(runs) == []
        assert "nothing was contained" in next(w for w in outcome.withheld if w["playbook_id"] == PLAYBOOK)["reason"]

    async def test_the_alert_says_containment_was_held_back_and_why(self, api, runs) -> None:  # noqa: ANN001
        outcome = await alert_trigger.run_for_alert(_State(WEB_SHELL))
        findings = alert_trigger.outcome_findings(outcome)
        assert f"Containment not run ({PLAYBOOK}): web_shell_chain is off for this tenant" in findings
        assert any(f.startswith("Playbooks matched:") and PLAYBOOK in f for f in findings)

    async def test_the_fused_alert_worker_writes_those_findings(self) -> None:
        import pathlib

        source = (pathlib.Path(alert_trigger.__file__).parents[1] / "workers" / "fused_alert_consumer.py").read_text()
        assert "alert_trigger.outcome_findings(playbook_outcome)" in source

    async def test_one_decision_per_alert(self, api, runs) -> None:  # noqa: ANN001
        api["answer"] = _decision("preview", ["block_ip"])
        await alert_trigger.run_for_alert(_State(WEB_SHELL))
        assert len(api["requests"]) == 1


def _shipped():  # noqa: ANN202
    real = PlaybookStore.default()
    real.seed_defaults()
    return next(pb for pb in real.list(tenant_id=TENANT) if pb.id == PLAYBOOK)


@pytest.mark.asyncio
class TestTheShippedSteps:
    @pytest.mark.parametrize(
        ("actions", "expected"),
        [
            (["isolate_host"], {"isolate_host"}),
            (["revoke_session", "disable_user"], {"revoke_sessions", "disable_identity"}),
            (["block_ip"], {"block_source"}),
        ],
    )
    async def test_it_takes_exactly_the_actions_the_decision_names(self, actions, expected) -> None:  # noqa: ANN001
        context = {
            **alert_trigger.alert_context(_State({**WEB_SHELL, "username": "deploy-bot"})),
            "containment": _decision("preview", actions, approval=False),
        }
        run = await PlaybookEngine().run(_shipped(), context, dry_run=True)
        ran = {r["step_id"] for r in run.step_results if r["status"] == StepStatus.SUCCESS}
        assert ran == expected
        by_step = {r["step_id"]: r for r in run.step_results}
        for step_id in ran:
            assert by_step[step_id]["result"]["dry_run"] is True
            assert by_step[step_id]["result"]["executed"] is False

    async def test_with_no_decision_it_does_nothing(self) -> None:
        context = alert_trigger.alert_context(_State(WEB_SHELL))
        run = await PlaybookEngine().run(_shipped(), context, dry_run=True)
        assert {r["status"] for r in run.step_results} == {StepStatus.SKIPPED}


class TestApprovalTiming:
    def _step(self, **params: Any) -> PlaybookStep:
        return PlaybookStep(id="a", name="Approve", type=StepType.APPROVAL, params=params)

    def test_the_deadline_and_escalation_come_from_the_policy(self) -> None:
        step = next(s for s in _shipped().steps if s.type == StepType.APPROVAL)
        context = {"containment": _decision("live", ["isolate_host"])}
        assert engine._approval_ttl(step, context) == 0.25
        at = engine._approval_escalate_at(step, context)
        assert at is not None
        assert timedelta(minutes=4, seconds=50) < at - datetime.now(UTC) <= timedelta(minutes=5)

    def test_no_escalation_without_a_value_or_past_the_deadline(self) -> None:
        context = {"containment": {"approval": {"expires_hours": 0.25, "escalate_after_minutes": None}}}
        step = self._step(
            expires_in_hours="{{containment.approval.expires_hours}}",
            escalate_after_minutes="{{containment.approval.escalate_after_minutes}}",
        )
        assert engine._approval_escalate_at(step, context) is None
        assert engine._approval_escalate_at(self._step(expires_in_hours=0.25, escalate_after_minutes=15), {}) is None
        assert engine._approval_escalate_at(self._step(expires_in_hours=0.25, escalate_after_minutes=-3), {}) is None

    def test_a_static_deadline_still_reads(self) -> None:
        assert engine._approval_ttl(self._step(expires_in_hours=2)) == 2.0
        assert engine._approval_ttl(self._step(expires_in_hours="{{nothing.here}}"), {}) is None


@pytest.mark.asyncio
class TestALiveRunIsRecorded:
    """A live containment run reports what it did, once it has ended."""

    @pytest.fixture
    def api_calls(self, monkeypatch):  # noqa: ANN001, ANN201
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            if request.url.path == "/api/v1/playbook-steps/dispatch":
                body = json.loads(request.content)
                report = {
                    "capability": body["capability"],
                    "status": "executed",
                    "executed": True,
                    "summary": "done",
                    "vendor_id": "cloudflare",
                }
                if body["capability"] == "block_ip":
                    report["rollback_data"] = {"ip": "192.0.2.10", "zone_id": "z1", "rule_id": "r1", "vendor": "cloudflare"}
                return httpx.Response(200, json=report)
            if request.url.path == "/api/v1/playbook-steps/containment-records":
                return httpx.Response(201, json={"id": "rec-1"})
            return httpx.Response(200, json={})

        def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = httpx.MockTransport(handler)
            return _RealClient(*args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", _client)
        monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "engine-secret")
        monkeypatch.setenv("AISOC_PLAYBOOK_ACTIONS_EXECUTE", "1")
        monkeypatch.setenv("AISOC_API_URL", "http://api.test")
        from app.playbook import action_bridge

        monkeypatch.setattr(action_bridge, "_API_URL", "http://api.test")
        return calls

    def _context(self, decision: dict[str, Any]) -> dict[str, Any]:
        state = _State(WEB_SHELL)
        state.incident_id = "6f1c2a4e-7b3d-4c58-9a10-2b7e8d9c0f11"
        return {**alert_trigger.alert_context(state), "containment": decision}

    def _records(self, calls: list[httpx.Request]) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in calls if r.url.path == "/api/v1/playbook-steps/containment-records"]

    async def test_the_actions_it_took_are_recorded_against_the_alert(self, api_calls) -> None:  # noqa: ANN001
        run = await PlaybookEngine().run(_shipped(), self._context(_decision("live", ["isolate_host", "block_ip"], approval=False)))
        assert run.status.value == "completed"
        (record,) = self._records(api_calls)
        assert record["alert_id"] == "6f1c2a4e-7b3d-4c58-9a10-2b7e8d9c0f11"
        assert record["tenant_id"] == TENANT and record["scenario"] == "web_shell_chain"
        assert record["run_id"] == run.run_id and record["status"] == "completed"
        assert sorted(a["capability"] for a in record["actions"]) == ["block_ip", "isolate_host"]
        assert all(a["executed"] for a in record["actions"])
        block = next(a for a in record["actions"] if a["capability"] == "block_ip")
        assert block["vendor_id"] == "cloudflare"
        assert block["rollback_data"] == {"ip": "192.0.2.10", "zone_id": "z1", "rule_id": "r1", "vendor": "cloudflare"}
        assert "rollback_data" not in next(a for a in record["actions"] if a["capability"] == "isolate_host")
        assert record["finished_at"] == run.finished_at
        assert next(r for r in api_calls if r.url.path.endswith("/containment-records")).headers["x-aisoc-service-token"] == "engine-secret"

    async def test_a_preview_or_a_paused_run_is_not_recorded(self, api_calls, monkeypatch) -> None:  # noqa: ANN001
        await PlaybookEngine().run(_shipped(), self._context(_decision("preview", ["isolate_host"], approval=False)), dry_run=True)
        assert self._records(api_calls) == []

        async def _no_pause(*args: Any, **kwargs: Any) -> Any:
            class _Pause:
                id = "p1"
                approval_id = "a1"
                expires_at = datetime.now(UTC) + timedelta(minutes=15)

            return _Pause()

        monkeypatch.setattr(engine, "_suspend_for_approval", _no_pause)
        run = await PlaybookEngine().run(_shipped(), self._context(_decision("live", ["isolate_host"])))
        assert run.status.value == "paused"
        assert self._records(api_calls) == []

    async def test_a_run_with_no_alert_id_is_not_recorded(self, api_calls) -> None:  # noqa: ANN001
        context = {**self._context(_decision("live", ["isolate_host"], approval=False)), "alert_id": "a-1"}
        await PlaybookEngine().run(_shipped(), context)
        assert self._records(api_calls) == []
