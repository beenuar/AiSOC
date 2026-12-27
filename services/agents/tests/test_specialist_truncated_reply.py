"""A specialist reply cut by the token cap must not lose its verdict.

Seen with completion_tokens == max_tokens (768), the reply cut inside "rationale":
"Unterminated string starting at: line N column 16".
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import uuid4

import pytest
from app.agents import cloud_agent, identity_agent, insider_threat_agent, phishing_agent
from app.models.state import InvestigationState

_HEAD = '{\n  "verdict": "true_positive",\n  "confidence": 0.8,\n  '
_CUT = {
    cloud_agent: (
        "```json\n"
        + _HEAD
        + '"cloud_indicators": ["public bucket"],\n  "risk_category": "storage_exposure",\n  "cloud_provider": "aws",\n'
        + '  "rationale": "Policy {\\"Principal\\": \\"*\\"} exposes'
    ),
    phishing_agent: _HEAD + '"phishing_indicators": ["lookalike"],\n  "rationale": "The sender domain',
    identity_agent: _HEAD + '"identity_indicators": ["mfa fatigue"],\n  "attack_type": "mfa_bypass",\n  "rationale": "Twelve pushes',
    insider_threat_agent: _HEAD + '"threat_indicators": ["bulk download"],\n  "rationale": "The user copied',
}
_RUN = {
    cloud_agent: "run_cloud",
    phishing_agent: "run_phishing",
    identity_agent: "run_identity",
    insider_threat_agent: "run_insider_threat",
}


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_parser_keeps_the_verdict_of_a_reply_cut_in_the_rationale(mod):
    result = mod._parse_response(_CUT[mod])
    assert (result["verdict"], result["confidence"]) == ("true_positive", 0.8)


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_parser_still_refuses_a_reply_cut_before_the_verdict(mod):
    with pytest.raises(ValueError):
        mod._parse_response('{\n  "verd')


_COMPLETE = '{"verdict": "benign", "confidence": 0.9, "rationale": "x"}'


@pytest.mark.parametrize("prose", ["See [1]: ", "[1] is the source. ", "Indicators [a, b] follow:\n```json\n"])
@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_parser_still_reads_a_complete_reply_after_prose_with_brackets(mod, prose):
    result = mod._parse_response(prose + _COMPLETE)
    assert (result["verdict"], result["confidence"], result["rationale"]) == ("benign", 0.9, "x")


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_parser_still_refuses_an_array_of_verdicts(mod):
    with pytest.raises(ValueError):
        mod._parse_response(f"[{_COMPLETE}, {_COMPLETE}]")


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_a_repaired_reply_says_so_without_guessing_why(mod):
    assert mod._parse_response(_CUT[mod])["rationale"].endswith(" [reply was cut off and repaired]")


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
async def test_agent_records_the_specialist_verdict_from_a_cut_reply(mod, monkeypatch):
    class _Resp:
        content = _CUT[mod]

    async def _fake(_llm: Any, _msgs: list[Any]) -> _Resp:
        return _Resp()

    monkeypatch.setattr(mod, "safe_ainvoke", _fake)
    monkeypatch.setattr(mod, "make_chat_model", lambda *a, **k: object())
    state = InvestigationState(incident_id=uuid4(), tenant_id=uuid4(), alert_summary="x", raw_alert={"id": "a"})
    state.verdict, state.confidence = "needs_review", 0.4
    out = await getattr(mod, _RUN[mod])(state)
    assert (out.verdict, out.confidence) == ("true_positive", 0.8)


@pytest.mark.parametrize("mod", list(_CUT), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_specialist_cap_leaves_room_for_the_answer(mod, monkeypatch):
    seen: dict[str, Any] = {}
    monkeypatch.setattr(mod, "make_chat_model", lambda *a, **k: seen.update(k) or object())

    async def _boom(*_a, **_k):
        raise RuntimeError("stop")

    monkeypatch.setattr(mod, "safe_ainvoke", _boom)
    asyncio.run(getattr(mod, _RUN[mod])(InvestigationState(incident_id=uuid4(), tenant_id=uuid4(), alert_summary="x", raw_alert={})))
    assert seen["max_tokens"] >= 2048 and seen.get("json_output") is True
