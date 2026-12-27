"""A reply cut by the token cap must not be cached and replayed."""

from __future__ import annotations

import uuid

from app.llm import contract
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage


class _FakeLLM:
    model = "aisoc-investigation"

    def __init__(self) -> None:
        self.calls = 0

    async def ainvoke(self, _messages, **_kw):
        self.calls += 1
        return AIMessage(content='{"verdict": "true_positive", "rationale": "cut', response_metadata={"finish_reason": "length"})


async def test_a_length_truncated_reply_is_not_served_from_cache():
    llm = _FakeLLM()
    msgs = [SystemMessage(content="cloud.system"), HumanMessage(content=f"alert {uuid.uuid4()}")]
    await contract.safe_ainvoke(llm, msgs)
    await contract.safe_ainvoke(llm, msgs)
    assert llm.calls == 2
