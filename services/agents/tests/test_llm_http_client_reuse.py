"""Models built in one event loop share one HTTP client, and leave no socket behind.

What happened
-------------
`make_chat_model` builds a fresh `ChatOpenAI` for every call, and the pinned
`langchain-openai` builds a fresh async HTTP client for every `ChatOpenAI`
(it stopped sharing them, because an async client belongs to the loop that
opened its connections). Nothing closed those clients. Each LLM call left an
open socket and its asyncio transport for the garbage collector.

Collecting one of those transports closes its socket without removing it from
the loop's selector. The kernel then hands the same descriptor number to the
next connection, and when that connection asks for the same events the
selector believes it is already watching it and never registers it with
epoll. The connection waits for an event that cannot arrive, and with nothing
else scheduled the whole loop sits idle for good.

That is the hang behind the `Run agents unit tests` step on 24 and 25 Dec
2026: every stack dump showed the event loop idle in `select`, and the
recorded gateway holding one connection it had accepted but never received a
request on. `services/agents/tests/test_replay_runner.py` drives the triage
worker over a real socket, which is why it was the test that stopped; a
long-running worker making many calls is exposed to the same thing.

What is asserted
----------------
* Inside one running loop, every model from the factory shares one async
  HTTP client, so a call does not leave a client behind.
* A replay through the real worker over a real socket leaves no unclosed
  transport or socket for the collector, measured with `gc.collect()` while
  the loop is still running.
* Outside a running loop the factory supplies no client, so none is created
  bound to no loop.
"""

from __future__ import annotations

import gc
import warnings

import pytest
from app.llm.factory import make_chat_model
from app.replay.runner import ReplayRunner

from tests.replay_recording import (
    SplunkNotableNormalizer,
    historical_findings,
    load_recording,
    recorded_gateway,
)

_TENANT = "6f1b2a84-0c3e-4f5a-9d27-8c1a0b3e4f55"


def _unclosed(caught: list[warnings.WarningMessage]) -> list[str]:
    return [
        str(w.message)
        for w in caught
        if issubclass(w.category, ResourceWarning) and str(w.message).startswith(("unclosed transport", "unclosed <socket"))
    ]


@pytest.mark.asyncio
async def test_models_built_in_one_loop_share_one_async_http_client(monkeypatch: pytest.MonkeyPatch) -> None:
    recording = load_recording()
    with recorded_gateway(recording["responses"], monkeypatch):
        first = make_chat_model("triage")
        second = make_chat_model("triage")
    assert first.http_async_client is not None, "the factory left the model to build its own async client"
    assert first.http_async_client is second.http_async_client


def test_no_client_is_built_outside_a_running_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    recording = load_recording()
    with recorded_gateway(recording["responses"], monkeypatch):
        model = make_chat_model("triage")
    assert model.http_async_client is None


@pytest.mark.asyncio
async def test_a_replay_leaves_no_unclosed_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    recording = load_recording()
    findings = historical_findings(recording)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with recorded_gateway(recording["responses"], monkeypatch) as gateway:
            run = await ReplayRunner(normalizer=SplunkNotableNormalizer(), tenant_id=_TENANT).run(findings)
            gc.collect()
    assert gateway.served, "the replay never reached the gateway, so this measured nothing"
    assert len(gateway.served) == len(run.decisions)
    leaked = _unclosed(caught)
    assert not leaked, f"{len(leaked)} connection(s) left for the garbage collector: {leaked[:3]}"
