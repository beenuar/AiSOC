"""Exactly-once and exact-sum accounting for investigation cost telemetry.

Everything here is synthetic and offline by construction:

* the gateway is an in-process fake that returns fixed usage and fixed cost
  headers, so no socket is opened (an autouse fixture refuses ``connect``);
* the table is an in-memory SQLite database that executes the module's own
  upsert and DDL strings, after translating ``$n`` placeholders;
* prices are synthetic list prices used only to state expected costs.

Each scenario writes the booked result and the expected result to
``AISOC_SYNTH_RESULTS`` (when set) so the same file can be run against the
deployed revision and the candidate, and the two compared row by row.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from app.core import cost_telemetry
from app.core.cost_telemetry import CostTracker
from app.investigator.forensic_agent import _llm_forensic
from app.investigator.state import InvestigatorState
from app.llm import contract
from langchain_core.messages import AIMessage, HumanMessage

# ---------------------------------------------------------------------------
# Synthetic prices, USD per token. Haiku-class rates are the ones used for the
# investigation rows under analysis; the Sonnet-class rate is 20x, which is the
# exact ratio between the two list prices.
# ---------------------------------------------------------------------------
HAIKU_IN = 0.11 / 1_000_000
HAIKU_OUT = 0.55 / 1_000_000
SONNET_MULT = 20
CACHE_READ_MULT = 0.1
CACHE_WRITE_MULT = 1.25

HAIKU_MODEL = "bedrock/anthropic.claude-haiku-synthetic"
SONNET_MODEL = "bedrock/anthropic.claude-sonnet-synthetic"


def haiku_cost(prompt: int, completion: int) -> float:
    return prompt * HAIKU_IN + completion * HAIKU_OUT


def sonnet_cost(prompt: int, completion: int) -> float:
    return SONNET_MULT * haiku_cost(prompt, completion)


RESULTS: dict[str, dict[str, Any]] = {}


@pytest.fixture(scope="session", autouse=True)
def _write_results_file():
    yield
    path = os.environ.get("AISOC_SYNTH_RESULTS")
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(RESULTS, handle, indent=2, sort_keys=True)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("synthetic cost tests must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# ---------------------------------------------------------------------------
# Fake gateway
# ---------------------------------------------------------------------------


def gateway_reply(
    content: str = '{"summary": "Synthetic accounting fixture."}',
    *,
    prompt: int,
    completion: int,
    served: str | None,
    cost_usd: float | None,
    cost_headers: tuple[str, ...] = ("x-litellm-response-cost",),
    cache_read: int | None = None,
    cache_write: int | None = None,
    cache_read_cost: float | None = None,
    cache_write_cost: float | None = None,
) -> AIMessage:
    """One completion as the LiteLLM gateway would hand it to LangChain.

    ``prompt`` is the gateway's ``prompt_tokens``: by the convention checked in
    LiteLLM's Anthropic and Bedrock usage code, it already includes cache reads
    and cache writes. ``cost_usd`` is the total the gateway put in the header.
    """
    headers: dict[str, str] = {"x-litellm-call-id": uuid.uuid4().hex}
    if served is not None:
        headers["x-litellm-model-name"] = served
    if cost_usd is not None:
        for name in cost_headers:
            headers[name] = repr(cost_usd)
    if cache_read_cost is not None:
        headers["x-litellm-response-cost-cache-read"] = repr(cache_read_cost)
    if cache_write_cost is not None:
        headers["x-litellm-response-cost-cache-creation"] = repr(cache_write_cost)
    details: dict[str, Any] = {}
    if cache_read is not None:
        details["cached_tokens"] = cache_read
    if cache_write is not None:
        details["cache_creation_tokens"] = cache_write
    token_usage: dict[str, Any] = {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }
    if details:
        token_usage["prompt_tokens_details"] = details
    return AIMessage(
        content=content,
        response_metadata={"headers": headers, "token_usage": token_usage, "finish_reason": "stop", "model_name": served},
        usage_metadata={"input_tokens": prompt, "output_tokens": completion, "total_tokens": prompt + completion},
    )


class FakeChatModel:
    """Stands in for a ChatOpenAI client. Each step is a reply, an error, or ``"hang"``."""

    def __init__(self, model: str, script: list[Any]) -> None:
        self.model = model
        self.kwargs: dict[str, Any] = {}
        self.aisoc_pseudonymize = False
        self._script = list(script)
        self.delivered: list[AIMessage] = []

    async def ainvoke(self, messages: Any, **_kwargs: Any) -> AIMessage:
        step = self._script.pop(0)
        if isinstance(step, BaseException):
            raise step
        if step == "hang":
            await asyncio.Event().wait()
        self.delivered.append(step)
        return step


# ---------------------------------------------------------------------------
# In-memory aisoc_run_costs, driven by the module's own SQL
# ---------------------------------------------------------------------------

_ADD_COLUMN = re.compile(r"ADD COLUMN IF NOT EXISTS (\w+) ([^,;]+)")


class _Tx:
    def __init__(self, db: SyntheticRunCosts) -> None:
        self._db = db

    async def __aenter__(self) -> _Tx:
        self._db.conn.execute("BEGIN")
        return self

    async def __aexit__(self, exc_type: Any, *_: Any) -> bool:
        self._db.conn.execute("COMMIT" if exc_type is None else "ROLLBACK")
        return False


class _Conn:
    def __init__(self, db: SyntheticRunCosts) -> None:
        self._db = db

    def transaction(self) -> _Tx:
        return _Tx(self._db)

    async def execute(self, sql: str, *args: Any) -> None:
        self._db.statements.append(sql)
        if self._db.gate is not None:
            self._db.in_write = True
            await self._db.gate.wait()
            self._db.in_write = False
        if self._db.fail_hook is not None:
            self._db.fail_hook(sql, args)
        self._db.conn.execute(re.sub(r"\$(\d+)", r"?\1", sql), args)


class _Acquire:
    def __init__(self, db: SyntheticRunCosts) -> None:
        self._db = db

    async def __aenter__(self) -> _Conn:
        return _Conn(self._db)

    async def __aexit__(self, *_: Any) -> bool:
        # Handing the connection back to the pool happens here, after the
        # transaction has already committed. A real pool can raise from this point.
        if self._db.release_hook is not None:
            self._db.release_hook()
        return False


class _Pool:
    def __init__(self, db: SyntheticRunCosts) -> None:
        self._db = db

    def acquire(self) -> _Acquire:
        return _Acquire(self._db)


class SyntheticRunCosts:
    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.create_function("now", 0, lambda: "2026-12-15T00:00:00+00:00")
        self.statements: list[str] = []
        self.fail_hook: Any = None
        self.release_hook: Any = None
        self.gate: asyncio.Event | None = None
        self.in_write = False
        self._create_schema()

    def _create_schema(self) -> None:
        # SQLite rejects a function call in DEFAULT; CURRENT_TIMESTAMP is the same
        # "insert time" default for the purpose of these tests.
        self.conn.executescript(cost_telemetry._RUN_COSTS_DDL.replace("DEFAULT now()", "DEFAULT CURRENT_TIMESTAMP"))
        for name in ("_RUN_COSTS_PROVENANCE_DDL", "_RUN_COSTS_CACHE_DDL", "_RUN_COSTS_MIXED_DDL"):
            ddl = getattr(cost_telemetry, name, None)
            if ddl is None:
                continue
            for column, column_type in _ADD_COLUMN.findall(ddl):
                self.conn.execute(f"ALTER TABLE aisoc_run_costs ADD COLUMN {column} {column_type.strip()}")

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        pool = _Pool(self)

        async def get_pool() -> _Pool:
            return pool

        monkeypatch.setattr(cost_telemetry, "_get_pool", get_pool)
        monkeypatch.setattr(cost_telemetry, "_CACHE_COLUMNS_AVAILABLE", True, raising=False)
        monkeypatch.setattr(cost_telemetry, "_MIXED_COLUMN_AVAILABLE", True, raising=False)

    def rows(self, run_id: str) -> list[dict[str, Any]]:
        cursor = self.conn.execute("SELECT * FROM aisoc_run_costs WHERE run_id = ?", (run_id,))
        names = [item[0] for item in cursor.description]
        return [dict(zip(names, record, strict=True)) for record in cursor.fetchall()]


@dataclass
class Totals:
    calls: int = 0
    prompt: int = 0
    completion: int = 0
    usd: float = 0.0
    measured_calls: int = 0


def booked_totals(db: SyntheticRunCosts, run_id: str) -> Totals:
    totals = Totals()
    for row in db.rows(run_id):
        totals.calls += row["call_count"]
        totals.prompt += row["total_prompt_tokens"]
        totals.completion += row["total_completion_tokens"]
        totals.usd += row["measured_cost_usd"] or 0.0
        totals.measured_calls += row["measured_call_count"] or 0
    return totals


def expected_totals(delivered: list[AIMessage]) -> Totals:
    expected = Totals()
    for message in delivered:
        usage = message.response_metadata["token_usage"]
        expected.calls += 1
        expected.prompt += usage["prompt_tokens"]
        expected.completion += usage["completion_tokens"]
        headers = message.response_metadata["headers"]
        if "x-litellm-response-cost" in headers:
            expected.usd += float(headers["x-litellm-response-cost"])
            expected.measured_calls += 1
    return expected


def record_result(name: str, expected: Totals, booked: Totals, **extra: Any) -> None:
    def ratio(numerator: float, denominator: float) -> float | None:
        return round(numerator / denominator, 4) if denominator else None

    RESULTS[name] = {
        "expected_calls": expected.calls,
        "booked_calls": booked.calls,
        "expected_prompt_tokens": expected.prompt,
        "booked_prompt_tokens": booked.prompt,
        "expected_completion_tokens": expected.completion,
        "booked_completion_tokens": booked.completion,
        "expected_usd": round(expected.usd, 10),
        "booked_usd": round(booked.usd, 10),
        "call_ratio": ratio(booked.calls, expected.calls),
        "token_ratio": ratio(booked.prompt + booked.completion, expected.prompt + expected.completion),
        "usd_ratio": ratio(booked.usd, expected.usd),
        **extra,
    }


def assert_booked_as_delivered(name: str, db: SyntheticRunCosts, run_id: str, llm: FakeChatModel) -> None:
    expected = expected_totals(llm.delivered)
    booked = booked_totals(db, run_id)
    record_result(name, expected, booked)
    assert booked.calls == expected.calls, f"{name}: calls booked {booked.calls}, delivered {expected.calls}"
    assert booked.prompt == expected.prompt
    assert booked.completion == expected.completion
    assert booked.usd == pytest.approx(expected.usd, rel=1e-9)


async def call(llm: FakeChatModel) -> AIMessage:
    """One model call through the production wrapper, bound to whichever tracker is active."""
    return await contract.safe_ainvoke(llm, [HumanMessage(content="synthetic prompt")], cache_response=False)


@pytest.fixture
def db(monkeypatch: pytest.MonkeyPatch) -> SyntheticRunCosts:
    store = SyntheticRunCosts()
    store.install(monkeypatch)
    return store


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


async def test_single_call_is_booked_once(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel("aisoc-triage", [gateway_reply(prompt=1000, completion=200, served=HAIKU_MODEL, cost_usd=haiku_cost(1000, 200))])
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    assert_booked_as_delivered("single_call", db, run_id, llm)


async def test_multi_call_run_is_booked_once_per_response(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    sizes = [(1200, 40), (3000, 500), (800, 15), (5000, 900)]
    llm = FakeChatModel(
        "aisoc-investigation",
        [gateway_reply(prompt=p, completion=c, served=HAIKU_MODEL, cost_usd=haiku_cost(p, c)) for p, c in sizes],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        for _ in sizes:
            await call(llm)
    assert_booked_as_delivered("multi_call", db, run_id, llm)


async def test_duplicate_record_site_books_the_completion_once(db: SyntheticRunCosts, monkeypatch: pytest.MonkeyPatch) -> None:
    """The forensic stage calls the shared wrapper and then describes the same response."""
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-investigation",
        [gateway_reply(prompt=1200, completion=30, served=HAIKU_MODEL, cost_usd=haiku_cost(1200, 30))],
    )
    import app.investigator.forensic_agent as forensic_agent

    monkeypatch.setattr(forensic_agent, "make_chat_model", lambda *_a, **_k: llm)
    state = InvestigatorState(case_id="synthetic-duplicate", alert_summary="Synthetic duplicate-site check.")
    async with CostTracker(run_id=run_id, tenant_id="synthetic") as tracker:
        result = await _llm_forensic(state)
    assert result.get("summary") == "Synthetic accounting fixture."
    assert len(llm.delivered) == 1
    assert_booked_as_delivered("duplicate_record_site", db, run_id, llm)
    assert tracker.calls_made == 1


async def test_retry_books_only_the_response_that_arrived(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-triage",
        [
            TimeoutError("synthetic attempt 1 timed out"),
            gateway_reply(prompt=900, completion=80, served=HAIKU_MODEL, cost_usd=haiku_cost(900, 80)),
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        with pytest.raises(TimeoutError):
            await call(llm)
        await call(llm)
    assert_booked_as_delivered("retry", db, run_id, llm)


async def test_reentry_under_one_run_id_is_additive(db: SyntheticRunCosts) -> None:
    """Escalation re-enters the same run_id in a new tracker. Each execution flushes once."""
    run_id = str(uuid.uuid4())
    first = FakeChatModel(
        "aisoc-investigation",
        [gateway_reply(prompt=1500, completion=120, served=HAIKU_MODEL, cost_usd=haiku_cost(1500, 120)) for _ in range(2)],
    )
    second = FakeChatModel(
        "aisoc-investigation",
        [gateway_reply(prompt=1600, completion=90, served=HAIKU_MODEL, cost_usd=haiku_cost(1600, 90))],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(first)
        await call(first)
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(second)
    expected = expected_totals(first.delivered + second.delivered)
    booked = booked_totals(db, run_id)
    record_result("reentry_same_run_id", expected, booked)
    assert booked.calls == expected.calls == 3
    assert booked.prompt == expected.prompt
    assert booked.usd == pytest.approx(expected.usd, rel=1e-9)


async def test_flush_twice_adds_each_record_once(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-triage",
        [gateway_reply(prompt=700, completion=60, served=HAIKU_MODEL, cost_usd=haiku_cost(700, 60)) for _ in range(2)],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic") as tracker:
        await call(llm)
        await call(llm)
        await tracker.flush()
    assert_booked_as_delivered("flush_twice", db, run_id, llm)


async def test_partial_flush_failure_then_retry_adds_each_group_once(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    triage = FakeChatModel("aisoc-triage", [gateway_reply(prompt=600, completion=50, served=HAIKU_MODEL, cost_usd=haiku_cost(600, 50))])
    investigation = FakeChatModel(
        "aisoc-investigation",
        [gateway_reply(prompt=2000, completion=300, served=HAIKU_MODEL, cost_usd=haiku_cost(2000, 300))],
    )
    failures = {"left": 1}

    def fail_second_group_once(sql: str, args: tuple[Any, ...]) -> None:
        if "INSERT INTO aisoc_run_costs" in sql and args[2] == "aisoc-investigation" and failures["left"]:
            failures["left"] -= 1
            raise sqlite3.OperationalError("synthetic transient write failure")

    db.fail_hook = fail_second_group_once
    async with CostTracker(run_id=run_id, tenant_id="synthetic") as tracker:
        await call(triage)
        await call(investigation)
        await tracker.flush()  # first group commits, second fails
        await tracker.flush()  # retry must send only what has not committed
    delivered = triage.delivered + investigation.delivered
    expected = expected_totals(delivered)
    booked = booked_totals(db, run_id)
    record_result("partial_flush_retry", expected, booked)
    assert booked.calls == expected.calls == 2
    assert booked.prompt == expected.prompt
    assert booked.usd == pytest.approx(expected.usd, rel=1e-9)


async def test_connection_release_error_after_commit_does_not_rebook(db: SyntheticRunCosts) -> None:
    """The database already holds the group when giving the connection back fails.

    That is a different case from a commit nobody acknowledged: here the commit
    returned, so the records must be marked before the release can raise.
    """
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-triage",
        [gateway_reply(prompt=900, completion=80, served=HAIKU_MODEL, cost_usd=haiku_cost(900, 80)) for _ in range(2)],
    )
    failures = {"left": 1}

    def fail_release_once() -> None:
        if failures["left"]:
            failures["left"] -= 1
            raise ConnectionError("synthetic error while returning the connection to the pool")

    db.release_hook = fail_release_once
    async with CostTracker(run_id=run_id, tenant_id="synthetic") as tracker:
        await call(llm)
        await call(llm)
        await tracker.flush()  # commits, then the release raises
        assert failures["left"] == 0, "the synthetic release error never fired"
        await tracker.flush()  # must find nothing left to send
    assert_booked_as_delivered("release_error_after_commit", db, run_id, llm)


async def test_cancel_during_flush_still_books_the_returned_response_once(db: SyntheticRunCosts) -> None:
    """Mirrors production: the run body finishes, then ``__aexit__`` flushes, and the task is cancelled mid-write.

    No second flush is issued by the test. Whatever the first flush committed is
    all that can be booked, so a cancelled flush must not lose the response.
    """
    run_id = str(uuid.uuid4())
    llm = FakeChatModel("aisoc-triage", [gateway_reply(prompt=850, completion=70, served=HAIKU_MODEL, cost_usd=haiku_cost(850, 70))])
    db.gate = asyncio.Event()

    async def run_body() -> None:
        async with CostTracker(run_id=run_id, tenant_id="synthetic"):
            await call(llm)

    task = asyncio.ensure_future(run_body())
    for _ in range(500):
        if db.in_write:
            break
        await asyncio.sleep(0)
    assert db.in_write, "the flush never reached the database"
    task.cancel()
    db.gate.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    for _ in range(50):
        await asyncio.sleep(0.001)
    assert_booked_as_delivered("cancel_during_flush", db, run_id, llm)


async def test_cancel_before_a_response_books_nothing(db: SyntheticRunCosts) -> None:
    """Undercount by design: a call cancelled in flight has no response to meter.

    The provider may still bill it. That spend is visible only in the gateway's
    own spend log, and this test pins that it is not invented here.
    """
    run_id = str(uuid.uuid4())
    llm = FakeChatModel("aisoc-triage", ["hang"])
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        task = asyncio.ensure_future(call(llm))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert_booked_as_delivered("cancel_before_response", db, run_id, llm)
    assert booked_totals(db, run_id).calls == 0


async def test_two_cost_headers_for_one_response_are_booked_once(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    cost = haiku_cost(1100, 45)
    llm = FakeChatModel(
        "aisoc-triage",
        [
            gateway_reply(
                prompt=1100,
                completion=45,
                served=HAIKU_MODEL,
                cost_usd=cost,
                cost_headers=("x-litellm-response-cost", "x-litellm-response-cost-original"),
            )
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    assert_booked_as_delivered("both_cost_headers", db, run_id, llm)


async def test_missing_cost_header_is_not_booked_as_a_measured_zero(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel("aisoc-triage", [gateway_reply(prompt=500, completion=20, served=HAIKU_MODEL, cost_usd=None)])
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    booked = booked_totals(db, run_id)
    record_result("missing_cost_header", expected_totals(llm.delivered), booked)
    assert booked.measured_calls == 0


# ---------------------------------------------------------------------------
# Mixed served models under one label
# ---------------------------------------------------------------------------


def _mixed_script() -> list[AIMessage]:
    # Two Sonnet-served calls out of five, all labelled as one alias. The
    # Haiku-equivalent share of spend is 2/5 = 0.4, so the mixed ratio is
    # 1 + 19 * 0.4 = 8.6. The gateway charged each call at the rate of the
    # model that served it.
    shapes = [
        (1000, 100, HAIKU_MODEL),
        (1000, 100, SONNET_MODEL),
        (1000, 100, HAIKU_MODEL),
        (1000, 100, SONNET_MODEL),
        (1000, 100, HAIKU_MODEL),
    ]
    replies = []
    for prompt, completion, served in shapes:
        price = sonnet_cost if served == SONNET_MODEL else haiku_cost
        replies.append(gateway_reply(prompt=prompt, completion=completion, served=served, cost_usd=price(prompt, completion)))
    return replies


async def test_mixed_served_models_in_one_row_are_ratio_1_plus_19f(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel("aisoc-investigation", _mixed_script())
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        for _ in range(5):
            await call(llm)
    expected = expected_totals(llm.delivered)
    booked = booked_totals(db, run_id)
    label_recompute = sum(
        haiku_cost(m.response_metadata["token_usage"]["prompt_tokens"], m.response_metadata["token_usage"]["completion_tokens"])
        for m in llm.delivered
    )
    label_ratio = booked.usd / label_recompute
    record_result(
        "mixed_served_models",
        expected,
        booked,
        label_recompute_ratio=round(label_ratio, 4),
        expected_one_plus_19f=round(1 + 19 * 0.4, 4),
        row_resolved_model=db.rows(run_id)[0]["resolved_model"],
    )
    # Spend is booked as the gateway reported it. The label is the only thing the
    # row gets wrong, and it must say so.
    assert booked.usd == pytest.approx(expected.usd, rel=1e-9)
    assert label_ratio == pytest.approx(1 + 19 * 0.4, rel=1e-6)
    assert db.rows(run_id)[0]["served_models_mixed"] == 1


async def test_label_change_across_flushes_marks_the_row_mixed(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    sonnet = FakeChatModel(
        "aisoc-investigation", [gateway_reply(prompt=1000, completion=100, served=SONNET_MODEL, cost_usd=sonnet_cost(1000, 100))]
    )
    haiku = FakeChatModel(
        "aisoc-investigation", [gateway_reply(prompt=1000, completion=100, served=HAIKU_MODEL, cost_usd=haiku_cost(1000, 100))]
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(sonnet)
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(haiku)
    row = db.rows(run_id)[0]
    assert row["resolved_model"] == HAIKU_MODEL  # last label wins, unchanged behaviour
    assert row["served_models_mixed"] == 1


async def test_single_model_row_is_not_marked_mixed(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-triage", [gateway_reply(prompt=500, completion=40, served=HAIKU_MODEL, cost_usd=haiku_cost(500, 40)) for _ in range(3)]
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        for _ in range(3):
            await call(llm)
    assert db.rows(run_id)[0]["served_models_mixed"] == 0


async def test_unattributed_call_in_a_single_model_row_leaves_the_flag_unknown(db: SyntheticRunCosts) -> None:
    """One unattributed call means a single served model is not proven, so the flag is NULL, not FALSE."""
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-triage",
        [
            gateway_reply(prompt=500, completion=40, served=HAIKU_MODEL, cost_usd=haiku_cost(500, 40)),
            gateway_reply(prompt=500, completion=40, served=None, cost_usd=haiku_cost(500, 40)),
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
        await call(llm)
    assert booked_totals(db, run_id).usd == pytest.approx(expected_totals(llm.delivered).usd, rel=1e-9)
    assert db.rows(run_id)[0]["served_models_mixed"] is None


async def test_historical_row_without_the_flag_stays_unknown(db: SyntheticRunCosts) -> None:
    """Rows written before the flag existed are NULL, not proven single-model."""
    run_id = str(uuid.uuid4())
    db.conn.execute(
        "INSERT INTO aisoc_run_costs (run_id, tenant_id, model, resolved_model) VALUES (?, 'synthetic', 'aisoc-triage', ?)",
        (run_id, HAIKU_MODEL),
    )
    llm = FakeChatModel("aisoc-triage", [gateway_reply(prompt=500, completion=40, served=HAIKU_MODEL, cost_usd=haiku_cost(500, 40))])
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    assert db.rows(run_id)[0]["served_models_mixed"] is None


# ---------------------------------------------------------------------------
# Cache partitions
# ---------------------------------------------------------------------------


async def test_cache_tokens_are_partitions_of_the_prompt_total(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    read, write, uncached, completion = 600, 200, 200, 100
    prompt = read + write + uncached
    cost = (uncached + read * CACHE_READ_MULT + write * CACHE_WRITE_MULT) * HAIKU_IN + completion * HAIKU_OUT
    llm = FakeChatModel(
        "aisoc-investigation",
        [
            gateway_reply(
                prompt=prompt,
                completion=completion,
                served=HAIKU_MODEL,
                cost_usd=cost,
                cache_read=read,
                cache_write=write,
                cache_read_cost=read * CACHE_READ_MULT * HAIKU_IN,
                cache_write_cost=write * CACHE_WRITE_MULT * HAIKU_IN,
            )
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    expected = expected_totals(llm.delivered)
    booked = booked_totals(db, run_id)
    row = db.rows(run_id)[0]
    full_price_recompute = haiku_cost(prompt, completion)
    record_result(
        "cache_partitions_inside_prompt",
        expected,
        booked,
        cache_read_tokens=row["total_cache_read_tokens"],
        cache_creation_tokens=row["total_cache_creation_tokens"],
        measured_over_full_input_recompute=round(booked.usd / full_price_recompute, 4),
    )
    assert booked.prompt == prompt, "cache partitions must not be added on top of prompt_tokens"
    assert row["total_cache_read_tokens"] == read
    assert row["total_cache_creation_tokens"] == write
    assert booked.usd == pytest.approx(expected.usd, rel=1e-9)


async def test_all_write_cache_bounds_the_premium_at_1_25x(db: SyntheticRunCosts) -> None:
    run_id = str(uuid.uuid4())
    prompt, completion = 1000, 100
    cost = prompt * CACHE_WRITE_MULT * HAIKU_IN + completion * HAIKU_OUT
    llm = FakeChatModel(
        "aisoc-investigation",
        [
            gateway_reply(
                prompt=prompt,
                completion=completion,
                served=HAIKU_MODEL,
                cost_usd=cost,
                cache_write=prompt,
                cache_write_cost=prompt * CACHE_WRITE_MULT * HAIKU_IN,
            )
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    booked = booked_totals(db, run_id)
    ratio = booked.usd / haiku_cost(prompt, completion)
    record_result("all_cache_write", expected_totals(llm.delivered), booked, measured_over_full_input_recompute=round(ratio, 4))
    assert ratio <= CACHE_WRITE_MULT + 1e-9


async def test_partition_larger_than_prompt_is_dropped_not_priced(db: SyntheticRunCosts) -> None:
    """If a gateway excluded cache from prompt_tokens, the partition cannot be honoured."""
    run_id = str(uuid.uuid4())
    llm = FakeChatModel(
        "aisoc-investigation",
        [
            gateway_reply(
                prompt=400,
                completion=100,
                served=HAIKU_MODEL,
                cost_usd=haiku_cost(400, 100) + 600 * CACHE_READ_MULT * HAIKU_IN,
                cache_read=600,
            )
        ],
    )
    async with CostTracker(run_id=run_id, tenant_id="synthetic"):
        await call(llm)
    booked = booked_totals(db, run_id)
    record_result(
        "partition_exceeds_prompt",
        expected_totals(llm.delivered),
        booked,
        booked_cache_read_tokens=db.rows(run_id)[0].get("total_cache_read_tokens"),
    )
    assert db.rows(run_id)[0].get("total_cache_read_tokens") in (0, None)
