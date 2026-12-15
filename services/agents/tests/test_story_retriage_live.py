"""A story escalation re-triages its open members, end to end on a real ledger.

``app/workers/retriage.py`` decided whether and under what identity to triage
an alert again, and nothing called it: correlated evidence arriving never
revisited an alert already triaged. These tests drive the real consumer's
``triage()`` with a fused envelope whose attack-chain assignment carries an
escalation, against a migrated Postgres, and read the outcome back from the
ledger and the alert row.

Set ``AISOC_TEST_POSTGRES_DSN`` to a migrated test database; everything runs in
one transaction that is rolled back.
"""

from __future__ import annotations

import json
import os
import uuid
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import asyncpg
import pytest
from app.core.cost_governor import CostGovernor
from app.investigator import ledger
from app.models.state import AgentStatus
from app.replay.shadow import ShadowTriageWriter
from app.workers import fused_alert_consumer as worker_module

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]


class LedgerWriter(ShadowTriageWriter):
    """Writes through the real ledger function; everything else inert."""

    @property
    def uses_dedup_cache(self):
        return True

    async def persist_auto_triage(self, **values):
        await ledger.persist_auto_triage(**values)


def _no_llm():
    class _Cfg:
        allowed = False
        api_key = None
        base_url = None
        model = "none"

    async def _resolve(_tenant):  # noqa: ANN001
        return _Cfg()

    return _resolve


def _deterministic(verdict: str, confidence: float):
    async def _run(state):  # noqa: ANN001
        state.verdict = verdict
        state.confidence = confidence
        state.status = AgentStatus.RUNNING
        state.findings.append(f"stub verdict {verdict}")
        return state

    return _run


async def _fixture(conn: asyncpg.Connection, *, member_disposition: str, member_status: str = "triaged"):
    tenant, member, trigger_alert = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Retriage fixture',$2)", tenant, "retriage-" + tenant.hex)
    await conn.execute(
        "INSERT INTO alerts(id,tenant_id,title,severity,status,disposition,disposition_source,ai_score,is_synthetic,raw_event,"
        "affected_hosts,affected_users) VALUES($1,$2,'Rare process on host','low',$3,$4,'ai',0.55,true,'{}',$5::jsonb,$6::jsonb)",
        member,
        tenant,
        member_status,
        member_disposition,
        json.dumps(["HOST-7"]),
        json.dumps(["alice"]),
    )
    await conn.execute(
        "INSERT INTO alerts(id,tenant_id,title,severity,status,is_synthetic,raw_event) "
        "VALUES($1,$2,'Credential dumping on host','high','new',true,'{}')",
        trigger_alert,
        tenant,
    )
    message = {
        "id": str(trigger_alert),
        "alert_row_id": str(trigger_alert),
        "tenant_id": str(tenant),
        "alert": {"id": str(trigger_alert), "title": "Credential dumping on host", "severity": "high", "hostname": "HOST-7"},
        "enrichments": {
            "attack_chain": {
                "chain_id": "chain-1",
                "prior_alert_ids": [str(member)],
                "member_count": 3,
                "stage_span": 3,
                "story_severity": "critical",
                "escalation_reason": "three kill-chain stages on one host within the window",
            }
        },
    }
    return tenant, member, message


async def _run(monkeypatch, conn, message, *, verdict: str):
    class TestPool:
        @asynccontextmanager
        async def acquire(self):
            yield conn

    writer = LedgerWriter()
    worker = worker_module.FusedAlertTriageWorker(bootstrap_servers="unused", writer=writer)
    monkeypatch.setattr(worker, "_sink_for", AsyncMock(return_value=writer))
    monkeypatch.setattr(worker, "_write_back_to_source", AsyncMock(return_value=None))
    monkeypatch.setattr(worker, "_answer_triage_questions", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(ledger, "get_pool", AsyncMock(return_value=TestPool()))
    monkeypatch.setattr(worker_module, "get_governor", lambda: CostGovernor())
    monkeypatch.setattr(worker_module, "resolve_llm_config", _no_llm())
    monkeypatch.setattr(worker_module, "run_triage", _deterministic(verdict, 0.9))
    monkeypatch.setattr(worker_module, "_memory_suppression_enabled", lambda: False)
    monkeypatch.setattr(worker_module, "_memory_writeback_enabled", lambda: False)
    monkeypatch.setattr(worker_module, "_approvals_enabled", lambda: False)
    monkeypatch.setattr(worker_module, "_escalation_enabled", lambda: False)
    return await worker.triage(message)


async def _with_conn(body):
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    conn = await asyncpg.connect(dsn, timeout=5, command_timeout=20)
    try:
        transaction = conn.transaction()
        await transaction.start()
        try:
            await body(conn)
        finally:
            await transaction.rollback()
    finally:
        await conn.close()


async def test_story_escalation_retriages_an_open_member(monkeypatch):
    async def body(conn):
        tenant, member, message = await _fixture(conn, member_disposition="new")
        # The member's own first triage, through the same pipeline, so its
        # deterministic first-run id is already in the ledger. A re-triage
        # that reused it would collide and write nothing.
        first = {
            "id": str(member),
            "alert_row_id": str(member),
            "tenant_id": str(tenant),
            "alert": {"id": str(member), "title": "Rare process on host", "severity": "low", "hostname": "HOST-7"},
        }
        await _run(monkeypatch, conn, first, verdict="needs_review")
        result = await _run(monkeypatch, conn, message, verdict="true_positive")
        assert result is not None
        [outcome] = result["retriaged"]
        assert outcome["alert_id"] == str(member) and outcome["retriaged"] is True
        diff = outcome["verdict_diff"]
        assert diff["previous_verdict"] == "needs_review"
        assert diff["new_verdict"] == "true_positive"
        assert diff["changed"] is True and diff["generation"] == 1

        row = await conn.fetchrow("SELECT disposition, ai_score FROM alerts WHERE tenant_id=$1 AND id=$2", tenant, member)
        assert row["disposition"] == "true_positive"
        runs = await conn.fetch(
            "SELECT id, raw_alert FROM investigation_runs WHERE tenant_id=$1 AND raw_alert->>'id'=$2 AND raw_alert ? 'retriage'",
            tenant,
            str(member),
        )
        assert len(runs) == 1, "the re-triage must write its own run, not collide with the first"
        total = await conn.fetchval(
            "SELECT count(*) FROM investigation_runs WHERE tenant_id=$1 AND raw_alert->>'id'=$2", tenant, str(member)
        )
        assert total == 2
        raw = runs[0]["raw_alert"]
        raw = json.loads(raw) if isinstance(raw, str) else raw
        assert raw["retriage"]["trigger"] == "story_escalation"
        assert raw["retriage"]["verdict_diff"]["changed"] is True

        # Delivered again, the same evidence resolves to the same run and
        # writes nothing new: idempotent, like the first triage.
        await _run(monkeypatch, conn, message, verdict="true_positive")
        again = await conn.fetchval(
            "SELECT count(*) FROM investigation_runs WHERE tenant_id=$1 AND raw_alert->>'id'=$2", tenant, str(member)
        )
        assert again == 2

    await _with_conn(body)


async def test_a_closed_member_is_never_reopened(monkeypatch):
    async def body(conn):
        tenant, member, message = await _fixture(conn, member_disposition="benign", member_status="resolved")
        result = await _run(monkeypatch, conn, message, verdict="true_positive")
        assert result is not None and result["retriaged"] == []
        row = await conn.fetchrow("SELECT disposition, status FROM alerts WHERE tenant_id=$1 AND id=$2", tenant, member)
        assert row["disposition"] == "benign" and row["status"] == "resolved"

    await _with_conn(body)


async def test_no_escalation_no_retriage(monkeypatch):
    async def body(conn):
        _, _, message = await _fixture(conn, member_disposition="needs_review")
        message["enrichments"]["attack_chain"]["escalation_reason"] = ""
        result = await _run(monkeypatch, conn, message, verdict="true_positive")
        assert result is not None and result["retriaged"] == []

    await _with_conn(body)


async def test_switch_turns_the_sweep_off(monkeypatch):
    async def body(conn):
        _, _, message = await _fixture(conn, member_disposition="needs_review")
        monkeypatch.setenv("AISOC_RETRIAGE_ENABLED", "0")
        result = await _run(monkeypatch, conn, message, verdict="true_positive")
        assert result is not None and result["retriaged"] == []

    await _with_conn(body)
