"""Expected activity through the real triage worker and the real ledger (#2558).

A fused alert goes through ``FusedAlertTriageWorker.triage``. The worker reads
the tenant's duties from ``expected_activities`` through the real store (its
own connection, as in production), assesses the finding before the model
runs, and the ledger records the assessment with the verdict and on the alert.

Only the model is replaced, by a fixed verdict: what is under test is
everything around it. The duty and the alert are committed, because the
store opens its own connection and would not see rows inside the test's
transaction; the ledger writes inside a transaction that is rolled back, and
the committed fixtures are deleted afterwards.

Set ``AISOC_TEST_POSTGRES_DSN`` to a migrated test database.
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

ACTOR = "jordan.lee@example.com"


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


async def _fixed_verdict(state):  # noqa: ANN001
    state.verdict = "suspicious"
    state.confidence = 0.6
    state.status = AgentStatus.RUNNING
    state.findings.append("fixed verdict")
    return state


def _dsn() -> str:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    return dsn.replace("postgresql+asyncpg://", "postgresql://")


def _raw_event(*, actor: str = ACTOR, target: str = "finance-payroll", ip: str = "203.0.113.10") -> dict:
    """The OCSF event fusion carries as ``raw_event``, with ingest's activity projection."""
    return {
        "class_uid": 3005,
        "activity": {
            "actor": {"email": actor, "kind": "user"},
            "action": "group.member.add",
            "resource": {"type": "group", "name": target},
            "location": {"ip": ip, "reputation_known": False},
        },
    }


async def _seed(*, duty_for: str | None, raw_event: dict) -> tuple[str, str, list[str]]:
    """Commit a tenant, its alert and (optionally) a duty for ``duty_for``: "self" or "other"."""
    tenant, other, alert = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        for tid in (tenant, other):
            await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1::uuid,'Expected activity',$2)", tid, "ea-" + tid[:12])
        await conn.execute(
            "INSERT INTO alerts(id,tenant_id,title,severity,status,is_synthetic,raw_event) "
            "VALUES($1::uuid,$2::uuid,'Group membership changed','medium','new',true,$3::jsonb)",
            alert,
            tenant,
            json.dumps(raw_event),
        )
        if duty_for is not None:
            await conn.execute(
                "INSERT INTO expected_activities(tenant_id,actor,actions,target_patterns,source_networks,reason) "
                "VALUES($1::uuid,$2,$3,$4,$5::cidr[],$6)",
                tenant if duty_for == "self" else other,
                ACTOR,
                ["group.member.add"],
                ["finance-*"],
                ["203.0.113.0/24"],
                "Finance IT administrator",
            )
    finally:
        await conn.close()
    return tenant, alert, [tenant, other]


async def _cleanup(tenants: list[str]) -> None:
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        for table in ("expected_activities", "alerts"):
            await conn.execute(f"DELETE FROM {table} WHERE tenant_id = ANY($1::uuid[])", tenants)  # noqa: S608 - fixed names
        await conn.execute("DELETE FROM tenants WHERE id = ANY($1::uuid[])", tenants)
    finally:
        await conn.close()


async def _triage(monkeypatch, tenant: str, alert: str, raw_event: dict) -> dict:  # noqa: ANN001
    """Run the worker; return the verdict payload and the alert's recorded assessment, read in-transaction."""
    monkeypatch.setenv("DATABASE_URL", _dsn())
    conn = await asyncpg.connect(_dsn(), timeout=5, command_timeout=20)
    transaction = conn.transaction()
    await transaction.start()
    try:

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
        monkeypatch.setattr(worker_module, "get_governor", CostGovernor)
        monkeypatch.setattr(worker_module, "resolve_llm_config", _no_llm())
        monkeypatch.setattr(worker_module, "run_triage", _fixed_verdict)
        monkeypatch.setattr(worker_module, "_memory_suppression_enabled", lambda: False)
        monkeypatch.setattr(worker_module, "_memory_writeback_enabled", lambda: False)
        monkeypatch.setattr(worker_module, "_approvals_enabled", lambda: False)
        monkeypatch.setattr(worker_module, "_escalation_enabled", lambda: False)

        await worker.triage(
            {
                "id": alert,
                "alert_row_id": alert,
                "tenant_id": tenant,
                "alert": {"id": alert, "title": "Group membership changed", "severity": "medium", "raw_event": raw_event},
            }
        )
        verdict = await conn.fetchval(
            "SELECT payload FROM investigation_events e JOIN investigation_runs r ON r.id = e.run_id "
            "WHERE r.tenant_id = $1::uuid AND r.raw_alert->>'id' = $2 AND e.seq = 1",
            tenant,
            alert,
        )
        recorded = await conn.fetchval("SELECT expected_activity FROM alerts WHERE id = $1::uuid", alert)
        severity, status = await conn.fetchrow("SELECT severity, status FROM alerts WHERE id = $1::uuid", alert)
    finally:
        await transaction.rollback()
        await conn.close()
    as_dict = lambda v: json.loads(v) if isinstance(v, str) else v  # noqa: E731
    return {"verdict": as_dict(verdict) or {}, "recorded": as_dict(recorded), "severity": severity, "status": status}


async def test_a_corroborated_duty_is_assessed_recorded_and_attributable(monkeypatch) -> None:  # noqa: ANN001
    raw = _raw_event()
    tenant, alert, tenants = await _seed(duty_for="self", raw_event=raw)
    try:
        out = await _triage(monkeypatch, tenant, alert, raw)
    finally:
        await _cleanup(tenants)
    snapshot = out["verdict"].get("expected_activity")
    assert snapshot, out["verdict"]
    assert (snapshot["status"], snapshot["effect"]) == ("match", "lower_review_priority"), snapshot
    assert snapshot["duty"]["version"] == 1 and snapshot["duty"]["actor"] == ACTOR
    assert {s["fact"] for s in snapshot["supporting"]} == {"source_in_expected_network"}
    assert out["recorded"]["status"] == "match" and out["recorded"]["duty"]["id"] == snapshot["duty"]["id"]
    # Context, never a verdict: severity and status are what triage would set without it.
    assert out["severity"] == "medium"


async def test_without_a_duty_nothing_is_lowered(monkeypatch) -> None:  # noqa: ANN001
    """The negative control: same alert, no duty. Recorded as nothing configured, with no effect."""
    raw = _raw_event()
    tenant, alert, tenants = await _seed(duty_for=None, raw_event=raw)
    try:
        out = await _triage(monkeypatch, tenant, alert, raw)
    finally:
        await _cleanup(tenants)
    assert (out["recorded"]["status"], out["recorded"]["effect"]) == ("not_configured", "none"), out["recorded"]


async def test_another_tenants_duty_never_applies(monkeypatch) -> None:  # noqa: ANN001
    raw = _raw_event()
    tenant, alert, tenants = await _seed(duty_for="other", raw_event=raw)
    try:
        out = await _triage(monkeypatch, tenant, alert, raw)
    finally:
        await _cleanup(tenants)
    assert (out["recorded"]["status"], out["recorded"]["effect"]) == ("not_configured", "none"), out["recorded"]


async def test_a_source_outside_the_expected_network_contradicts(monkeypatch) -> None:  # noqa: ANN001
    raw = _raw_event(ip="198.51.100.7")
    tenant, alert, tenants = await _seed(duty_for="self", raw_event=raw)
    try:
        out = await _triage(monkeypatch, tenant, alert, raw)
    finally:
        await _cleanup(tenants)
    assert out["recorded"]["status"] == "match" and out["recorded"]["effect"] == "none", out["recorded"]
    assert {c["fact"] for c in out["recorded"]["contradicting"]} == {"source_outside_expected_network"}
