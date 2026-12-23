"""Regulatory clocks on a case: started, counted, closed and drafted.

Live because the properties are database facts and route facts together: the
one-clock-per-regime constraint (a second start keeps the first start time),
RLS on a write through a tenant-bound session, a filing that cannot be
recorded without a time, a draft that carries only what the case and its
alerts hold, and a second tenant that sees none of it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import regulatory_clocks as routes
from app.db import rls
from app.middleware import audit_middleware
from app.services.regulatory_clocks import BLANK, due_at
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
TENANT = uuid.UUID("0e7c0000-0000-0000-0000-0000000009a1")
OTHER = uuid.UUID("0e7c0000-0000-0000-0000-0000000009a2")
ANALYST = uuid.UUID("0e7c0000-0000-0000-0000-0000000009a3")


def _cert_in_now() -> dict[str, Any]:
    return {"regimes": ["cert_in"], "started_at": datetime.now(UTC).isoformat()}


# ── the arithmetic, which needs no database ────────────────────────────────


def test_hour_clocks() -> None:
    start = datetime(2026, 12, 21, 9, 30, tzinfo=UTC)
    assert due_at("cert_in", start) == start + timedelta(hours=6)
    assert due_at("nis2_early_warning", start) == start + timedelta(hours=24)
    assert due_at("gdpr_art33", start) == start + timedelta(hours=72)


def test_sec_four_business_days_skip_the_weekend() -> None:
    thursday = datetime(2026, 12, 17, 15, 0, tzinfo=UTC)
    assert due_at("sec_8k_item_105", thursday) == datetime(2026, 12, 23, 15, 0, tzinfo=UTC)


def test_a_month_clamps_to_the_last_day() -> None:
    assert due_at("nis2_final_report", datetime(2027, 1, 31, 8, 0, tzinfo=UTC)) == datetime(2027, 2, 28, 8, 0, tzinfo=UTC)


# ── the routes, against Postgres ───────────────────────────────────────────


@pytest_asyncio.fixture
async def engine() -> AsyncIterator[Any]:
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    eng = create_async_engine(DSN)
    try:
        async with eng.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await eng.dispose()
        if REQUIRED:
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered at DATABASE_URL: {exc}")
        pytest.skip(f"no database at DATABASE_URL ({type(exc).__name__})")
    factory = async_sessionmaker(eng, expire_on_commit=False)
    async with factory() as s:
        for tid, slug in ((TENANT, "reg-clocks-a"), (OTHER, "reg-clocks-b")):
            await s.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, :n, :s) ON CONFLICT (id) DO NOTHING"),
                {"id": tid, "n": f"Regulatory clocks {slug}", "s": slug},
            )
        await s.commit()
    yield eng
    async with factory() as s:
        for tid in (TENANT, OTHER):
            await s.execute(text("SELECT set_config('app.current_tenant_id', :t, TRUE)"), {"t": str(tid)})
            for table in ("case_regulatory_clocks", "alerts", "aisoc_cases"):
                await s.execute(text(f"DELETE FROM {table} WHERE tenant_id = :t"), {"t": tid})  # noqa: S608 - fixed names
            await s.commit()
    await eng.dispose()


def _app(engine: Any, tenant: uuid.UUID, role: str = "soc_lead") -> FastAPI:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    analyst = tenant == TENANT and role == "soc_lead"
    user = CurrentUser(
        user_id=ANALYST if analyst else uuid.uuid4(),
        tenant_id=tenant,
        role=role,
        email="clock-analyst@example.test" if analyst else f"{role}@tenant.example",
    )

    async def tenant_db() -> AsyncIterator[AsyncSession]:
        async with factory() as session:
            await rls.set_rls_context(session, tenant)
            yield session
            await session.commit()

    app = FastAPI()
    app.include_router(routes.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[rls.get_tenant_db] = tenant_db
    return app


async def _call(app: FastAPI, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.request(method, path, json=body)


async def _seed_case(engine: Any) -> uuid.UUID:
    case_id = uuid.uuid4()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as s:
        await s.execute(text("SELECT set_config('app.current_tenant_id', :t, TRUE)"), {"t": str(TENANT)})
        await s.execute(
            text(
                "INSERT INTO users (id, tenant_id, email, username, hashed_password, role) "
                "VALUES (:id, :t, 'clock-analyst@example.test', 'clock-analyst', 'x', 'soc_lead') ON CONFLICT (id) DO NOTHING"
            ),
            {"id": ANALYST, "t": TENANT},
        )
        await s.execute(
            text(
                "INSERT INTO aisoc_cases (id, tenant_id, case_number, title, description, severity, status) "
                "VALUES (:id, :t, :n, 'Ransomware on the finance file server', 'Encrypted shares on FS-01', 'critical', 'investigating')"
            ),
            {"id": case_id, "t": TENANT, "n": f"RC-{case_id.hex[:8]}"},
        )
        when = datetime(2026, 12, 20, 22, 15, tzinfo=UTC)
        await s.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, status, case_id, affected_hosts, mitre_techniques, "
                "event_time, first_seen, last_seen) VALUES (:id, :t, 'Mass file rename', 'critical', 'new', :c, "
                "'[\"FS-01\"]'::jsonb, '[\"T1486\"]'::jsonb, :w, :w, :w)"
            ),
            {"id": uuid.uuid4(), "t": TENANT, "c": case_id, "w": when},
        )
        await s.commit()
    return case_id


@pytest.mark.asyncio
async def test_start_list_close_and_draft(engine: Any) -> None:
    case_id = await _seed_case(engine)
    app = _app(engine, TENANT)
    aware = datetime.now(UTC) - timedelta(hours=1)
    base = f"/api/v1/cases/{case_id}/regulatory-clocks"

    started = await _call(app, "POST", base, {"regimes": ["cert_in", "gdpr_art33"], "started_at": aware.isoformat()})
    assert started.status_code == 201, started.text
    by_regime = {c["regime"]: c for c in started.json()}
    assert set(by_regime) == {"cert_in", "gdpr_art33"}
    assert by_regime["cert_in"]["state"] == "open" and 0 < by_regime["cert_in"]["seconds_remaining"] <= 5 * 3600

    later = aware + timedelta(minutes=30)
    again = await _call(app, "POST", base, {"regimes": ["cert_in"], "started_at": later.isoformat()})
    cert = next(c for c in again.json() if c["regime"] == "cert_in")
    assert datetime.fromisoformat(cert["started_at"]) == aware, "a second start must not move the first clock"

    refused = await _call(app, "POST", f"{base}/{cert['id']}/close", {"status": "not_required"})
    assert refused.status_code == 422, "closing as not required needs a reason"

    filed = await _call(app, "POST", f"{base}/{cert['id']}/close", {"status": "filed", "reference": "CERTIN-2026-1"})
    cert = next(c for c in filed.json() if c["regime"] == "cert_in")
    assert cert["state"] == "filed_on_time" and cert["reference"] == "CERTIN-2026-1"

    text_draft = (await _call(app, "GET", f"{base}/cert_in/draft")).json()["text"]
    assert "Ransomware on the finance file server" in text_draft
    assert "FS-01" in text_draft and "T1486" in text_draft
    assert f"Persons or records affected: {BLANK}" in text_draft, "an impact the case does not hold must be a blank, not a guess"


@pytest.mark.asyncio
async def test_clock_actions_record_only_the_changes_made(engine: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    case_id = await _seed_case(engine)
    app = _app(engine, TENANT)
    actor = CurrentUser(
        user_id=ANALYST,
        tenant_id=TENANT,
        role="soc_lead",
        email="clock-analyst@example.test",
        scopes=["cases:write"],
        api_key_prefix="clock-fixture",
    )

    async def principal(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, actor)

    app.dependency_overrides[get_current_user] = principal
    app.add_middleware(audit_middleware.AuditMiddleware)
    monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", async_sessionmaker(engine))
    base = f"/api/v1/cases/{case_id}/regulatory-clocks"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        initial = await client.post(base, json=_cert_in_now())
        assert initial.status_code == 201
        mixed = await client.post(base, json={**_cert_in_now(), "regimes": ["cert_in", "gdpr_art33", "gdpr_art33"]})
        assert mixed.status_code == 201
        ids = {c["regime"]: c["id"] for c in mixed.json()}
        assert (await client.post(base, json=_cert_in_now())).status_code == 201
        waived = await client.post(f"{base}/{ids['gdpr_art33']}/close", json={"status": "not_required", "note": "example reason"})
        assert waived.status_code == 200
        closed = await client.post(
            f"{base}/{ids['cert_in']}/close",
            json={"status": "filed", "reference": "example reference", "note": "example note"},
            headers={"x-request-id": "clock-close"},
        )
        assert closed.status_code == 200

    # The middleware uses the last UUID in the path. Count both possible
    # resource IDs so a duplicate fallback row on a close would be visible.
    async with AsyncSession(engine) as session:
        await rls.set_rls_context(session, TENANT)
        result = await session.execute(
            text(
                "SELECT action, resource, resource_id, actor_id, actor_email, changes, metadata FROM audit_log "
                "WHERE tenant_id = :t AND resource_id IN (:case, :cert, :gdpr) ORDER BY chain_index"
            ),
            {"t": TENANT, "case": str(case_id), "cert": ids["cert_in"], "gdpr": ids["gdpr_art33"]},
        )
        rows = result.mappings().all()
    assert [(row["action"], row["changes"]) for row in rows] == [
        ("case.regulatory_clock.start", {"started": {"cert_in": ids["cert_in"]}}),
        ("case.regulatory_clock.start", {"started": {"gdpr_art33": ids["gdpr_art33"]}}),
        ("case.regulatory_clock.unchanged", {"started": {}}),
        ("case.regulatory_clock.close", {"clock_id": ids["gdpr_art33"], "status": "not_required"}),
        ("case.regulatory_clock.close", {"clock_id": ids["cert_in"], "status": "filed"}),
    ]
    assert all(r["resource"] == "case" and r["resource_id"] == str(case_id) for r in rows)
    assert all(r["actor_id"] == ANALYST and r["actor_email"] == actor.email for r in rows)
    assert all(r["metadata"]["api_key_prefix"] == actor.api_key_prefix for r in rows)
    assert rows[-1]["metadata"]["request_id"] == "clock-close"


@pytest.mark.asyncio
async def test_another_tenant_sees_nothing_and_cannot_start_a_clock(engine: Any) -> None:
    case_id = await _seed_case(engine)
    mine = _app(engine, TENANT)
    await _call(mine, "POST", f"/api/v1/cases/{case_id}/regulatory-clocks", _cert_in_now())

    theirs = _app(engine, OTHER)
    listed = await _call(theirs, "GET", f"/api/v1/cases/{case_id}/regulatory-clocks")
    assert listed.status_code == 200 and listed.json() == []
    started = await _call(theirs, "POST", f"/api/v1/cases/{case_id}/regulatory-clocks", _cert_in_now())
    assert started.status_code == 404


@pytest.mark.asyncio
async def test_a_viewer_cannot_start_a_clock(engine: Any) -> None:
    case_id = await _seed_case(engine)
    viewer = _app(engine, TENANT, role="viewer")
    response = await _call(viewer, "POST", f"/api/v1/cases/{case_id}/regulatory-clocks", _cert_in_now())
    assert response.status_code == 403
