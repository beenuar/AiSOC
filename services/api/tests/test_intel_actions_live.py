"""Threat intelligence turned into governed action, on real PostgreSQL.

Alerts are seeded with ``enrichment_data`` in the shape fusion writes from the
enrichment service (``services/fusion/tests/test_alert_enricher_intel_context.py``
proves that shape end to end), plus one from the Entra leaked-credentials
rule. The sweep the worker runs is called directly; the routes go through the
shipped app.
"""

from __future__ import annotations

import json
import os
import uuid

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

pytestmark = pytest.mark.asyncio

BRAND = {
    "brand_risk": [
        {
            "value": "examp1e-login.com",
            "ioc_type": "domain",
            "lookalike_of": "example.com",
            "phishing": True,
            "defacement": False,
            "score": 85,
            "providers": ["cyble-vision"],
        }
    ]
}
DARK_WEB = {
    "dark_web": [
        {
            "value": "Alice@Example.com",
            "ioc_type": "email",
            "mentions": 2,
            "categories": ["credential-dump"],
            "sources": ["forum-a"],
            "providers": ["cyble-vision"],
        },
        {"value": "example.com", "ioc_type": "domain", "mentions": 9, "categories": ["ransomware-leak"], "sources": [], "providers": []},
    ]
}


@pytest_asyncio.fixture
async def env():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the intel-actions proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app
    from app.services.intel_actions import leaked_credential_rule_ids

    tenant, uid = uuid.uuid4(), uuid.uuid4()
    perms = {"alerts:read", "alerts:write", "settings:write"}

    def _user() -> CurrentUser:
        return CurrentUser(user_id=uid, tenant_id=tenant, role="admin", email="lead@example.test", resolved_permissions=frozenset(perms))

    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'intel', :slug)"), {"id": tenant, "slug": "in-" + tenant.hex}
        )
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"{uid.hex[:6]}@example.test"},
        )

    async def add_alert(
        title: str, enrichment: dict | None = None, rule_id: str | None = None, users: list[str] | None = None
    ) -> uuid.UUID:
        aid = uuid.uuid4()
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, status, rule_id, rule_name, affected_users, enrichment_data) "
                    "VALUES (:id, :t, :title, 'high', 'new', :r, :rn, CAST(:u AS jsonb), CAST(:e AS jsonb))"
                ),
                {
                    "id": aid,
                    "t": tenant,
                    "title": title,
                    "r": rule_id,
                    "rn": "Entra leaked credentials" if rule_id else None,
                    "u": json.dumps(users or []),
                    "e": json.dumps(enrichment or {}),
                },
            )
        return aid

    sessions = async_sessionmaker(seed, class_=AsyncSession, expire_on_commit=False)
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, sessions, tenant, add_alert, sorted(leaked_credential_rule_ids())[0]
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def _sweep(sessions, tenant) -> int:
    from app.services import intel_actions

    async with sessions() as db:
        n = await intel_actions.sweep_tenant(db, tenant)
        await db.commit()
    return n


async def test_leaked_credentials_become_a_pending_reset_and_brand_abuse_a_takedown_case(env) -> None:
    client, _perms, seed, sessions, tenant, add_alert, leaked_rule = env
    brand_alert = await add_alert("Phishing link clicked", BRAND)
    dark_alert = await add_alert("Domain seen in dumps", DARK_WEB)
    rule_alert = await add_alert("Entra: leaked credentials", rule_id=leaked_rule, users=["bob@example.com"])
    quiet = await add_alert("Nothing to act on", {"threat_intel": {"iocs": []}})

    assert await _sweep(sessions, tenant) == 3
    async with seed.connect() as conn:
        approvals = (
            await conn.execute(
                text("SELECT status, requested_by, action FROM agent_approvals WHERE tenant_id = :t ORDER BY title"), {"t": tenant}
            )
        ).all()
        cases = (
            await conn.execute(
                text("SELECT title, case_type, severity, status, alert_ids FROM aisoc_cases WHERE tenant_id = :t"), {"t": tenant}
            )
        ).all()
    assert [(a.status, a.action["action_type"], a.action["target"]) for a in approvals] == [
        ("pending", "reset_password", "alice@example.com"),
        ("pending", "reset_password", "bob@example.com"),
    ], "proposed, never executed; the ransomware-leak domain is not a credential leak"
    assert all(a.requested_by == "intel-actions" for a in approvals)
    assert approvals[0].action["intel"]["source"] == "cyble-vision"
    (case,) = cases
    assert case.title == "Takedown: examp1e-login.com imitating example.com"
    assert (case.case_type, case.severity, case.status) == ("takedown", "high", "new")
    assert [str(a) for a in case.alert_ids] == [str(brand_alert)]

    listed = (await client.get("/api/v1/intel-actions")).json()["items"]
    assert {(i["kind"], i["subject"], i["outcome"]) for i in listed} == {
        ("brand_impersonation", "examp1e-login.com", "case_opened"),
        ("leaked_credential", "alice@example.com", "approval_proposed"),
        ("leaked_credential", "bob@example.com", "approval_proposed"),
    }
    assert {i["alertId"] for i in listed} == {str(brand_alert), str(dark_alert), str(rule_alert)}
    assert str(quiet) not in {i["alertId"] for i in listed}
    assert next(i for i in listed if i["subject"] == "bob@example.com")["approvalStatus"] == "pending"

    assert await _sweep(sessions, tenant) == 0, "a second sweep finds nothing new"


async def test_a_repeated_signal_links_to_the_open_proposal(env) -> None:
    client, _perms, seed, sessions, tenant, add_alert, _rule = env
    await add_alert("First sighting", DARK_WEB)
    await _sweep(sessions, tenant)
    second = await add_alert("Second sighting", DARK_WEB)
    result = (await client.post(f"/api/v1/intel-actions/evaluate/{second}")).json()
    assert [a["outcome"] for a in result["actions"]] == ["linked_existing"]
    async with seed.connect() as conn:
        count = (await conn.execute(text("SELECT count(*) FROM agent_approvals WHERE tenant_id = :t"), {"t": tenant})).scalar_one()
    assert count == 1, "one reset proposal per user, not one per alert"


async def test_switched_off_responses_do_nothing(env) -> None:
    client, perms, seed, sessions, tenant, add_alert, _rule = env
    assert (await client.get("/api/v1/intel-actions/settings")).json()["leakedCredentials"] is True
    off = await client.put("/api/v1/intel-actions/settings", json={"leakedCredentials": False, "brandImpersonation": False})
    assert off.json()["brandImpersonation"] is False
    await add_alert("Phishing link clicked", BRAND)
    await add_alert("Domain seen in dumps", DARK_WEB)
    assert await _sweep(sessions, tenant) == 0
    async with seed.connect() as conn:
        audit = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'intel_actions.settings.update'"), {"t": tenant}
            )
        ).scalar_one()
    assert audit == 1
    perms.discard("settings:write")
    assert (
        await client.put("/api/v1/intel-actions/settings", json={"leakedCredentials": True, "brandImpersonation": True})
    ).status_code == 403
    assert (await client.post(f"/api/v1/intel-actions/evaluate/{uuid.uuid4()}")).status_code == 404
