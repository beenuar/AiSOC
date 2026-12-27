"""Expected activity, through the real application and real Postgres (#2558).

The API half of the feature: who may record a duty, what a duty may say, that
a tenant only ever sees and changes its own, that every change is audited and
versioned, and that the preview runs the evaluator over a stored finding.

Production posture, as in ``tests/isolation/test_abac_elevation_live.py``:
``development`` resolves an uncredentialed request to a demo admin, which
would make every authorization assertion pass for the wrong reason.

Runs when ``ISOLATION_IAM_DSN`` (the DML-only runtime role) is set;
``ISOLATION_IAM_ADMIN_DSN`` (the owner) seeds fixtures.
"""

from __future__ import annotations

import json
import os
import uuid

import pytest
import pytest_asyncio

pytestmark = [
    pytest.mark.asyncio(loop_scope="module"),
    pytest.mark.skipif(
        not os.environ.get("ISOLATION_IAM_DSN", "").strip(),
        reason="ISOLATION_IAM_DSN is not set; this suite needs a live Postgres",
    ),
]

SIGNING_SECRET = "ci-access-governance-signing-secret-at-least-32-chars"
ACTOR = "jordan.lee@example.com"


def _dsn() -> str:
    return os.environ["ISOLATION_IAM_DSN"].strip()


def _admin_dsn() -> str:
    return os.environ.get("ISOLATION_IAM_ADMIN_DSN", "").strip() or _dsn()


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_client():
    pytest.importorskip("httpx")
    os.environ["DATABASE_URL"] = _dsn()
    os.environ["ENVIRONMENT"] = "production"
    os.environ["SECRET_KEY"] = SIGNING_SECRET
    os.environ.pop("AISOC_TRUSTED_PROXIES", None)

    import httpx
    from app.main import create_application

    transport = httpx.ASGITransport(app=create_application(), client=("127.0.0.1", 51234))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def pool():
    asyncpg = pytest.importorskip("asyncpg")
    created = await asyncpg.create_pool(_admin_dsn().replace("postgresql+asyncpg://", "postgresql://"), min_size=1, max_size=4)
    yield created
    await created.close()


async def _tenant_with_user(pool, *, role: str) -> tuple[str, str]:  # noqa: ANN001
    tenant_id, user_id = str(uuid.uuid4()), str(uuid.uuid4())
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, $2, $3)", tenant_id, "expected-activity", f"ea-{tenant_id[:8]}"
        )
        await conn.execute(
            "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
            "VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, TRUE)",
            user_id,
            tenant_id,
            f"u-{user_id[:8]}@ea.test",
            f"u-{user_id[:8]}",
            "x" * 60,
            role,
        )
    return tenant_id, user_id


def _auth(user_id: str, tenant_id: str) -> dict[str, str]:
    from app.core.security import create_access_token

    return {"Authorization": f"Bearer {create_access_token({'sub': user_id, 'tenant_id': tenant_id})}"}


def _duty(**overrides) -> dict:  # noqa: ANN003
    body = {
        "actor": ACTOR,
        "actions": ["group.member.add", "group.member.remove"],
        "target_patterns": ["finance-*"],
        "target_exclude": ["finance-admins"],
        "source_networks": ["203.0.113.0/24"],
        "reason": "Finance IT administrator; maintains the finance access groups",
    }
    body.update(overrides)
    return body


def _activity_event(
    *, actor: str = ACTOR, action: str = "group.member.add", target: str = "finance-payroll", ip: str = "203.0.113.10"
) -> dict:
    """The shape ingest projects (``services/ingest``: actor / action / resource / location)."""
    return {
        "activity": {
            "actor": {"email": actor, "kind": "user"},
            "action": action,
            "resource": {"name": target, "type": "group"},
            "location": {"ip": ip},
        }
    }


async def _alert(pool, tenant_id: str, raw_event: dict) -> str:  # noqa: ANN001
    alert_id = str(uuid.uuid4())
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO alerts (id, tenant_id, title, severity, status, is_synthetic, raw_event) "
            "VALUES ($1::uuid, $2::uuid, 'Group membership changed', 'medium', 'new', true, $3::jsonb)",
            alert_id,
            tenant_id,
            json.dumps(raw_event),
        )
    return alert_id


class TestWhoMayRecordADuty:
    async def test_an_admin_records_and_lists_a_duty(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        created = await app_client.post("/api/v1/expected-activity", json=_duty(), headers=_auth(user, tenant))
        assert created.status_code == 201, created.text
        body = created.json()
        assert (body["actor"], body["version"], body["expired"]) == (ACTOR, 1, False)
        listed = await app_client.get("/api/v1/expected-activity", headers=_auth(user, tenant))
        assert [d["id"] for d in listed.json()] == [body["id"]]

    async def test_a_read_only_role_cannot_record_one(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="viewer")
        refused = await app_client.post("/api/v1/expected-activity", json=_duty(), headers=_auth(user, tenant))
        assert refused.status_code == 403, refused.text

    async def test_no_credential_no_access(self, app_client) -> None:  # noqa: ANN001
        refused = await app_client.get("/api/v1/expected-activity")
        assert refused.status_code == 401


class TestADutyCannotBeABlanketException:
    @pytest.mark.parametrize(
        "override",
        [
            {"actor": "@example.com"},
            {"actor": "*@example.com"},
            {"actions": []},
            {"target_patterns": []},
            {"target_patterns": ["*"]},
            {"source_networks": ["0.0.0.0/0"]},
            {"source_networks": ["not-a-network"]},
            {"reason": ""},
        ],
    )
    async def test_it_is_refused(self, app_client, pool, override) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        refused = await app_client.post("/api/v1/expected-activity", json=_duty(**override), headers=_auth(user, tenant))
        assert refused.status_code == 422, (override, refused.text)
        listed = await app_client.get("/api/v1/expected-activity", headers=_auth(user, tenant))
        assert listed.json() == []


class TestEveryChangeIsVersionedAndAudited:
    async def test_update_and_delete(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        headers = _auth(user, tenant)
        duty_id = (await app_client.post("/api/v1/expected-activity", json=_duty(), headers=headers)).json()["id"]

        updated = await app_client.put(
            f"/api/v1/expected-activity/{duty_id}", json=_duty(target_patterns=["finance-*", "payroll-*"]), headers=headers
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["version"] == 2

        deleted = await app_client.delete(f"/api/v1/expected-activity/{duty_id}", headers=headers)
        assert deleted.status_code == 204

        async with pool.acquire() as conn:
            actions = [
                r["action"]
                for r in await conn.fetch(
                    "SELECT action FROM audit_log WHERE tenant_id = $1::uuid AND resource_id = $2 ORDER BY created_at", tenant, duty_id
                )
            ]
        assert actions == ["expected_activity:create", "expected_activity:update", "expected_activity:delete"]


class TestATenantOnlyReachesItsOwn:
    async def test_another_tenant_cannot_see_change_or_delete_it(self, app_client, pool) -> None:  # noqa: ANN001
        owner_tenant, owner = await _tenant_with_user(pool, role="tenant_admin")
        other_tenant, other = await _tenant_with_user(pool, role="tenant_admin")
        duty_id = (await app_client.post("/api/v1/expected-activity", json=_duty(), headers=_auth(owner, owner_tenant))).json()["id"]

        other_headers = _auth(other, other_tenant)
        listed = await app_client.get("/api/v1/expected-activity", headers=other_headers)
        changed = await app_client.put(f"/api/v1/expected-activity/{duty_id}", json=_duty(), headers=other_headers)
        deleted = await app_client.delete(f"/api/v1/expected-activity/{duty_id}", headers=other_headers)
        assert listed.json() == []
        assert (changed.status_code, deleted.status_code) == (404, 404)

        still_there = await app_client.get("/api/v1/expected-activity", headers=_auth(owner, owner_tenant))
        assert [(d["id"], d["version"]) for d in still_there.json()] == [(duty_id, 1)]

    async def test_preview_cannot_read_another_tenants_alert(self, app_client, pool) -> None:  # noqa: ANN001
        owner_tenant, _ = await _tenant_with_user(pool, role="tenant_admin")
        other_tenant, other = await _tenant_with_user(pool, role="tenant_admin")
        alert_id = await _alert(pool, owner_tenant, _activity_event())
        refused = await app_client.get(f"/api/v1/expected-activity/preview?alert_id={alert_id}", headers=_auth(other, other_tenant))
        assert refused.status_code == 404


class TestPreviewRunsTheTriageEvaluator:
    async def test_a_corroborated_match(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        headers = _auth(user, tenant)
        duty = (await app_client.post("/api/v1/expected-activity", json=_duty(), headers=headers)).json()
        alert_id = await _alert(pool, tenant, _activity_event())

        preview = (await app_client.get(f"/api/v1/expected-activity/preview?alert_id={alert_id}", headers=headers)).json()
        assert preview["status"] == "match", preview
        assert preview["effect"] == "lower_review_priority"
        assert preview["duty"]["id"] == duty["id"] and preview["duty"]["version"] == 1

    async def test_an_excluded_target_is_out_of_scope(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        headers = _auth(user, tenant)
        await app_client.post("/api/v1/expected-activity", json=_duty(), headers=headers)
        alert_id = await _alert(pool, tenant, _activity_event(target="finance-admins"))
        preview = (await app_client.get(f"/api/v1/expected-activity/preview?alert_id={alert_id}", headers=headers)).json()
        assert preview["status"] == "target_out_of_scope", preview
        assert preview["effect"] == "none"

    async def test_a_lookalike_actor_gets_nothing(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        headers = _auth(user, tenant)
        await app_client.post("/api/v1/expected-activity", json=_duty(), headers=headers)
        alert_id = await _alert(pool, tenant, _activity_event(actor="jordan.lee@example.co"))
        preview = (await app_client.get(f"/api/v1/expected-activity/preview?alert_id={alert_id}", headers=headers)).json()
        assert preview["status"] == "no_duty", preview

    async def test_missing_fields_are_named(self, app_client, pool) -> None:  # noqa: ANN001
        tenant, user = await _tenant_with_user(pool, role="tenant_admin")
        headers = _auth(user, tenant)
        await app_client.post("/api/v1/expected-activity", json=_duty(), headers=headers)
        alert_id = await _alert(pool, tenant, {"activity": {"actor": {"email": ACTOR}}})
        preview = (await app_client.get(f"/api/v1/expected-activity/preview?alert_id={alert_id}", headers=headers)).json()
        assert preview["status"] == "missing_fields", preview
        assert set(preview["missing"]) >= {"action", "target"}
