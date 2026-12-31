"""Teams alert notifications: settings API, alert writes and the worker, live (#2747).

Against migrated PostgreSQL, as the runtime role:

* a matching alert notifies once, whether or not a case exists, and an alert
  raised into the threshold later notifies when it crosses it;
* the rule and connector filters narrow delivery, and an empty list means any;
* nothing is sent for another tenant's alert or after notifications are off;
* the webhook URL is stored encrypted, never returned and never audited;
* a 5xx is retried, a 4xx is not, and each outcome is visible in settings;
* the card carries the alert's identifiers and a console link, no raw event;
* the test button sends a labelled synthetic card and changes no alert.
"""

import json
import os
from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from app.core.config import settings
from app.core.security import create_access_token
from app.db.database import AsyncSessionLocal, engine
from app.security.credential_vault import get_vault
from app.workers.teams_alert_delivery import run_once
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

_PATH = "/api/v1/settings/notifications/teams"
_WEBHOOK = (
    "https://default0000.00.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/"
    "0000/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=test-placeholder"
)
_TITLE = "Privileged login to the firewall console"
pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def workspace() -> AsyncIterator[tuple[AsyncEngine, UUID, UUID, UUID, UUID, UUID]]:
    dsn = os.environ.get("DATABASE_MIGRATION_URL", "")
    if not dsn:
        if os.environ.get("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail("requires DATABASE_MIGRATION_URL with the API migration chain applied")
        pytest.skip("requires DATABASE_MIGRATION_URL with the API migration chain applied")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, other = uuid4(), uuid4()
    admin, viewer, other_admin = uuid4(), uuid4(), uuid4()
    try:
        async with owner.begin() as db:
            for tenant_id, name in ((tenant, "Contoso SOC"), (other, "Other tenant")):
                await db.execute(
                    text("INSERT INTO tenants (id, name, slug) VALUES (:id, :name, :slug)"),
                    {"id": tenant_id, "name": name, "slug": "teams-" + tenant_id.hex},
                )
            for user, tenant_id, role in (
                (admin, tenant, "tenant_admin"),
                (viewer, tenant, "viewer"),
                (other_admin, other, "tenant_admin"),
            ):
                await db.execute(
                    text("""
                        INSERT INTO users (id, tenant_id, email, username, role, hashed_password)
                        VALUES (:id, :tenant, :email, :name, :role, 'unused')
                    """),
                    {"id": user, "tenant": tenant_id, "email": f"{user.hex}@example.test", "name": user.hex, "role": role},
                )
        yield owner, tenant, other, admin, viewer, other_admin
    finally:
        await engine.dispose()
        async with owner.begin() as db:
            await db.execute(text("DELETE FROM tenants WHERE id IN (:tenant, :other)"), {"tenant": tenant, "other": other})
        await owner.dispose()


def _headers(user: UUID) -> dict[str, str]:
    return {"authorization": "Bearer " + create_access_token({"sub": str(user)})}


async def _alert(tenant: UUID, severity: str, *, rule_id: str | None = None, connector_type: str | None = None) -> UUID:
    alert_id = uuid4()
    async with AsyncSessionLocal.begin() as db:
        await db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {"tenant": str(tenant)})
        await db.execute(
            text("""
                INSERT INTO alerts (id, tenant_id, title, severity, rule_id, connector_type, affected_hosts, raw_event)
                VALUES (:id, :tenant, :title, :severity, :rule, :source, '["fw-mgmt-01"]'::jsonb,
                        '{"password": "raw-event-secret"}'::jsonb)
            """),
            {"id": alert_id, "tenant": tenant, "title": _TITLE, "severity": severity, "rule": rule_id, "source": connector_type},
        )
    return alert_id


async def _queued(owner: AsyncEngine, tenant: UUID) -> set[UUID]:
    async with owner.connect() as db:
        rows = await db.execute(text("SELECT alert_id FROM teams_alert_deliveries WHERE tenant_id = :t"), {"t": tenant})
        return {r[0] for r in rows}


async def test_settings_are_tenant_scoped_and_the_url_never_comes_back(workspace, monkeypatch) -> None:
    from app.main import app

    owner, tenant, _other, admin, viewer, other_admin = workspace
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        defaults = (await client.get(_PATH)).json()
        assert defaults["enabled"] is False and defaults["minimum_severity"] == "critical"
        assert defaults["webhook_configured"] is False

        update = {"enabled": True, "minimum_severity": "critical"}
        assert (await client.put(_PATH, json=update)).status_code == 422  # no webhook yet
        assert (await client.put(_PATH, headers=_headers(viewer), json={**update, "webhook_url": _WEBHOOK})).status_code == 403
        not_teams = "https://example.test/workflows/abc/triggers/manual/paths/invoke?sig=x"
        rejected = await client.put(_PATH, json={**update, "webhook_url": not_teams})
        assert rejected.status_code == 422 and not_teams not in rejected.text

        saved = await client.put(_PATH, json={**update, "webhook_url": _WEBHOOK, "rule_ids": ["fw-admin-login"]})
        assert saved.status_code == 200, saved.text
        body = saved.json()
        assert body["webhook_configured"] is True
        assert body["webhook_host"] == "default0000.00.environment.api.powerplatform.com"
        assert "sig=" not in saved.text and "test-placeholder" not in saved.text
        assert "test-placeholder" not in (await client.get(_PATH)).text

        # Another tenant sees its own defaults, not this configuration.
        theirs = (await client.get(_PATH, headers=_headers(other_admin))).json()
        assert theirs["webhook_configured"] is False and theirs["rule_ids"] == []

        # Editing without a URL keeps the stored one.
        kept = await client.put(_PATH, json={"enabled": True, "minimum_severity": "high"})
        assert kept.status_code == 200 and kept.json()["webhook_configured"] is True

    async with owner.connect() as db:
        stored = await db.scalar(text("SELECT webhook_url_enc FROM teams_alert_settings WHERE tenant_id = :t"), {"t": tenant})
        audits = (
            (
                await db.execute(
                    text("SELECT changes::text FROM audit_log WHERE tenant_id = :t AND action = 'teams_alert_settings.update'"),
                    {"t": tenant},
                )
            )
            .scalars()
            .all()
        )
    assert stored != _WEBHOOK and get_vault().decrypt(stored) == _WEBHOOK
    assert audits and all("test-placeholder" not in a for a in audits)


async def test_matching_alerts_notify_once_and_filters_narrow_delivery(workspace, monkeypatch) -> None:
    from app.main import app

    owner, tenant, other, admin, *_ = workspace
    monkeypatch.setattr(settings, "CONSOLE_PUBLIC_BASE_URL", "https://soc.example.test/")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        saved = await client.put(
            _PATH,
            json={
                "enabled": True,
                "minimum_severity": "critical",
                "rule_ids": ["fw-admin-login"],
                "connector_types": ["fortigate"],
                "webhook_url": _WEBHOOK,
            },
        )
        assert saved.status_code == 200, saved.text

    match = await _alert(tenant, "critical", rule_id="fw-admin-login", connector_type="fortigate")
    await _alert(tenant, "high", rule_id="fw-admin-login", connector_type="fortigate")  # below threshold
    await _alert(tenant, "critical", rule_id="other-rule", connector_type="fortigate")  # rule not chosen
    await _alert(tenant, "critical", rule_id="fw-admin-login", connector_type="paloalto")  # source not chosen
    await _alert(other, "critical", rule_id="fw-admin-login", connector_type="fortigate")  # another tenant
    raised = await _alert(tenant, "medium", rule_id="fw-admin-login", connector_type="fortigate")
    async with AsyncSessionLocal.begin() as db:
        await db.execute(text("SELECT set_config('app.current_tenant_id', :t, true)"), {"t": str(tenant)})
        await db.execute(text("UPDATE alerts SET severity = 'critical' WHERE id = :id"), {"id": raised})

    assert await _queued(owner, tenant) == {match, raised}
    assert await _queued(owner, other) == set()

    requests: list[httpx.Request] = []

    def accept(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(202)

    async with httpx.MockTransport(accept) as transport:
        assert await run_once(transport) == 2
        assert await run_once(transport) == 0

    cards = {}
    for request in requests:
        assert request.method == "POST" and request.url == httpx.URL(_WEBHOOK)
        message = json.loads(request.content)
        assert message["type"] == "message"
        (attachment,) = message["attachments"]
        assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
        card = attachment["content"]
        facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
        cards[facts["Alert ID"]] = (card, facts)
        assert "raw-event-secret" not in request.content.decode()

    assert set(cards) == {str(match), str(raised)}
    card, facts = cards[str(match)]
    assert card["body"][0]["text"] == "AiSOC CRITICAL alert"
    assert card["body"][1]["text"] == _TITLE
    assert facts["Tenant"] == "Contoso SOC" and facts["Source"] == "fortigate" and facts["Hosts"] == "fw-mgmt-01"
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "View alert", "url": f"https://soc.example.test/alerts/{match}"}]

    # A further rise of an alert that already notified does not notify again.
    async with AsyncSessionLocal.begin() as db:
        await db.execute(text("SELECT set_config('app.current_tenant_id', :t, true)"), {"t": str(tenant)})
        await db.execute(text("UPDATE alerts SET severity = 'critical', title = 'edited' WHERE id = :id"), {"id": match})
    assert await _queued(owner, tenant) == set()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        status = (await client.get(_PATH)).json()
        assert status["last_outcome"] == "delivered" and status["last_status_code"] == 202 and status["pending"] == 0
        off = await client.put(_PATH, json={"enabled": False, "minimum_severity": "critical"})
        assert off.status_code == 200
    await _alert(tenant, "critical")
    assert await _queued(owner, tenant) == set()


async def test_a_5xx_is_retried_a_4xx_is_not_and_the_alert_is_untouched(workspace) -> None:
    from app.main import app

    owner, tenant, _other, admin, *_ = workspace
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        await client.put(_PATH, json={"enabled": True, "minimum_severity": "critical", "webhook_url": _WEBHOOK})

        retried = await _alert(tenant, "critical")
        responses = iter((503, 202))
        async with httpx.MockTransport(lambda request: httpx.Response(next(responses))) as transport:
            assert await run_once(transport) == 1
            status = (await client.get(_PATH)).json()
            assert status["last_outcome"] == "retrying" and status["last_error"] == "HTTP 503" and status["pending"] == 1
            assert await run_once(transport) == 0  # not yet due
            async with owner.begin() as db:
                attempts = await db.scalar(
                    text("UPDATE teams_alert_deliveries SET next_attempt_at = now() WHERE alert_id = :id RETURNING attempts"),
                    {"id": retried},
                )
                assert attempts == 1
                assert await db.scalar(text("SELECT title FROM alerts WHERE id = :id"), {"id": retried}) == _TITLE
            assert await run_once(transport) == 1
        assert (await client.get(_PATH)).json()["last_outcome"] == "delivered"

        await _alert(tenant, "critical")
        async with httpx.MockTransport(lambda request: httpx.Response(400)) as transport:
            assert await run_once(transport) == 1
        status = (await client.get(_PATH)).json()
        assert status["last_outcome"] == "failed" and status["pending"] == 0

        async with owner.connect() as db:
            statuses = (await db.execute(text("SELECT status FROM alerts WHERE tenant_id = :t"), {"t": tenant})).scalars().all()
            cases = await db.scalar(text("SELECT count(*) FROM aisoc_cases WHERE tenant_id = :t"), {"t": tenant})
        assert set(statuses) == {"new"} and cases == 0


async def test_the_test_button_sends_a_labelled_card_and_needs_a_saved_webhook(workspace, monkeypatch) -> None:
    from app.api.v1.endpoints import teams_notifications
    from app.main import app

    owner, tenant, _other, admin, viewer, _ = workspace
    sent: list[httpx.Request] = []

    def _accept(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(202)

    class _Transport(httpx.MockTransport):
        def __init__(self) -> None:
            super().__init__(_accept)

    monkeypatch.setattr(teams_notifications.httpx, "AsyncHTTPTransport", _Transport)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        assert (await client.post(f"{_PATH}/test")).status_code == 409
        await client.put(_PATH, json={"enabled": False, "minimum_severity": "critical", "webhook_url": _WEBHOOK})
        assert (await client.post(f"{_PATH}/test", headers=_headers(viewer))).status_code == 403
        result = await client.post(f"{_PATH}/test")
        assert result.status_code == 200, result.text
        assert result.json() == {"delivered": True, "status_code": 202, "error": ""}

    (request,) = sent
    card = json.loads(request.content)["attachments"][0]["content"]
    assert card["body"][0]["text"] == "AiSOC test notification"
    assert "describes no real alert" in card["body"][-1]["text"]
    assert "actions" not in card
    async with owner.connect() as db:
        assert await db.scalar(text("SELECT count(*) FROM alerts WHERE tenant_id = :t"), {"t": tenant}) == 0
        assert await db.scalar(text("SELECT count(*) FROM teams_alert_deliveries WHERE tenant_id = :t"), {"t": tenant}) == 0
