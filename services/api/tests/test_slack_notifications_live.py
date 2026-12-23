"""Settings API, alert writes and the delivery worker against migrated Postgres."""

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
from app.workers.slack_alert_delivery import run_once
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

_PATH = "/api/v1/settings/notifications/slack"
_WEBHOOK = "https://hooks.slack.com/services/TTEST/BTEST/test-placeholder"
_UPDATE = {"enabled": True, "minimum_severity": "high"}
_TITLE = "Suspicious sign-in <!channel>"
pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def workspace() -> AsyncIterator[tuple[AsyncEngine, UUID, UUID, UUID, UUID, UUID]]:
    dsn = os.environ.get("DATABASE_MIGRATION_URL", "")
    if not dsn:
        pytest.skip("requires DATABASE_MIGRATION_URL with the API migration chain applied")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, other = uuid4(), uuid4()
    admin, viewer, other_admin = uuid4(), uuid4(), uuid4()
    try:
        async with owner.begin() as db:
            for tenant_id in (tenant, other):
                await db.execute(
                    text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'Slack test', :slug)"),
                    {"id": tenant_id, "slug": "slack-" + tenant_id.hex},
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


async def _alert(tenant: UUID, severity: str) -> UUID:
    alert_id = uuid4()
    # Run alert writes as the same DB role used by the API and fusion.
    async with AsyncSessionLocal.begin() as db:
        await db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {"tenant": str(tenant)})
        await db.execute(
            text("INSERT INTO alerts (id, tenant_id, title, severity) VALUES (:id, :tenant, :title, :severity)"),
            {"id": alert_id, "tenant": tenant, "title": _TITLE, "severity": severity},
        )
    return alert_id


async def test_threshold_delivery_and_tenant_settings(
    workspace: tuple[AsyncEngine, UUID, UUID, UUID, UUID, UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.main import app

    owner, tenant, other, admin, viewer, other_admin = workspace
    update = {**_UPDATE, "minimum_severity": "medium"}
    monkeypatch.setattr(settings, "CONSOLE_PUBLIC_BASE_URL", "https://soc.example.test/")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        defaults = {"enabled": False, "minimum_severity": "high", "webhook_configured": False}
        assert (await client.get(_PATH)).json() == defaults
        assert (await client.put(_PATH, json=update)).status_code == 422
        assert (await client.put(_PATH, headers=_headers(viewer), json=update)).status_code == 403
        invalid_url = "https://example.test/services/TTEST/BTEST/test-placeholder"
        rejected = await client.put(_PATH, json={**update, "webhook_url": invalid_url})
        assert rejected.status_code == 422 and invalid_url not in rejected.text
        saved = await client.put(_PATH, json={**update, "webhook_url": _WEBHOOK})
        assert saved.status_code == 200, saved.text
        assert saved.json() == {**update, "webhook_configured": True}
        assert (await client.get(_PATH, headers=_headers(other_admin))).json() == defaults

        async with owner.connect() as db:
            stored = await db.scalar(text("SELECT webhook_url_enc FROM slack_alert_settings WHERE tenant_id = :t"), {"t": tenant})
            audit = await db.scalar(
                text("SELECT changes::text FROM audit_log WHERE tenant_id = :t AND action = 'slack_alert_settings.update'"), {"t": tenant}
            )
            assert stored != _WEBHOOK and get_vault().decrypt(stored) == _WEBHOOK
            assert audit and _WEBHOOK not in audit

        at_threshold = await _alert(tenant, "medium")
        await _alert(tenant, "info")
        crossing = await _alert(tenant, "low")
        await _alert(other, "critical")
        async with AsyncSessionLocal.begin() as db:
            await db.execute(
                text("""
                    UPDATE alerts SET severity = 'critical', status = 'investigating',
                        entities = '[{"type":"host","value":"workstation-1"},{"type":"user","value":"<!here>"}]'::jsonb,
                        affected_hosts = '["WORKSTATION-1"]'::jsonb, affected_ips = '["192.0.2.10"]'::jsonb
                    WHERE id = :id
                """),
                {"id": crossing},
            )

        requests: list[httpx.Request] = []

        def deliver(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, text="ok")

        async with httpx.MockTransport(deliver) as transport:
            assert await run_once(transport) == 2
            messages = {}
            for request in requests:
                assert request.method == "POST" and str(request.url) == _WEBHOOK
                message = json.loads(request.content)
                button = message["blocks"][-1]["elements"][0]
                assert button["text"]["text"] == "View alert"
                assert button["url"].startswith("https://soc.example.test/alerts/")
                messages[button["url"].rsplit("/", 1)[-1]] = message

            assert set(messages) == {str(at_threshold), str(crossing)}
            medium, critical = messages[str(at_threshold)], messages[str(crossing)]
            assert medium["blocks"][0]["text"]["text"] == "🟡 AiSOC MEDIUM alert"
            assert critical["blocks"][0]["text"]["text"] == "🔴 AiSOC CRITICAL alert"
            assert critical["blocks"][1]["text"] == {"type": "plain_text", "text": _TITLE}
            assert "<!channel>" not in critical["text"]
            assert critical["mrkdwn"] is False
            assert critical["unfurl_links"] is False
            assert "Triage status: New" in medium["text"]
            assert "None recorded" in medium["text"]
            details = critical["blocks"][2]
            assert details["type"] == "rich_text"
            elements = details["elements"][0]["elements"]
            assert [part["text"] for part in elements if part.get("style", {}).get("bold")] == [
                "Triage status:",
                "Related entities:",
                "Host:",
                "User:",
                "IP:",
            ]
            assert all(part["type"] == "text" for part in elements)
            assert {"type": "text", "text": " <!here>"} in elements
            assert "".join(part["text"] for part in elements) == (
                "Triage status: Investigating\nRelated entities:\n• Host: workstation-1\n• User: <!here>\n• IP: 192.0.2.10"
            )

            async with AsyncSessionLocal.begin() as db:
                await db.execute(text("UPDATE alerts SET severity = 'critical' WHERE id = :id"), {"id": at_threshold})
            assert await run_once(transport) == 0  # already above the threshold
            await _alert(tenant, "critical")  # queued, but disabling cancels delivery
            off = await client.put(_PATH, json={**update, "enabled": False})
            assert off.json() == {"enabled": False, "minimum_severity": "medium", "webhook_configured": True}
            await _alert(tenant, "critical")
            assert await run_once(transport) == 1 and len(requests) == 2


async def test_slack_failure_retries_without_rewriting_alert(workspace: tuple[AsyncEngine, UUID, UUID, UUID, UUID, UUID]) -> None:
    from app.main import app

    owner, tenant, _, admin, *_ = workspace
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=_headers(admin)) as client:
        assert (await client.put(_PATH, json={**_UPDATE, "webhook_url": _WEBHOOK})).status_code == 200
        alert_id = await _alert(tenant, "critical")
        responses = iter((503, 200))
        async with httpx.MockTransport(lambda request: httpx.Response(next(responses))) as transport:
            assert await run_once(transport) == 1
            assert await run_once(transport) == 0  # not yet due
            async with owner.begin() as db:
                attempts = await db.scalar(
                    text("UPDATE slack_alert_deliveries SET next_attempt_at = now() WHERE alert_id = :id RETURNING attempts"),
                    {"id": alert_id},
                )
                assert attempts == 1
                assert await db.scalar(text("SELECT title FROM alerts WHERE id = :id"), {"id": alert_id}) == _TITLE
            assert await run_once(transport) == 1
            assert await run_once(transport) == 0
