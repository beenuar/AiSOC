"""`GET /api/v1/detection/coverage/ai-threats` through the shipped app."""

from __future__ import annotations

import uuid

import httpx
import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.main import app

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def client():
    user = CurrentUser(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="analyst", email="a@example.test", resolved_permissions=frozenset({"rules:read"})
    )
    app.dependency_overrides[get_current_user] = lambda: user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
            yield c
    finally:
        app.dependency_overrides.pop(get_current_user, None)


async def test_both_frameworks_by_default(client) -> None:
    body = (await client.get("/api/v1/detection/coverage/ai-threats")).json()
    assert set(body) == {"atlas", "owasp_llm"}
    assert body["atlas"]["summary"]["total"] == len(body["atlas"]["techniques"])
    injection = next(t for t in body["atlas"]["techniques"] if t["id"] == "AML.T0051")
    assert injection["status"] == "covered"
    assert {r["id"] for r in injection["rules"]} >= {"det-application-079"}


async def test_filter_to_the_gaps_of_one_framework(client) -> None:
    body = (await client.get("/api/v1/detection/coverage/ai-threats", params={"framework": "owasp_llm", "status": "gap"})).json()
    assert set(body) == {"owasp_llm"}
    assert body["owasp_llm"]["risks"], "the OWASP list has gaps and the filter returned none"
    assert all(r["status"] == "gap" and r["rules"] == [] for r in body["owasp_llm"]["risks"])


async def test_unknown_framework_is_rejected(client) -> None:
    assert (await client.get("/api/v1/detection/coverage/ai-threats", params={"framework": "nist"})).status_code == 422


async def test_requires_authentication() -> None:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        assert (await c.get("/api/v1/detection/coverage/ai-threats")).status_code == 401


async def test_needs_rules_read() -> None:
    user = CurrentUser(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="viewer", email="v@example.test", resolved_permissions=frozenset()
    )
    app.dependency_overrides[get_current_user] = lambda: user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
            assert (await c.get("/api/v1/detection/coverage/ai-threats")).status_code == 403
    finally:
        app.dependency_overrides.pop(get_current_user, None)
