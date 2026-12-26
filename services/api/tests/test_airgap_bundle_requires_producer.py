"""Offline bundle creation must not promise a job that nothing will run.

``POST /api/v1/deployment/airgap/bundle`` returned 202 with a freshly generated
UUID and ``status="queued"``, but the handler handed the ID to no store, task
or queue and the API exposes no job lookup. Two requests therefore produced two
distinct queued IDs for work that could never complete.

With no bundle producer in this release, the only honest answer is an explicit
501 and no queued job. The checked-in OpenAPI contract must say the same: a
published 202 response is a promise to callers even when the handler refuses.
"""

from __future__ import annotations

import uuid

import httpx

PATH = "/api/v1/deployment/airgap/bundle"


def _user():
    from app.api.v1.deps import CurrentUser

    return CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role="tenant_admin",
        email="operator@example.test",
        resolved_permissions=frozenset({"settings:write"}),
    )


async def _post_bundle() -> httpx.Response:
    from app.api.v1.deps import get_current_user
    from app.main import app

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            return await client.post(PATH)
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous


class TestNoQueuedJobWithoutProducer:
    async def test_an_authorized_request_is_refused_not_queued(self) -> None:
        response = await _post_bundle()

        assert response.status_code == 501
        body = response.json()
        assert "job_id" not in body
        assert body.get("status") != "queued"
        assert "not implemented" in body["detail"].lower()

    async def test_repeated_requests_never_issue_job_ids(self) -> None:
        """Two calls previously returned two distinct IDs for unstored work."""
        first = await _post_bundle()
        second = await _post_bundle()

        assert first.status_code == second.status_code == 501
        for response in (first, second):
            body = response.json()
            assert "job_id" not in body
            assert set(body) == {"detail"}

    def test_the_published_contract_documents_the_unavailable_response(self) -> None:
        from app.main import app

        operation = app.openapi()["paths"][PATH]["post"]
        responses = operation["responses"]

        assert "501" in responses
        assert "202" not in responses
        assert "BundleJob" not in app.openapi()["components"]["schemas"]
