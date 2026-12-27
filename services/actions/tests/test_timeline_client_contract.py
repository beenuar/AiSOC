"""What the actions service sends when it writes a ChatOps event to a case timeline.

The API's route is ``POST /api/v1/cases/{id}/timeline`` with a body of
``event_type`` and ``content`` and nothing else, authenticated by a workload
credential that names its tenant in ``X-AiSOC-Tenant-ID``
(``services/api/tests/test_chatops_timeline_live.py`` proves that side). The
client used to post to the same path with no tenant and a ``metadata`` field
the API has nowhere to keep. This runs the real client over an HTTP transport
and checks the request it actually makes.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator

import httpx
import pytest
from app.services import timeline_client

pytestmark = pytest.mark.asyncio


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"id": str(uuid.uuid4())})

    real = httpx.AsyncClient

    def _client(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real(*args, **kwargs)

    monkeypatch.setattr(timeline_client.httpx, "AsyncClient", _client)
    monkeypatch.setenv("AISOC_API_BASE_URL", "http://api.test")
    monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", "aisoc_wl_" + "ab" * 24)
    timeline_client.get_settings.cache_clear()
    yield seen
    timeline_client.get_settings.cache_clear()


async def test_the_request_names_the_tenant_and_carries_only_what_the_api_reads(captured: list[httpx.Request]) -> None:
    case_id, tenant_id = uuid.uuid4(), uuid.uuid4()
    await timeline_client.post_timeline_event(
        case_id=case_id,
        tenant_id=tenant_id,
        event_type="chatops.verify.responded",
        content="User jordan responded 'confirm' to the ChatOps verification prompt.",
    )

    (request,) = captured
    assert request.method == "POST"
    assert str(request.url) == f"http://api.test/api/v1/cases/{case_id}/timeline"
    assert request.headers["X-AiSOC-Tenant-ID"] == str(tenant_id)
    assert request.headers["Authorization"] == "Bearer aisoc_wl_" + "ab" * 24
    assert set(json.loads(request.content)) == {"event_type", "content"}


async def test_no_credential_is_an_error_before_anything_is_sent(captured: list[httpx.Request], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", "")
    timeline_client.get_settings.cache_clear()
    with pytest.raises(timeline_client.TimelineClientError):
        await timeline_client.post_timeline_event(
            case_id=uuid.uuid4(), tenant_id=uuid.uuid4(), event_type="chatops.verify.prompted", content="x"
        )
    assert captured == []
