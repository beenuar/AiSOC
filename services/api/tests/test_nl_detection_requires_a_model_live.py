"""Detection drafting says so when it has no model, and stores nothing.

`/nl-detection/translate` and `/nl-detection/propose` used to answer "no model
reachable" with a fixed process-creation template carrying a literal
``<KEYWORD>`` placeholder, labelled ``model_used: "template"``. On `/propose`
the fixtures are derived from the rule's own selection, so the placeholder
rule passed its own evaluation and was committed as an ``eval_passed``
proposal under the analyst's description: a rule nobody wrote, stored as one
the AI did.

These tests go through the real router, the real permission dependency and,
for `/propose`, a real Postgres session. The model is absent the way it is on
a deployment with no provider key: ``resolve_api_key`` returns nothing. The
502 case reaches a real socket that refuses the connection.
"""

from __future__ import annotations

import os
import socket
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints import nl_detection
from app.db.database import get_db
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
TENANT = uuid.UUID("0e7a0000-0000-0000-0000-0000000026a1")
DESCRIPTION = "Encoded PowerShell launched by an Office process"


def _user(role: str) -> CurrentUser:
    return CurrentUser(user_id=uuid.uuid4(), tenant_id=TENANT, role=role, email=f"{role}@tenant.example")


def _app(role: str, db: Any = None) -> FastAPI:
    app = FastAPI()
    app.include_router(nl_detection.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: _user(role)
    if db is not None:

        async def _db() -> AsyncIterator[Any]:
            await bind_tenant(db, TENANT)
            yield db

        app.dependency_overrides[get_db] = _db
    return app


async def _post(app: FastAPI, path: str, body: dict[str, Any]) -> Any:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(path, json=body)


@pytest.fixture
def no_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nl_detection, "resolve_api_key", lambda _model: None)


@pytest.mark.asyncio
async def test_translate_without_a_model_is_503_and_drafts_nothing(no_model: None) -> None:
    response = await _post(_app("threat_hunter"), "/api/v1/nl-detection/translate", {"description": DESCRIPTION})
    assert response.status_code == 503, response.text
    body = response.json()
    assert "No model is configured" in body["detail"]
    assert "sigma" not in body and "<KEYWORD>" not in response.text


@pytest.mark.asyncio
async def test_a_failed_model_call_is_502(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Nothing listens on `port` once the socket closes: a real refused connection.
    monkeypatch.setattr(nl_detection, "resolve_api_key", lambda _model: "test-key")
    monkeypatch.setattr(nl_detection, "chat_completions_url", lambda _model: f"http://127.0.0.1:{port}/v1/chat/completions")
    response = await _post(_app("threat_hunter"), "/api/v1/nl-detection/translate", {"description": DESCRIPTION})
    assert response.status_code == 502, response.text
    assert "<KEYWORD>" not in response.text


@pytest_asyncio.fixture
async def db() -> AsyncIterator[AsyncSession]:
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    engine = create_async_engine(DSN)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if REQUIRED:
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered at DATABASE_URL: {exc}")
        pytest.skip(f"no database at DATABASE_URL ({type(exc).__name__})")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        await session.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'NL detection live', 'nl-detection-live') ON CONFLICT (id) DO NOTHING"),
            {"id": TENANT},
        )
        await session.commit()
        yield session
        await session.rollback()
        await bind_tenant(session, TENANT)
        await session.execute(text("DELETE FROM detection_rule_proposals WHERE tenant_id = :t"), {"t": TENANT})
        await session.commit()
    await engine.dispose()


async def _proposals(session: AsyncSession) -> int:
    result = await session.execute(text("SELECT count(*) FROM detection_rule_proposals WHERE tenant_id = :t"), {"t": TENANT})
    return int(result.scalar_one())


@pytest.mark.asyncio
async def test_propose_without_a_model_stores_no_proposal(no_model: None, db: AsyncSession) -> None:
    before = await _proposals(db)
    response = await _post(_app("threat_hunter", db), "/api/v1/nl-detection/propose", {"description": DESCRIPTION})
    assert response.status_code == 503, response.text
    assert await _proposals(db) == before, "a proposal was stored although no model drafted anything"
