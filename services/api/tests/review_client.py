"""Exercise review decisions through the app with the live suite's database."""

from __future__ import annotations

import uuid

import httpx
import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.db import database, rls
from app.main import create_application
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker


def review_client(monkeypatch: pytest.MonkeyPatch, db: AsyncSession, tenant: uuid.UUID, reviewer: uuid.UUID) -> httpx.AsyncClient:
    # Share the test engine, never the fixture session. The request must
    # establish its own write context after the fixture has committed.
    sessions = async_sessionmaker(db.bind, expire_on_commit=False)
    for module in (database, rls):
        monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
    app = create_application()
    principal = CurrentUser(reviewer, tenant, "admin", f"reviewer-{reviewer.hex}@example.com")
    app.dependency_overrides[get_current_user] = lambda: principal
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver/api/v1/")
