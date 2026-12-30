"""The weekly digest validates its reporting window before querying the database."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints import reports
from app.db.database import get_db
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession

PATH = "/api/v1/reports/digest/weekly"


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(reports.router, prefix="/api/v1")
    user = CurrentUser(uuid.uuid4(), uuid.uuid4(), "admin", "reader@example.test")
    app.dependency_overrides[get_current_user] = lambda: user

    # An unbound session is enough. Invalid windows must never execute a query.
    def _session() -> AsyncSession:
        return AsyncSession()

    app.dependency_overrides[get_db] = _session
    return TestClient(app)


@pytest.mark.parametrize(
    ("params", "field"),
    [
        ({"period_start": "2026-01-01T00:00:00", "period_end": "2026-01-08T00:00:00Z"}, "period_start"),
        ({"period_start": "2026-01-01T00:00:00Z", "period_end": "2026-01-08T00:00:00"}, "period_end"),
    ],
)
def test_digest_requires_a_timezone(client: TestClient, params: dict[str, str], field: str) -> None:
    response = client.get(PATH, params=params)
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["query", field]


def test_digest_checks_the_implicit_end(client: TestClient) -> None:
    tomorrow = datetime.now(UTC) + timedelta(days=1)
    response = client.get(PATH, params={"period_start": tomorrow.isoformat()})
    assert response.status_code == 400
    assert response.json()["detail"] == "period_start must be earlier than period_end"


def test_digest_compares_offset_timestamps_as_instants(client: TestClient) -> None:
    response = client.get(PATH, params={"period_start": "2026-01-05T00:00:00-03:00", "period_end": "2026-01-05T03:00:00Z"})
    assert response.status_code == 400
