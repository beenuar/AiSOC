"""The content sweep's connector query names columns the model has (#2158).

``run_once`` selected on ``Connector.enabled`` while the model declares
``is_enabled`` — SQLAlchemy raises ``AttributeError`` at expression-build
time, so every scheduled sweep died before reaching the database and the
inventory silently never refreshed. Nothing caught it because the worker's
query was never executed by a test: reported by @alexmateescu, carried with
this regression, which drives ``run_once`` through a stubbed session so the
select must *build* and *execute* — on the pre-fix tree the first test dies
with the production ``AttributeError`` before the session sees anything.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from app.models.connector import Connector
from app.workers import siem_content_sweep


def _session_factory(rows: list[Any]) -> MagicMock:
    session = MagicMock()
    result = MagicMock()
    result.scalars = MagicMock(return_value=MagicMock(all=MagicMock(return_value=rows)))
    session.execute = AsyncMock(return_value=result)
    session.commit = AsyncMock()
    session.rollback = AsyncMock()
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=session)
    ctx.__aexit__ = AsyncMock(return_value=False)
    factory = MagicMock(return_value=ctx)
    factory.session = session
    return factory


@pytest.mark.asyncio
async def test_the_sweep_query_builds_and_executes() -> None:
    factory = _session_factory([])

    with patch.object(siem_content_sweep, "AsyncSessionLocal", factory):
        summary = await siem_content_sweep.run_once()

    factory.session.execute.assert_awaited_once()
    assert summary == {"tenants": 0, "sources_ok": 0, "sources_error": 0}


def test_the_query_filters_on_a_column_the_model_declares() -> None:
    """The defect was a name, so the pin is the name: the worker's module
    source references ``is_enabled`` and the model declares it; a rename on
    either side fails here rather than at the next scheduled tick."""
    import inspect

    source = inspect.getsource(siem_content_sweep)
    assert "Connector.is_enabled" in source
    assert "Connector.enabled.is_" not in source
    assert hasattr(Connector, "is_enabled")
