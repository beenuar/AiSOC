"""Check attribution metadata on explicit audit events."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal
from app.services import audit
from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession


@pytest.mark.parametrize("method", ["service_token", "delegated_session", "workload", "api_key", "session"])
async def test_event_uses_the_recorded_principals_method(monkeypatch: pytest.MonkeyPatch, method: str) -> None:
    prefix = "fixture-prefix-" * 3 if method in {"api_key", "workload"} else None
    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role="api_service" if method == "service_token" else "soc_analyst",
        email="operator@example.test",
        scopes=["cases:write"] if prefix else None,
        api_key_prefix=prefix,
        workload_service="fixture" if method == "workload" else None,
        delegation_id=uuid.uuid4() if method == "delegated_session" else None,
    )
    request = Request({"type": "http", "headers": [(b"x-request-id", b"case-test")]})
    _record_authenticated_principal(request, principal)
    monkeypatch.setattr(audit, "_append_to_chain", AsyncMock())
    async with AsyncSession() as db:
        event = await audit.emit_audit(
            db=db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_email=principal.email,
            api_key_prefix=principal.api_key_prefix,
            action="cases:create",
            request=request,
        )
        assert event in db.new
        assert event.metadata_ is not None
        assert event.metadata_["request_id"] == "case-test"
        assert event.metadata_["auth_method"] == method
        if method == "api_key":
            assert prefix is not None and event.metadata_["api_key_prefix"] == prefix[:32]
        else:
            assert "api_key_prefix" not in event.metadata_


async def test_explicit_prefix_still_works_without_a_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "_append_to_chain", AsyncMock())
    async with AsyncSession() as db:
        event = await audit.emit_audit(db=db, tenant_id=uuid.uuid4(), action="cases:create", api_key_prefix="fixture")
        assert event.metadata_ == {"auth_method": "api_key", "api_key_prefix": "fixture"}


async def test_explicit_prefix_survives_a_principal_without_loaded_scopes(monkeypatch: pytest.MonkeyPatch) -> None:
    principal = CurrentUser(uuid.uuid4(), uuid.uuid4(), "admin", "operator@example.test", api_key_prefix="fixture")
    request = Request({"type": "http", "headers": []})
    _record_authenticated_principal(request, principal)
    monkeypatch.setattr(audit, "_append_to_chain", AsyncMock())
    async with AsyncSession() as db:
        event = await audit.emit_audit(
            db=db, tenant_id=principal.tenant_id, action="cases:create", request=request, api_key_prefix=principal.api_key_prefix
        )
        assert event.metadata_ == {"auth_method": "api_key", "api_key_prefix": "fixture"}
