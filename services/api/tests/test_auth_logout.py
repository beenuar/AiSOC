"""Logout exists, and it revokes — not just forgets — the session (#2150).

The auth module's docstring promised "login, refresh, logout" from the
beginning; the console shipped a client-side token clear that nothing could
reach, and no server route existed at all. Clearing localStorage alone would
leave every refresh token mintable for its full lifetime, so the route's
contract is the account-wide ``sessions_revoked_at`` watermark — the same
primitive a password reset uses, already enforced by the refresh path.

The second test drives the real ``/auth/refresh`` handler with a real signed
token: minted before the watermark it must refuse exactly as a revoked
session ("Session revoked", 401), and the control proves the same token
mints a session when no watermark is set — so the pair fails if logout ever
degrades into a client-side-only gesture again.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from app.api.v1.endpoints.auth import RefreshRequest, logout, refresh_token
from app.core.security import create_refresh_token
from fastapi import HTTPException


def _db(scalar_result: Any = None) -> MagicMock:
    db = MagicMock()
    executed: list[Any] = []
    db.executed = executed

    async def _execute(clause: Any, *args: Any, **kwargs: Any) -> MagicMock:
        executed.append(clause)
        result = MagicMock()
        result.scalar_one_or_none = MagicMock(return_value=scalar_result)
        return result

    db.execute = AsyncMock(side_effect=_execute)
    db.commit = AsyncMock()
    return db


def _session_principal(user_id: uuid.UUID) -> SimpleNamespace:
    return SimpleNamespace(user_id=user_id, auth_method=lambda: "session")


@pytest.mark.asyncio
async def test_logout_writes_the_revocation_watermark_for_the_caller() -> None:
    user_id = uuid.uuid4()
    db = _db()

    await logout(current_user=_session_principal(user_id), db=db)

    assert len(db.executed) == 1
    statement = db.executed[0]
    compiled = statement.compile()
    sql = str(compiled).lower()
    assert "update users" in sql
    assert "sessions_revoked_at" in sql
    assert compiled.params["id_1"] == user_id
    revoked_at = compiled.params["sessions_revoked_at"]
    assert isinstance(revoked_at, datetime)
    assert abs((datetime.now(UTC) - revoked_at).total_seconds()) < 5
    db.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_bearer_key_cannot_end_its_owners_sessions() -> None:
    """Logout is session lifecycle, so it takes the interactive-session
    funnel the passkey and MFA routes take: a scoped API key must not be
    able to revoke its owner's every session (revocation-as-DoS), and a
    workload principal has no console session to end. Refused 403 with
    nothing written — the control half is the watermark test above, whose
    session principal passes the same funnel."""
    db = _db()
    key_principal = SimpleNamespace(user_id=uuid.uuid4(), auth_method=lambda: "api_key")

    with pytest.raises(HTTPException) as exc:
        await logout(current_user=key_principal, db=db)

    assert exc.value.status_code == 403
    assert db.executed == []
    db.commit.assert_not_awaited()


def _account(*, revoked_at: datetime | None) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role="analyst",
        email="analyst@example.com",
        is_active=True,
        sessions_revoked_at=revoked_at,
    )


def _token_for(account: SimpleNamespace) -> str:
    return create_refresh_token(
        {
            "sub": str(account.id),
            "tenant_id": str(account.tenant_id),
            "role": account.role,
            "email": account.email,
        }
    )


@pytest.mark.asyncio
async def test_a_refresh_token_minted_before_logout_is_refused() -> None:
    account = _account(revoked_at=None)
    token = _token_for(account)
    # Logout happens strictly after the token's iat.
    account.sessions_revoked_at = datetime.now(UTC) + timedelta(seconds=5)

    with pytest.raises(HTTPException) as exc:
        await refresh_token(request=RefreshRequest(refresh_token=token), db=_db(account))

    assert exc.value.status_code == 401
    assert exc.value.detail == "Session revoked"


@pytest.mark.asyncio
async def test_the_same_token_mints_a_session_when_no_logout_happened() -> None:
    """Negative control: the refusal above is the watermark, not the token."""
    account = _account(revoked_at=None)
    token = _token_for(account)

    response = await refresh_token(request=RefreshRequest(refresh_token=token), db=_db(account))

    assert response.access_token
    assert response.refresh_token
