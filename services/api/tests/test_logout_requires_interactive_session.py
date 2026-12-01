"""Logout refuses credentials that are not a signed-in session.

``POST /auth/logout`` ends every session for the calling account — it
*changes authentication state*, which is the surface
``require_interactive_session`` exists for. The plain identity dependency it
shipped with (#2150) admitted any authenticated principal, and an ``aisoc_``
API key resolves to its owner's id — so a key scoped to nothing more than
``alerts:read`` could have signed its owner out of every console session.
That is the passkeys lesson (GHSA-jfvq-94hv-4wrj): "the caller acts on their
own account" is a claim about *which* credentials, and a key somebody minted
a year ago is not the person at the console.

The first two tests drive the dependency with each credential type; the
third pins the route's wiring, so the dependency cannot be silently swapped
back to the plain identity one without failing here.
"""

from __future__ import annotations

import typing
import uuid

import pytest
from app.api.v1.deps import CurrentUser, require_interactive_session
from app.api.v1.endpoints.auth import logout
from fastapi import HTTPException
from fastapi.params import Depends as DependsParam


def _principal(*, scopes: list[str] | None) -> CurrentUser:
    return CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role="analyst",
        email="analyst@example.com",
        scopes=scopes,
    )


@pytest.mark.asyncio
async def test_an_api_key_cannot_log_its_owner_out() -> None:
    key_principal = _principal(scopes=["alerts:read"])
    assert key_principal.auth_method() == "api_key"

    with pytest.raises(HTTPException) as exc:
        await require_interactive_session(current_user=key_principal)

    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_a_console_session_is_admitted() -> None:
    session_principal = _principal(scopes=None)
    assert session_principal.auth_method() == "session"

    admitted = await require_interactive_session(current_user=session_principal)

    assert admitted is session_principal


def test_the_logout_route_declares_the_interactive_session_dependency() -> None:
    """The wiring, not just the dependency: ``logout``'s principal parameter
    must resolve through ``require_interactive_session``."""
    hints = typing.get_type_hints(logout, include_extras=True)
    metadata = typing.get_args(hints["current_user"])
    dependencies = [m.dependency for m in metadata if isinstance(m, DependsParam)]
    assert require_interactive_session in dependencies, (
        "POST /auth/logout no longer requires an interactive session; an API key could end its owner's console sessions again."
    )
