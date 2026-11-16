"""Batch C: purple-team triggers (caldera run / atomic run) require a mutation role.

run_caldera_operation starts a real adversary-emulation operation against live
hosts; run_atomic records an execution. Neither may be triggered by a viewer.
"""

from __future__ import annotations

import pathlib

import pytest
from fastapi import HTTPException

from app.security.tenant_scope import TenantPrincipal, require_mutation_role


def test_viewer_cannot_trigger():
    viewer = TenantPrincipal(tenant_ids=frozenset(), subject="console:u", role="viewer")
    with pytest.raises(HTTPException) as ei:
        require_mutation_role(viewer)
    assert ei.value.status_code == 403


def test_admin_can_trigger():
    admin = TenantPrincipal(tenant_ids=frozenset(), subject="console:u", role="admin")
    require_mutation_role(admin)  # must not raise


def test_gate_is_before_caldera_call():
    """The role gate must run before _caldera().start_operation (source-text)."""
    routes_src = pathlib.Path(__file__).resolve().parents[1] / "app" / "api" / "routes.py"
    text = routes_src.read_text()

    caldera = text[text.index("async def run_caldera_operation("):]
    assert caldera.index("require_mutation_role(principal)") < caldera.index("start_operation"), \
        "role gate must precede the Caldera call"

    atomic = text[text.index("async def run_atomic("):]
    assert atomic.index("require_mutation_role(principal)") < atomic.index("ExecutionOut"), \
        "role gate must precede response construction"
