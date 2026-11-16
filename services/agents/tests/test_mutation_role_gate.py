"""Batch C: agents triggers (investigation/hunt) require a mutation role.

A viewer's console token resolves tenant scope but must not start automated
investigations or natural-language hunts — both burn LLM/compute and run
queries against the tenant's data. Same property as SEC-1 on osquery-tls.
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


def test_platform_admin_can_trigger():
    pa = TenantPrincipal(tenant_ids=frozenset(), subject="console:u", role="platform_admin")
    require_mutation_role(pa)  # must not raise


def test_service_token_shape_is_refused():
    """role='' (service/dev-bypass shape) holds nothing and is refused."""
    svc = TenantPrincipal(tenant_ids=frozenset(), subject="svc", delegated=True, role="")
    with pytest.raises(HTTPException) as ei:
        require_mutation_role(svc)
    assert ei.value.status_code == 403


def test_gate_is_at_body_top_of_both_endpoints():
    """The gate must run before any state mutation or background dispatch.

    Source-text assertion (not inspect): importing app.api.router pulls the
    whole agents dependency graph, which is not available in the minimal test
    harness. The property is about line order in the file, so read it there.
    """
    router_src = pathlib.Path(__file__).resolve().parents[1] / "app" / "api" / "router.py"
    text = router_src.read_text()

    inv = text[text.index("async def start_investigation("):]
    assert inv.index("require_mutation_role(principal)") < inv.index("background_tasks.add_task"), \
        "gate must precede background dispatch"

    hunt = text[text.index("async def run_nl_hunt("):]
    assert hunt.index("require_mutation_role(principal)") < hunt.index("make_chat_model"), \
        "gate must precede LLM model construction"
