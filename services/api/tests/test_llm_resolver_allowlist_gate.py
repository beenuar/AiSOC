"""NC-4: tenant-contributed base_url must respect the host allowlist."""

from __future__ import annotations


def test_resolver_gates_tenant_base_url():
    import inspect

    from app.services import llm_resolver

    src = inspect.getsource(llm_resolver.resolve_llm_config)
    assert "is_host_allowed_for_airgap" in src, "NC-4 allowlist gate missing"
    assert "tenant_contributed_base_url" in src


def test_allowlist_helper_semantics():
    from app.core.airgap import is_host_allowed_for_airgap

    assert is_host_allowed_for_airgap("evil.example.com", ["llm.internal"]) is False
    assert is_host_allowed_for_airgap("llm.internal", ["llm.internal"]) is True
