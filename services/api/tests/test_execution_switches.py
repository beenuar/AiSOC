"""How the deployment mode and a tenant's switch combine."""

from __future__ import annotations

import pytest
from app.services.execution_switches import deployment_mode, resolve


@pytest.mark.parametrize(
    ("mode", "tenant", "expected"),
    [
        ("off", None, False),
        ("off", True, False),
        ("off", False, False),
        ("on", None, True),
        ("on", True, True),
        ("on", False, False),
        ("per-tenant", None, False),
        ("per-tenant", True, True),
        ("per-tenant", False, False),
    ],
)
def test_the_mode_table(mode: str, tenant: bool | None, expected: bool) -> None:
    assert resolve(mode, tenant) is expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "mode"),
    [("", "off"), ("0", "off"), ("1", "on"), ("TRUE", "on"), ("per-tenant", "per-tenant"), ("per_tenant", "per-tenant"), ("maybe", "off")],
)
def test_the_variable_parses_to_a_mode_and_anything_else_is_off(monkeypatch: pytest.MonkeyPatch, raw: str, mode: str) -> None:
    monkeypatch.setenv("AISOC_SIEM_WRITEBACK_EXECUTE", raw)
    assert deployment_mode("siem_writeback_execute") == mode
