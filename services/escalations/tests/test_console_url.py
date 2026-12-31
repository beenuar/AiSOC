"""Escalation cards link to the install's own console.

A cloud or Kubernetes install names its address once, in AISOC_PUBLIC_URL;
before it was read here, every escalation card on such an install linked to
http://localhost:3000, which no responder opening it on a phone can reach.
"""

import importlib

import pytest
from app import bridge


@pytest.fixture
def reload_bridge(monkeypatch: pytest.MonkeyPatch):
    def _reload(**env: str):
        for name in ("AISOC_CONSOLE_URL", "AISOC_PUBLIC_URL"):
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return importlib.reload(bridge)

    yield _reload
    monkeypatch.undo()
    importlib.reload(bridge)


def test_cards_link_to_the_install_address(reload_bridge) -> None:
    module = reload_bridge(AISOC_PUBLIC_URL="https://10.20.0.5/, https://aisoc.corp.internal")
    assert module.CONSOLE_URL == "https://10.20.0.5"


def test_an_explicit_console_url_wins(reload_bridge) -> None:
    module = reload_bridge(AISOC_PUBLIC_URL="https://10.20.0.5", AISOC_CONSOLE_URL="https://soc.corp.example")
    assert module.CONSOLE_URL == "https://soc.corp.example"


def test_an_unconfigured_install_links_to_its_own_local_console(reload_bridge) -> None:
    assert reload_bridge().CONSOLE_URL == "http://localhost:3000"
