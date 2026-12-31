"""Tests for ``app.core.config``."""

from __future__ import annotations

import importlib

import pytest


@pytest.fixture(autouse=True)
def _reset_settings_cache(monkeypatch: pytest.MonkeyPatch):
    """
    ``get_settings`` is cached; each test needs a fresh import so the env
    overrides actually take effect.
    """
    from app.core import config as config_module

    config_module.get_settings.cache_clear()
    yield
    config_module.get_settings.cache_clear()


def test_defaults_are_safe_for_local_dev(monkeypatch: pytest.MonkeyPatch):
    """
    With no env vars set, the bot must still import — but signature
    verification must be disabled so we never accept unsigned Slack requests
    in production by accident.
    """
    for var in (
        "SLACK_BOT_TOKEN",
        "SLACK_SIGNING_SECRET",
        "AISOC_API_SERVICE_TOKEN",
        "AISOC_ACTIONS_SERVICE_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)

    from app.core.config import get_settings

    settings = get_settings()
    assert settings.SLACK_BOT_TOKEN == ""
    assert settings.SLACK_SIGNING_SECRET == ""
    assert settings.signature_verification_enabled is False
    assert settings.AISOC_API_BASE_URL.startswith("http")
    assert settings.AISOC_ACTIONS_BASE_URL.startswith("http")
    assert settings.AISOC_SLACK_BOT_PORT == 8089


def test_env_overrides_take_effect(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-1234")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "shhh")
    monkeypatch.setenv("AISOC_API_BASE_URL", "http://api.local:9000")
    monkeypatch.setenv("AISOC_ACTIONS_BASE_URL", "http://actions.local:9001")
    monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", "aisoc_api_key")
    monkeypatch.setenv("AISOC_ACTIONS_SERVICE_TOKEN", "aisoc_actions_key")
    monkeypatch.setenv("AISOC_DEFAULT_TENANT_ID", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setenv("AISOC_SLACK_BOT_PORT", "9090")

    from app.core import config as config_module

    importlib.reload(config_module)

    settings = config_module.get_settings()
    assert settings.SLACK_BOT_TOKEN == "xoxb-test-1234"
    assert settings.SLACK_SIGNING_SECRET == "shhh"
    assert settings.signature_verification_enabled is True
    assert settings.AISOC_API_BASE_URL == "http://api.local:9000"
    assert settings.AISOC_ACTIONS_BASE_URL == "http://actions.local:9001"
    assert settings.AISOC_API_SERVICE_TOKEN == "aisoc_api_key"
    assert settings.AISOC_ACTIONS_SERVICE_TOKEN == "aisoc_actions_key"
    assert settings.AISOC_DEFAULT_TENANT_ID == "11111111-2222-3333-4444-555555555555"
    assert settings.AISOC_SLACK_BOT_PORT == 9090


def test_the_process_listens_on_the_configured_port(monkeypatch: pytest.MonkeyPatch) -> None:
    """`python -m app` hands AISOC_SLACK_BOT_PORT to uvicorn.

    The image's command used to fix the port at 8089, so this setting, which
    the README and the compose file set, changed nothing.
    """
    import app.__main__ as entry
    from app.core import config as config_module

    calls: list[dict] = []
    monkeypatch.setenv("AISOC_SLACK_BOT_PORT", "9191")
    if hasattr(config_module.get_settings, "cache_clear"):
        config_module.get_settings.cache_clear()
    monkeypatch.setattr(entry.uvicorn, "run", lambda app, **kwargs: calls.append({"app": app, **kwargs}))

    entry.main()

    assert calls == [{"app": "app.main:app", "host": "0.0.0.0", "port": 9191}]  # noqa: S104
    if hasattr(config_module.get_settings, "cache_clear"):
        config_module.get_settings.cache_clear()


def test_case_links_use_the_install_address_when_no_web_url_is_set(monkeypatch: pytest.MonkeyPatch):
    """A cloud or Kubernetes install names its address once, in
    AISOC_PUBLIC_URL; a case card must not link to localhost there."""
    monkeypatch.delenv("AISOC_WEB_BASE_URL", raising=False)
    monkeypatch.setenv("AISOC_PUBLIC_URL", "https://10.20.0.5/, https://aisoc.corp.internal")
    from app.core.config import get_settings

    assert get_settings().AISOC_WEB_BASE_URL == "https://10.20.0.5"


def test_an_explicit_web_url_wins_over_the_install_address(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AISOC_PUBLIC_URL", "https://10.20.0.5")
    monkeypatch.setenv("AISOC_WEB_BASE_URL", "https://soc.corp.example")
    from app.core.config import get_settings

    assert get_settings().AISOC_WEB_BASE_URL == "https://soc.corp.example"
