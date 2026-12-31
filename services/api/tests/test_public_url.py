"""One setting, ``AISOC_PUBLIC_URL``, decides every address a user's browser,
an identity provider or a notification link has to reach.

AiSOC is deployed by people on their own machines and clouds, reached by a
private IP, an internal hostname or a public domain. Before this setting an
install had to agree on a console URL, a CORS allow-list, passkey origins, a
passkey relying-party ID and an OAuth callback base separately, and every one
of them defaulted to ``localhost``: a cloud install that missed one sent links
to ``http://localhost:3000`` and offered passkeys that could never work.

These tests read the settings the way a deployment does, from the process
environment, because whether a value was *configured* or merely *defaulted*
is the thing the derivation and the production refusal depend on.
"""

from __future__ import annotations

import pytest
from app.core.config import Settings, console_base_url, public_url_warnings, warn_if_insecure_defaults

_PUBLIC_URL_NAMES = (
    "AISOC_PUBLIC_URL",
    "CONSOLE_PUBLIC_BASE_URL",
    "AISOC_CONSOLE_URL",
    "CORS_ORIGINS",
    "PASSKEY_RP_ID",
    "PASSKEY_RP_ORIGINS",
    "OAUTH_PUBLIC_BASE_URL",
)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch):
    for name in _PUBLIC_URL_NAMES:
        monkeypatch.delenv(name, raising=False)

    def _load(**values: str) -> Settings:
        for name, value in values.items():
            monkeypatch.setenv(name, value)
        return Settings(_env_file=None)  # type: ignore[call-arg]

    return _load


def test_one_public_url_sets_every_browser_facing_address(env) -> None:
    s = env(AISOC_PUBLIC_URL="https://soc.corp.example")

    assert console_base_url(s) == "https://soc.corp.example"
    assert s.CORS_ORIGINS == ["https://soc.corp.example"]
    assert s.PASSKEY_RP_ORIGINS == ["https://soc.corp.example"]
    assert s.PASSKEY_RP_ID == "soc.corp.example"
    assert s.OAUTH_PUBLIC_BASE_URL == "https://soc.corp.example"


def test_an_install_reached_by_ip_and_by_name_accepts_both(env) -> None:
    """Internal installs are often opened by IP and by an internal hostname."""
    s = env(AISOC_PUBLIC_URL="https://10.20.0.5, https://aisoc.corp.internal/")

    assert console_base_url(s) == "https://10.20.0.5"
    assert s.CORS_ORIGINS == ["https://10.20.0.5", "https://aisoc.corp.internal"]
    # WebAuthn binds a credential to a domain; an IP origin can never complete
    # a ceremony, so it is not offered as one.
    assert s.PASSKEY_RP_ORIGINS == ["https://aisoc.corp.internal"]
    assert s.PASSKEY_RP_ID == "aisoc.corp.internal"


def test_an_install_reached_only_by_ip_has_no_passkey_relying_party(env) -> None:
    s = env(AISOC_PUBLIC_URL="https://192.0.2.10:8443")

    assert console_base_url(s) == "https://192.0.2.10:8443"
    assert s.PASSKEY_RP_ID == ""
    assert s.PASSKEY_RP_ORIGINS == []


def test_a_setting_configured_on_its_own_wins_over_the_derived_value(env) -> None:
    s = env(
        AISOC_PUBLIC_URL="https://soc.corp.example",
        CORS_ORIGINS="https://soc.corp.example,https://tools.corp.example",
        PASSKEY_RP_ID="corp.example",
        AISOC_CONSOLE_URL="https://console.corp.example",
    )

    assert s.CORS_ORIGINS == ["https://soc.corp.example", "https://tools.corp.example"]
    assert s.PASSKEY_RP_ID == "corp.example"
    assert console_base_url(s) == "https://console.corp.example"


@pytest.mark.parametrize(
    "value",
    [
        "soc.corp.example",  # no scheme: a browser origin always has one
        "ftp://soc.corp.example",
        "https://soc.corp.example/console",  # an origin has no path
        "https://user@soc.corp.example",
    ],
)
def test_a_value_that_is_not_an_origin_is_refused_by_name(env, value: str) -> None:
    with pytest.raises(ValueError, match="AISOC_PUBLIC_URL"):
        env(AISOC_PUBLIC_URL=value)


def test_production_warns_when_nothing_says_where_the_console_is(env) -> None:
    """A Kubernetes or cloud install that sets no address would otherwise
    start, then mail and post links to ``http://localhost:3000``, silently."""
    s = env(ENVIRONMENT="production")

    assert any("AISOC_PUBLIC_URL" in m for m in public_url_warnings(s))


def test_a_missing_address_does_not_stop_production_booting(env) -> None:
    """Broken links are not an insecure default: CORS without an address
    admits only loopback, which is the restrictive direction. Refusing to boot
    would also make the address a "secret" to the production overlay's
    published-value preflight, which it is not."""
    s = env(ENVIRONMENT="production")

    assert not any("AISOC_PUBLIC_URL" in m for m in warn_if_insecure_defaults(s))


def test_production_accepts_an_address_that_was_configured_even_if_it_is_loopback(env) -> None:
    """``make up`` on a laptop names ``http://localhost:3000`` on purpose."""
    s = env(ENVIRONMENT="production", AISOC_PUBLIC_URL="http://localhost:3000")

    assert public_url_warnings(s) == []


def test_production_accepts_the_older_console_url_setting(env) -> None:
    s = env(ENVIRONMENT="production", AISOC_CONSOLE_URL="https://soc.corp.example")

    assert public_url_warnings(s) == []


def test_development_does_not_warn(env) -> None:
    s = env(ENVIRONMENT="development")

    assert public_url_warnings(s) == []


@pytest.mark.asyncio
async def test_a_passkey_ceremony_on_an_ip_only_install_says_why_it_cannot_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Through the real route: an IP-only install has no relying party, and a
    ceremony started anyway would fail in the browser with an opaque
    SecurityError. The API refuses first, and says what would fix it."""
    import httpx
    from app.api.v1.endpoints import passkeys
    from app.main import create_application

    monkeypatch.setattr(passkeys.settings, "PASSKEY_RP_ID", "")
    app = create_application()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        response = await client.post("/api/v1/passkeys/authenticate/begin", json={})

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "domain name" in detail and "AISOC_PUBLIC_URL" in detail


def test_the_first_admin_is_told_to_sign_in_at_the_install_address(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.scripts.bootstrap_admin import console_address

    monkeypatch.delenv("AISOC_CONSOLE_URL", raising=False)
    monkeypatch.setenv("AISOC_PUBLIC_URL", "https://10.20.0.5/")
    assert console_address() == "https://10.20.0.5"
    monkeypatch.delenv("AISOC_PUBLIC_URL")
    assert console_address() == "http://localhost:3000"


def test_a_setting_passed_empty_counts_as_not_set(env) -> None:
    """Compose and Helm pass ``${VAR:-}``: an empty value is the operator not
    choosing, and must not switch the derived value off."""
    s = env(
        AISOC_PUBLIC_URL="https://aisoc.corp.internal",
        PASSKEY_RP_ID="",
        PASSKEY_RP_ORIGINS="",
        CORS_ORIGINS="",
        AISOC_CONSOLE_URL="",
    )

    assert s.PASSKEY_RP_ID == "aisoc.corp.internal"
    assert s.PASSKEY_RP_ORIGINS == ["https://aisoc.corp.internal"]
    assert s.CORS_ORIGINS == ["https://aisoc.corp.internal"]
    assert console_base_url(s) == "https://aisoc.corp.internal"
