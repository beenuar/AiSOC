"""Production refuses to boot on a datastore password this repository publishes.

``docker-compose.yml`` defaults ENVIRONMENT to production and falls back to
literal passwords (``${AISOC_APP_DB_PASSWORD:-aisoc_app_dev_secret}`` and
friends) when ``.env`` has none. Only ``docker-compose.prod.yml`` runs a
preflight, so a base stack started without ``make env`` served production on
credentials anyone can read here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from app.core.config import (
    PUBLISHED_DATASTORE_PASSWORDS,
    InsecureProductionDefaultsError,
    Settings,
    enforce_secure_defaults,
    warn_if_insecure_defaults,
)

REPO = Path(__file__).resolve().parents[3]


def _settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "ENVIRONMENT": "production",
        "DATABASE_URL": "postgresql+asyncpg://aisoc_app:Real-Generated-1@postgres:5432/aisoc?sslmode=require",
        "REDIS_URL": "redis://:Real-Generated-2@redis:6379/0",
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


def test_every_compose_password_fallback_is_known() -> None:
    compose = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    fallbacks = set(re.findall(r"\$\{[A-Z_]*PASSWORD:-([^}]+)\}", compose))
    assert fallbacks, "docker-compose.yml publishes no password fallback; this test has nothing to compare"
    assert fallbacks <= PUBLISHED_DATASTORE_PASSWORDS, fallbacks - PUBLISHED_DATASTORE_PASSWORDS


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
@pytest.mark.parametrize(
    ("override", "name"),
    [
        ({"DATABASE_URL": "postgresql+asyncpg://aisoc_app:aisoc_app_dev_secret@postgres:5432/aisoc?sslmode=require"}, "DATABASE_URL"),
        ({"REDIS_URL": "redis://:redis_dev_secret@redis:6379/0"}, "REDIS_URL"),
        ({"CLICKHOUSE_PASSWORD": "clickhouse_dev_secret"}, "CLICKHOUSE_PASSWORD"),
    ],
)
def test_a_published_password_is_named(override: dict[str, object], name: str) -> None:
    msgs = [m for m in warn_if_insecure_defaults(_settings(**override)) if "published in docker-compose.yml" in m]
    assert len(msgs) == 1 and msgs[0].startswith(name)
    # The variable name is the actionable part. The password itself must not
    # be echoed into a message that is logged (CodeQL flagged the first
    # version of this warning for exactly that).
    assert not any(p in msgs[0] for p in PUBLISHED_DATASTORE_PASSWORDS)


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
def test_production_refuses_to_boot_on_one() -> None:
    s = _settings(REDIS_URL="redis://:redis_dev_secret@redis:6379/0")
    with pytest.raises(InsecureProductionDefaultsError, match="REDIS_URL uses a password published"):
        enforce_secure_defaults(s)


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
def test_generated_passwords_raise_nothing_about_datastores() -> None:
    assert [m for m in warn_if_insecure_defaults(_settings()) if "published in docker-compose.yml" in m] == []


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
def test_development_is_left_alone() -> None:
    s = _settings(ENVIRONMENT="development", REDIS_URL="redis://:redis_dev_secret@redis:6379/0")
    assert [m for m in warn_if_insecure_defaults(s) if "published in docker-compose.yml" in m] == []
