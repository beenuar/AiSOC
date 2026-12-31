"""The Kubernetes installer's secret is complete, separates the two roles,
and never rotates what an install already has.

`scripts/k8s_secrets.py` builds the `aisoc-secrets` Secret the chart reads
with `envFrom`. Its generated values come from `ensure_env.GENERATED`, the
same table `make env` fills, so a secret added for Compose reaches
Kubernetes without a second list to remember.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


k8s = _load("k8s_secrets")
ensure_env = _load("ensure_env")

DB = {
    "db_host": "aisoc.abc.eu-west-1.rds.amazonaws.com",
    "db_port": 5432,
    "db_name": "aisoc",
    "owner_user": "aisoc",
    "owner_password": "own/er:p@ss",
    "redis_url": "rediss://:r3dis@redis.internal:6380/0",
}


def test_every_generated_secret_is_present_and_non_empty():
    data = k8s.build(**DB)
    for key in ensure_env.GENERATED:
        if key in k8s.NOT_FOR_KUBERNETES:
            continue
        assert data.get(key), f"{key} is generated for Compose but missing from the Kubernetes secret"


def test_runtime_and_migration_urls_use_different_roles_and_require_tls():
    data = k8s.build(**DB)
    runtime = urlsplit(data["DATABASE_URL"])
    migration = urlsplit(data["DATABASE_MIGRATION_URL"])
    assert runtime.username == "aisoc_app"
    assert unquote(runtime.password or "") == data["AISOC_APP_DB_PASSWORD"]
    assert migration.username == "aisoc"
    assert unquote(migration.password or "") == "own/er:p@ss"
    assert "sslmode=require" in runtime.query and "sslmode=require" in migration.query
    assert runtime.hostname == DB["db_host"]


def test_the_kebab_case_ueba_url_is_the_runtime_role_without_sslmode():
    data = k8s.build(**DB)
    assert urlsplit(data["database-url"]).username == "aisoc_app"
    assert "sslmode" not in data["database-url"]


def test_workload_identities_are_declared_for_the_generated_credentials():
    data = k8s.build(**DB)
    declared = data[ensure_env.DECLARATIONS_KEY]
    for service in ensure_env.WORKLOAD_CREDENTIALS:
        assert declared.count(f"{service}:") == 1
    assert data[ensure_env.SHARED_MODE_KEY] == "refuse"


def test_an_existing_secret_is_kept_and_only_gaps_are_filled():
    first = k8s.build(**DB)
    kept = dict(first)
    del kept["METRICS_TOKEN"]
    second = k8s.build(existing=kept, **DB)
    for key, value in kept.items():
        if key not in k8s.ALWAYS_FROM_INPUTS:
            assert second[key] == value, f"{key} was rotated on a re-run"
    assert second["METRICS_TOKEN"]
    assert second["SECRET_KEY"] == first["SECRET_KEY"]


def test_a_changed_database_password_is_applied_on_a_re_run():
    first = k8s.build(**DB)
    moved = k8s.build(existing=first, **{**DB, "owner_password": "rotated"})
    assert unquote(urlsplit(moved["DATABASE_MIGRATION_URL"]).password or "") == "rotated"
    assert moved["AISOC_APP_DB_PASSWORD"] == first["AISOC_APP_DB_PASSWORD"]


@pytest.mark.parametrize("missing", ["db_host", "owner_password", "redis_url"])
def test_a_missing_input_is_refused(missing):
    with pytest.raises(ValueError, match=missing):
        k8s.build(**{**DB, missing: ""})


def test_the_manifest_is_a_secret_named_for_the_chart():
    manifest = k8s.manifest(k8s.build(**DB), namespace="aisoc")
    assert manifest["kind"] == "Secret"
    assert manifest["metadata"] == {"name": "aisoc-secrets", "namespace": "aisoc"}
    assert set(manifest["stringData"]) == set(k8s.build(**DB))
