#!/usr/bin/env python3
"""Build the `aisoc-secrets` Secret for a Kubernetes install.

The Helm chart reads every service's credentials `envFrom` a Secret it does
not create (secret material does not belong in a Helm release record). This
script writes that Secret for the cloud Kubernetes installer,
`infra/cloud/kubernetes/install.sh`, from two sources:

* the generated values in `ensure_env.GENERATED`, the same table `make env`
  fills for Compose, so a secret added there reaches Kubernetes with no second
  list to keep in step; and
* the managed database and Redis the cloud template created, which only the
  installer knows.

Re-running it never rotates a value the install already has. Signing keys,
service tokens and the runtime role's password are read back from the live
Secret and kept; only the connection URLs follow the inputs, so a rotated
database password is applied. Rotating a generated secret is a deliberate
operator act, not a side effect of re-running an installer.

Passwords are read from environment variables, never from the command line,
which other users of the machine can see.

    AISOC_DB_OWNER_PASSWORD=... AISOC_REDIS_URL=... \\
      python3 scripts/k8s_secrets.py --namespace aisoc --db-host HOST \\
        [--existing live-secret.json] > secret.json
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

_HERE = Path(__file__).resolve().parent


def _ensure_env():
    spec = importlib.util.spec_from_file_location("ensure_env", _HERE / "ensure_env.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("ensure_env", module)
    spec.loader.exec_module(module)
    return module


ensure_env = _ensure_env()

SECRET_NAME = "aisoc-secrets"
RUNTIME_ROLE = "aisoc_app"

#: Generated for Compose's own containers and meaningless here: services
#: reach Redis through REDIS_URL, which carries the managed instance's password.
NOT_FOR_KUBERNETES = frozenset({"REDIS_PASSWORD"})

#: Written from the inputs on every run, never kept from the live Secret.
ALWAYS_FROM_INPUTS = frozenset({"DATABASE_URL", "database-url", "DATABASE_MIGRATION_URL", "POSTGRES_PASSWORD", "REDIS_URL"})


def _dsn(user: str, password: str, host: str, port: int, name: str, *, tls: bool) -> str:
    query = "?sslmode=require" if tls else ""
    return f"postgresql+asyncpg://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{name}{query}"


def build(
    *,
    db_host: str,
    owner_password: str,
    redis_url: str,
    db_port: int = 5432,
    db_name: str = "aisoc",
    owner_user: str = "aisoc",
    existing: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return the Secret's data as plain strings."""
    for name, value in (("db_host", db_host), ("owner_password", owner_password), ("redis_url", redis_url)):
        if not str(value).strip():
            raise ValueError(f"{name} is required to build {SECRET_NAME}")

    kept = {k: v for k, v in (existing or {}).items() if v and k not in ALWAYS_FROM_INPUTS}
    data: dict[str, str] = {}
    for key, (generator, _why) in ensure_env.GENERATED.items():
        if key in NOT_FOR_KUBERNETES:
            continue
        data[key] = kept.get(key) or generator()
    # Anything else the live Secret carries (an operator's own LLM key, say)
    # stays: this script owns the keys it writes, not the whole Secret.
    for key, value in kept.items():
        data.setdefault(key, value)

    app_password = data["AISOC_APP_DB_PASSWORD"]
    data["POSTGRES_PASSWORD"] = owner_password
    data["DATABASE_URL"] = _dsn(RUNTIME_ROLE, app_password, db_host, db_port, db_name, tls=True)
    # UEBA maps this key explicitly, and its asyncpg path takes no sslmode
    # parameter (apps/docs/docs/deployment/kubernetes.md).
    data["database-url"] = _dsn(RUNTIME_ROLE, app_password, db_host, db_port, db_name, tls=False)
    data["DATABASE_MIGRATION_URL"] = _dsn(owner_user, owner_password, db_host, db_port, db_name, tls=True)
    data["REDIS_URL"] = redis_url
    # The chart's own Kafka StatefulSet is cleartext inside the cluster, and
    # realtime refuses cleartext security telemetry unless told otherwise.
    data.setdefault("AISOC_ALLOW_CLEARTEXT_KAFKA", "1")

    as_env = "".join(f"{k}={v}\n" for k, v in data.items() if "-" not in k)
    for key, (value, _why) in ensure_env.derived_changes(as_env).items():
        data[key] = value
    return data


def manifest(data: dict[str, str], *, namespace: str) -> dict[str, object]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {"name": SECRET_NAME, "namespace": namespace},
        "stringData": dict(sorted(data.items())),
    }


def read_existing(path: Path) -> dict[str, str]:
    """Decode a `kubectl get secret -o json` document; empty if there is none."""
    if not path.is_file() or not path.read_text(encoding="utf-8").strip():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    return {k: base64.b64decode(v).decode("utf-8") for k, v in (doc.get("data") or {}).items()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Write the {SECRET_NAME} Secret for a Kubernetes install.")
    parser.add_argument("--namespace", default="aisoc")
    parser.add_argument("--db-host", required=True)
    parser.add_argument("--db-port", type=int, default=5432)
    parser.add_argument("--db-name", default="aisoc")
    parser.add_argument("--owner-user", default="aisoc")
    parser.add_argument("--existing", type=Path, default=None, help="the live Secret, as `kubectl get secret -o json`")
    args = parser.parse_args(argv)

    try:
        data = build(
            db_host=args.db_host,
            db_port=args.db_port,
            db_name=args.db_name,
            owner_user=args.owner_user,
            owner_password=os.environ.get("AISOC_DB_OWNER_PASSWORD", ""),
            redis_url=os.environ.get("AISOC_REDIS_URL", ""),
            existing=read_existing(args.existing) if args.existing else None,
        )
    except ValueError as exc:
        print(f"k8s_secrets: {exc} (passwords come from AISOC_DB_OWNER_PASSWORD and AISOC_REDIS_URL)", file=sys.stderr)
        return 2
    json.dump(manifest(data, namespace=args.namespace), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
