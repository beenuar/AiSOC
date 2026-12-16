#!/usr/bin/env python3
"""Every documented service variable reaches its container under Compose.

``docker-compose.yml`` has no ``env_file``: a value in ``.env`` reaches a
container only when that service's ``environment:`` block names it. The
env-vars page told operators to set ``AISOC_SIEM_WRITEBACK_EXECUTE=1`` in
``.env`` to let SIEM writeback call a vendor, and the playbooks page said the
same of ``AISOC_PLAYBOOK_ACTIONS_EXECUTE``; neither was declared on any
service, so following the documentation changed nothing and nothing said so.

This gate reads ``apps/docs/docs/deployment/env-vars.md``. For every variable
in the variable table of a ``## <Name> service (`services/<dir>`)`` section, if
the code under ``services/<dir>/`` reads that name, the Compose service built
from that directory must declare it. A documented variable the service does
not read is not this gate's business (``check_env_documented``-style drift is
caught elsewhere), so the check cannot pass by documenting less.

Usage:
    python3 scripts/check_documented_env_plumbed.py
    python3 scripts/check_documented_env_plumbed.py --self-test
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

DOC_REL = Path("apps/docs/docs/deployment/env-vars.md")
COMPOSE_REL = Path("docker-compose.yml")
_SECTION = re.compile(r"^## .*\(`services/([a-z0-9_-]+)`\)\s*$")
_ROW = re.compile(r"^\|\s*`([A-Z][A-Z0-9_]+)`\s*\|")

#: Variables the documentation lists for a service but that Compose sets by
#: a different, deliberate route. Each entry needs its reason.
_FIXED = "the image or the Compose wiring fixes it; it is not an operator setting"
_ALIAS = "a legacy alias; Compose delivers the documented primary name"
_DEMO = "demo mode is its own image and overlay (infra/compose/docker-compose.demo.yml)"
EXEMPT: dict[tuple[str, str], str] = {
    ("agents", "AISOC_VERSION"): _FIXED,
    ("agents", "ENRICHMENT_SERVICE_URL"): _FIXED,
    ("agents", "PLAYBOOK_PACK_ROOT"): _FIXED,
    ("agents", "PLAYBOOK_STORE_DIR"): _FIXED,
    ("api", "AISOC_DEMO_BANNER"): _DEMO,
    ("api", "AISOC_DEMO_MODE"): _DEMO,
    ("api", "AISOC_DEMO_TENANT"): _DEMO,
    ("api", "AISOC_PLUGINS_DIR"): _FIXED,
    ("api", "ALGORITHM"): "token signing is HS256 by design; changing it invalidates every session",
    ("api", "JWT_ALGORITHM"): "token signing is HS256 by design; changing it invalidates every session",
    ("api", "API_PREFIX"): _FIXED,
    ("api", "APP_NAME"): _FIXED,
    ("api", "APP_VERSION"): _FIXED,
    ("api", "VERSION"): _FIXED,
    ("api", "CORS_ORIGINS"): _ALIAS,
    ("api", "DEBUG"): "development only; production-class environments refuse it",
    ("api", "SAML_DEBUG"): "development only; production-class environments refuse it",
    ("api", "KAFKA_TOPIC_ALERTS"): _FIXED,
    ("api", "KAFKA_TOPIC_EVENTS"): _FIXED,
    ("api", "PLUGIN_TRUSTED_KEYS_DIR"): "a path inside the container; operators mount keys there",
    ("api", "POSTGRES_PASSWORD"): "Compose builds DATABASE_URL and DATABASE_MIGRATION_URL from it",
    ("api", "REALTIME_BASE_URL"): _FIXED,
    ("honeytokens", "HONEYTOKEN_DATABASE_URL"): _ALIAS,
    ("purple-team", "PURPLE_TEAM_DATABASE_URL"): _ALIAS,
    ("realtime", "INTERNAL_TOKEN"): _ALIAS,
    ("ingest", "KAFKA_TOPIC"): _FIXED,
    ("ingest", "REDIS_ADDR"): _FIXED,
    ("ingest", "VULN_KAFKA_TOPIC"): _FIXED,
    ("ueba", "HOST"): _FIXED,
    ("ueba", "PORT"): _FIXED,
    ("ueba", "SERVICE_NAME"): _FIXED,
    ("ueba", "KAFKA_CONSUMER_GROUP"): _FIXED,
    ("ueba", "KAFKA_INPUT_TOPIC"): _FIXED,
    ("ueba", "KAFKA_OUTPUT_TOPIC"): _FIXED,
}


def _repo_root() -> Path:
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=Path(__file__).resolve().parent,
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(out.stdout.strip())


def documented(doc: str) -> dict[str, set[str]]:
    """``{service_dir: {VAR, ...}}`` from the env-vars page's tables."""
    out: dict[str, set[str]] = {}
    current: str | None = None
    for line in doc.splitlines():
        if line.startswith("## "):
            match = _SECTION.match(line)
            current = match.group(1) if match else None
            continue
        if current is None:
            continue
        row = _ROW.match(line)
        if row:
            out.setdefault(current, set()).add(row.group(1))
    return out


def _compose_env(compose: dict) -> dict[str, set[str]]:
    """``{service_dir: names declared}`` across every Compose service built from it."""
    out: dict[str, set[str]] = {}
    for svc in (compose.get("services") or {}).values():
        build = svc.get("build")
        context = build.get("context") if isinstance(build, dict) else build
        if not isinstance(context, str):
            continue
        match = re.search(r"services/([a-z0-9_-]+)/?$", context)
        if not match:
            continue
        env = svc.get("environment") or {}
        names = set(env) if isinstance(env, dict) else {str(e).split("=", 1)[0] for e in env}
        out.setdefault(match.group(1), set()).update(names)
    return out


def _reads(service_dir: Path, name: str) -> bool:
    pattern = re.compile(rf"""["'`]{re.escape(name)}["'`]|\b{re.escape(name)}\s*:\s*(str|int|bool|float)""")
    for path in service_dir.rglob("*"):
        if path.suffix not in {".py", ".go", ".ts", ".js"} or "/tests/" in str(path) or path.name.endswith("_test.go"):
            continue
        try:
            if pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
                return True
        except OSError:
            continue
    return False


def check(root: Path, exempt: dict[tuple[str, str], str] | None = None) -> list[str]:
    exempt = EXEMPT if exempt is None else exempt
    doc_path = root / DOC_REL
    compose_path = root / COMPOSE_REL
    if not doc_path.exists() or not compose_path.exists():
        return [f"cannot read {DOC_REL} or {COMPOSE_REL}; the gate has nothing to check, which is a failure, not a pass"]
    docs = documented(doc_path.read_text(encoding="utf-8"))
    if not docs:
        return [f"{DOC_REL} lists no service variables; the section headings or table shape changed"]
    env = _compose_env(yaml.safe_load(compose_path.read_text(encoding="utf-8")))
    findings: list[str] = []
    for service_dir, names in sorted(docs.items()):
        if service_dir not in env:
            continue  # no Compose service builds this directory (documented elsewhere)
        for name in sorted(names):
            if name in env[service_dir] or (service_dir, name) in exempt:
                continue
            if not _reads(root / "services" / service_dir, name):
                continue
            findings.append(
                f"{name}: documented for services/{service_dir} and read by it, but no Compose service built "
                f"from services/{service_dir} declares it, so a value in .env never reaches the container"
            )
    for (service_dir, name), reason in sorted(exempt.items()):
        if name not in docs.get(service_dir, set()):
            findings.append(f"{name}: exempted for services/{service_dir} ({reason}) but no longer documented there; drop the entry")
    return findings


def self_test() -> int:
    doc = (
        "## Agents service (`services/agents`)\n\n| Variable | Default |\n|---|---|\n| `AISOC_X_EXECUTE` | `0` |\n| `AISOC_UNREAD` | — |\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / DOC_REL).parent.mkdir(parents=True)
        (root / DOC_REL).write_text(doc, encoding="utf-8")
        (root / "services/agents/app").mkdir(parents=True)
        (root / "services/agents/app/x.py").write_text('os.getenv("AISOC_X_EXECUTE", "0")\n', encoding="utf-8")
        compose = "services:\n  agents:\n    build:\n      context: ./services/agents\n    environment:\n      OTHER: '1'\n"
        (root / COMPOSE_REL).write_text(compose, encoding="utf-8")
        found = check(root, {})
        assert len(found) == 1 and found[0].startswith("AISOC_X_EXECUTE"), found
        (root / COMPOSE_REL).write_text(compose + "      AISOC_X_EXECUTE: ${AISOC_X_EXECUTE:-0}\n", encoding="utf-8")
        assert check(root, {}) == [], "a declared variable must pass"
        stale = check(root, {("agents", "AISOC_GONE"): "test"})
        assert any("no longer documented" in f for f in stale), "a stale exemption must fail"
        (root / DOC_REL).write_text("# nothing here\n", encoding="utf-8")
        assert check(root, {}), "an empty page must fail, never pass vacuously"
    print("check_documented_env_plumbed self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    findings = check(_repo_root())
    if findings:
        print(f"FAIL: {len(findings)} documented variable(s) cannot reach their container:")
        for line in findings:
            print(f"  {line}")
        return 1
    print("OK: every documented, read service variable is declared on its Compose service")
    return 0


if __name__ == "__main__":
    sys.exit(main())
