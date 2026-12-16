#!/usr/bin/env python3
"""Gate: every declared service setting is read by that service.

A setting that is declared, documented and read by nothing is a switch wired
to nothing. An operator sets it, nothing changes, and nothing says so: the
API's `AISOC_DISABLE_NEO4J` was set by the hosted demo configs while boot
still spent its retry budget dialling a graph that was never deployed;
thirteen `AISOC_FEATURE_*` flags were documented as staging a rollout and
gated nothing; `MAX_TENANTS` was documented as a "hard cap" that capped
nothing; threat intel's `CISA_KEV_URL` could not point the feed at a mirror,
which is the one thing an air-gapped deployment needs it for.

For each `BaseSettings` class under `services/*/app/`, every field must be
named somewhere else in that service's `app/` package. The check is a
whole-word search, the same proof a reviewer would run with grep, so a field
read through `settings.NAME`, `getattr(settings, "NAME")` or a keyword all
count. A field that is read some other way goes in `READ_ELSEWHERE` with the
reader named, so the exemption is reviewable.

Run:  python3 scripts/check_settings_read.py --check
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

# `scripts/` is on sys.path when this file is run as a program, but not when a
# test loads it by path with importlib. gate_toolkit sits beside it either way.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested

self_test_if_requested(__file__)

REPO_ROOT = repo_root()
SERVICES = REPO_ROOT / "services"

#: `(service, field)` -> where it is read, for a field no whole-word search of
#: the service's own package can find.
READ_ELSEWHERE: dict[tuple[str, str], str] = {}


def _settings_fields(path: Path) -> list[str]:
    """Annotated class-level fields of every class deriving from *Settings."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fields: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {b.id if isinstance(b, ast.Name) else getattr(b, "attr", "") for b in node.bases}
        if not any(name.endswith("Settings") for name in bases):
            continue
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                name = item.target.id
                if not name.startswith("_") and name != "model_config":
                    fields.append(name)
    return fields


def _source_without_declarations(package: Path, config: Path) -> str:
    chunks: list[str] = []
    for path in sorted(package.rglob("*.py")):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if path == config:
            # The declaration itself is not a read; strip the field lines.
            text = re.sub(r"^    [A-Za-z_][A-Za-z0-9_]*\s*:.*$", "", text, flags=re.M)
        chunks.append(text)
    return "\n".join(chunks)


def config_files() -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for service in sorted(p for p in SERVICES.iterdir() if p.is_dir()):
        package = service / "app"
        if not package.is_dir():
            continue
        for path in sorted(package.rglob("config.py")):
            if "BaseSettings" in path.read_text(encoding="utf-8", errors="ignore"):
                found.append((service.name, path))
    return found


def check() -> tuple[list[str], int]:
    errors: list[str] = []
    seen = 0
    for service, config in config_files():
        package = SERVICES / service / "app"
        source = _source_without_declarations(package, config)
        for name in _settings_fields(config):
            seen += 1
            if (service, name) in READ_ELSEWHERE:
                continue
            if not re.search(rf"\b{re.escape(name)}\b", source):
                errors.append(
                    f"services/{service}: {name} is declared in {config.relative_to(REPO_ROOT)} and read nowhere in "
                    f"services/{service}/app. Wire it to what it claims to control, or delete it and its documentation."
                )
    return errors, seen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit non-zero on any setting nothing reads")
    parser.parse_args(argv)

    if not SERVICES.is_dir() or not config_files():
        print(f"settings-read: no settings classes under {SERVICES}; nothing checked is not nothing wrong", file=sys.stderr)
        return 1
    errors, seen = check()
    if seen == 0:
        print("settings-read: settings classes declare no fields; the parser is broken", file=sys.stderr)
        return 1
    if errors:
        print(f"SETTINGS GATE FAILED ({len(errors)} unread):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"settings-read: OK. All {seen} declared settings across {len(config_files())} settings module(s) are read")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
