#!/usr/bin/env python3
"""Every service that needs the install's address receives it, on every path.

AiSOC is deployed by people on their own machines and clouds, reached by a
private IP, an internal hostname or a public domain. ``AISOC_PUBLIC_URL`` is
the one setting that names that address; console links, CORS allow-lists,
passkeys, the OAuth callback and the cards the chat bots post all derive from
it. Before it existed each of those was its own setting defaulting to
``http://localhost:3000``, and an install that missed one sent links nobody
could open, with nothing in any log to say so.

Two rules, read from the tree rather than trusted from prose:

1. **Delivery.** Every service whose code reads ``AISOC_PUBLIC_URL`` gets it
   from docker-compose.yml, and from the Helm chart either through the shared
   ConfigMap or an explicit ``env`` entry. A reader that no deployment path
   feeds is a setting that cannot be set.
2. **No new localhost links.** A runtime source file that falls back to the
   local console address (``localhost:3000`` or ``127.0.0.1:3000``) must also
   read ``AISOC_PUBLIC_URL``, so the fallback is only ever the last resort.
   Files where the address is install instructions or a comment, not a link
   the code builds, are named below with the reason.

``--self-test`` proves each rule fires on a planted defect.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SETTING = "AISOC_PUBLIC_URL"

# service source directory -> the docker-compose.yml service that runs it.
COMPOSE_SERVICE = {
    "services/api": "api",
    "services/agents": "agents",
    "services/connectors": "connectors",
    "services/ueba": "ueba",
    "services/honeytokens": "honeytokens",
    "services/purple-team": "purple-team",
    "services/realtime": "realtime",
    "services/ingest": "ingest-worker",
    "services/enrichment": "enrichment",
    "services/escalations": "escalations",
    "services/slack-bot": "slack-bot",
    "services/teams-bot": "teams-bot",
    "apps/web": "web",
}

# Helm templates that run a container without the shared ConfigMap, and so
# must set the variable themselves if the service reads it.
HELM_DIR = "infra/helm/aisoc/templates"

# Runtime files where the local console address appears but is not a link the
# code builds. Each needs a reason; a new entry is a decision, not a default.
LOOPBACK_ALLOWED: dict[str, str] = {
    "apps/web/next.config.js": "a comment listing the hosts the console runs behind",
    "apps/web/src/lib/api.ts": "a comment: the console calls its own origin, so the same image works anywhere",
    "apps/web/src/components/landing/OpenSource.tsx": "the landing page's install instructions for a laptop",
    "apps/web/src/components/landing/sections/Hero.tsx": "the landing page's illustration of a laptop install",
    "apps/web/src/components/landing/sections/ProductTour.tsx": "the landing page's illustration of a laptop install",
    "services/api/app/scripts/seed_demo.py": "the demo seeder's closing message on a laptop",
}

_LOOPBACK_CONSOLE = re.compile(r"localhost:3000|127\.0\.0\.1:3000")
_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|e2e)/|(_test\.go|\.test\.tsx?|\.spec\.tsx?)$|(^|/)test_[^/]*\.py$|(^|/)playwright\.config\.ts$"
)
_MENTION = re.compile(rf"\b{SETTING}\b")


def _mentions(text: str) -> bool:
    return bool(_MENTION.search(text))


_RUNTIME_SUFFIXES = (".py", ".go", ".ts", ".tsx", ".js", ".mjs")


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _tracked(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
        return [line for line in out.splitlines() if line]
    except (OSError, subprocess.CalledProcessError):
        return [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def _runtime_files(root: Path, files: list[str]) -> list[str]:
    keep = []
    for rel in files:
        if not rel.startswith(("services/", "apps/web/")) or not rel.endswith(_RUNTIME_SUFFIXES):
            continue
        if _TEST_PATH.search(rel) or "/node_modules/" in rel:
            continue
        if (root / rel).is_file():
            keep.append(rel)
    return keep


def _compose_env(root: Path) -> dict[str, set[str]]:
    """service name -> environment variable names it is given."""
    import yaml

    data = yaml.safe_load((root / "docker-compose.yml").read_text())
    result: dict[str, set[str]] = {}
    for name, spec in (data.get("services") or {}).items():
        env = (spec or {}).get("environment") or {}
        if isinstance(env, list):
            names = {str(item).split("=", 1)[0] for item in env}
        else:
            names = set(env)
        result[name] = names
    return result


def _readers(root: Path, files: list[str]) -> set[str]:
    """Service directories whose runtime code reads the setting."""
    readers = set()
    for rel in files:
        if not _mentions((root / rel).read_text(errors="ignore")):
            continue
        for directory in COMPOSE_SERVICE:
            if rel.startswith(directory + "/"):
                readers.add(directory)
    return readers


def check(root: Path) -> list[str]:
    findings: list[str] = []
    files = _runtime_files(root, _tracked(root))
    readers = _readers(root, files)

    unknown = sorted(
        {"/".join(rel.split("/")[:2]) for rel in files if _mentions((root / rel).read_text(errors="ignore"))} - set(COMPOSE_SERVICE)
    )
    for directory in unknown:
        findings.append(f"{directory} reads {SETTING} but this gate does not know which deployment runs it; add it to COMPOSE_SERVICE")

    compose = _compose_env(root)
    for directory in sorted(readers):
        service = COMPOSE_SERVICE[directory]
        if SETTING not in compose.get(service, set()):
            findings.append(f"{directory} reads {SETTING} but docker-compose.yml service {service!r} is not given it")

    configmap = (root / HELM_DIR / "configmap.yaml").read_text()
    if not _mentions(configmap):
        findings.append(f"{HELM_DIR}/configmap.yaml does not carry {SETTING}, so no chart deployment receives it")
    for template in sorted((root / HELM_DIR).glob("*.yaml")):
        text = template.read_text()
        if "containers:" not in text or "configMapRef" in text or _mentions(text):
            continue
        component = template.name.removesuffix("-deployment.yaml")
        directory = f"services/{component}"
        if directory in readers:
            findings.append(f"{HELM_DIR}/{template.name} runs {directory}, which reads {SETTING}, without the ConfigMap or the variable")

    for rel in files:
        text = (root / rel).read_text(errors="ignore")
        if not _LOOPBACK_CONSOLE.search(text) or _mentions(text) or rel in LOOPBACK_ALLOWED:
            continue
        findings.append(f"{rel} falls back to the local console address without reading {SETTING} first")

    for rel in LOOPBACK_ALLOWED:
        path = root / rel
        if not path.is_file() or not _LOOPBACK_CONSOLE.search(path.read_text(errors="ignore")):
            findings.append(f"LOOPBACK_ALLOWED names {rel}, which no longer holds the address; remove the entry")

    if not readers:
        findings.append(f"no service reads {SETTING}; a clean result over an empty scan proves nothing")
    return findings


def _self_test() -> int:
    root = repo_root()
    import shutil

    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "tree"
        keep = [
            "docker-compose.yml",
            *[str(p.relative_to(root)) for p in (root / HELM_DIR).glob("*.yaml")],
            *[rel for rel in _runtime_files(root, _tracked(root)) if _mentions((root / rel).read_text(errors="ignore"))],
            *LOOPBACK_ALLOWED,
        ]
        for rel in keep:
            if (root / rel).is_file():
                (work / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / rel, work / rel)

        assert not check(work), f"the copied tree should be clean: {check(work)}"

        compose = work / "docker-compose.yml"
        original = compose.read_text()
        compose.write_text(original.replace(f"      {SETTING}:", "      AISOC_PUBLIC_URL_REMOVED:", 1))
        assert any("docker-compose.yml service" in f for f in check(work)), "missing compose delivery not detected"
        compose.write_text(original)
        cases += 1

        cm = work / HELM_DIR / "configmap.yaml"
        cm_text = cm.read_text()
        cm.write_text(cm_text.replace(SETTING, "AISOC_PUBLIC_URL_REMOVED"))
        assert any("configmap.yaml does not carry" in f for f in check(work)), "missing ConfigMap entry not detected"
        cm.write_text(cm_text)
        cases += 1

        planted = work / "services/api/app/core/planted_link.py"
        planted.write_text('CONSOLE = "http://localhost:3000"\n')
        assert any("planted_link.py falls back" in f for f in check(work)), "new localhost fallback not detected"
        planted.unlink()
        cases += 1

        orphan = work / "services/newsvc/app/main.py"
        orphan.parent.mkdir(parents=True)
        orphan.write_text(f'import os\nos.environ.get("{SETTING}")\n')
        assert any("services/newsvc reads" in f for f in check(work)), "unknown reader not detected"
        orphan.unlink()
        cases += 1

        allowed = work / "services/api/app/scripts/seed_demo.py"
        allowed.write_text("print('done')\n")
        assert any("no longer holds the address" in f for f in check(work)), "stale allow-list entry not detected"
        cases += 1

    print(f"check_public_url_wiring --self-test: OK — {cases} cases, every rule fires")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()

    root = repo_root()
    findings = check(root)
    if findings:
        print(f"FAIL — {len(findings)} finding(s):", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1
    readers = _readers(root, _runtime_files(root, _tracked(root)))
    print(
        f"OK: {len(readers)} services read {SETTING}, every one receives it from Compose and the chart, "
        "and no runtime file falls back to the local console without it."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
