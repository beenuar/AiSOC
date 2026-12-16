#!/usr/bin/env python3
"""Gate: every live test suite runs in some workflow, with the environment it needs.

A `*_live.py` suite proves its claim against a real Postgres, Redis, Kafka or
ClickHouse, and skips when the DSN that points it at one is unset. That skip
is right on a laptop and silent in CI: a suite no workflow runs, or one a
workflow runs without its DSN, reports "skipped" (or nothing at all) on
every pull request, and the claim it was written to hold up is held up by
nothing. Twenty suites were in that state at once, among them the phishing
purge and ledger suites the claim matrix cited as CI-backed.

For each suite the gate requires one workflow step that

* names the file, or a directory holding it, in its `run:` (resolved against
  the step's working directory), and
* sets at least one of the environment variables the suite reads to find its
  backing service, in the step's, job's or workflow's `env:` or inline in
  the command. Flags that only change how a suite behaves once it runs do
  not count for this: they never make a skipped suite run; and
* when the suite reads a strictness flag (`MSSP_ISOLATION_REQUIRED`,
  `ISOLATION_REQUIRE_LIVE`), sets that too. Unit jobs carry placeholder DSNs
  that reach nothing, so a suite with such a flag skips quietly under them,
  and only a step that sets the flag means to run it for real.

A suite that reads no environment at all needs only the first.

Run:  python3 scripts/check_live_suites_run.py --check
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import sys
from dataclasses import dataclass
from pathlib import Path

# `scripts/` is on sys.path when this file is run as a program, but not when a
# test loads it by path with importlib. gate_toolkit sits beside it either way.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested

self_test_if_requested(__file__)

try:
    import yaml
except ImportError:  # pragma: no cover
    print("PyYAML is required: pip install pyyaml", file=sys.stderr)
    raise SystemExit(2) from None

REPO_ROOT = repo_root()
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "plans"}

#: Flags a suite reads to turn "backing service unreachable" from a skip into
#: a failure. A unit job can carry a placeholder DSN that reaches nothing, so
#: for a suite with such a flag the step that runs it for real is the one
#: that sets the flag.
STRICT_FLAG = re.compile(r"^(?:.*_REQUIRED|.*_REQUIRE_LIVE)$")

#: Variables that change how a suite behaves once it is running but never
#: decide whether it runs, so setting only these does not count.
BEHAVIOUR_ONLY = re.compile(r"^(?:.*_REQUIRED|.*_REQUIRE_LIVE|CI|GITHUB_.*|PYTEST_.*|ENVIRONMENT|AISOC_ENV|AISOC_DEV_MODE|HOME|PATH|TZ)$")

#: A read, not an assignment: `os.environ["X"] = ...` is a suite configuring
#: the code under test, and needs nothing from the workflow.
_ENV_READ = re.compile(
    r"""os\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]*)["']"""
    r"""|os\.environ\[\s*["']([A-Z][A-Z0-9_]*)["']\s*\](?!\s*=[^=])"""
)
_INLINE_ASSIGN = re.compile(r"(?:^|[\s;&|(])(?:export\s+)?([A-Z][A-Z0-9_]*)=")
_PATH_TOKEN = re.compile(r"""[A-Za-z0-9_./-]*tests?/[A-Za-z0-9_./-]*""")


@dataclass(frozen=True)
class Step:
    workflow: str
    job: str
    name: str
    paths: frozenset[str]
    env: frozenset[str]


def live_suites() -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename.startswith("test_") and filename.endswith("_live.py"):
                found.append(Path(dirpath) / filename)
    return sorted(found)


def _reads(suite: Path) -> set[str]:
    text = suite.read_text(encoding="utf-8", errors="ignore")
    return {a or b for a, b in _ENV_READ.findall(text)}


def required_env(suite: Path) -> set[str]:
    return {name for name in _reads(suite) if not BEHAVIOUR_ONLY.match(name)}


def strict_flags(suite: Path) -> set[str]:
    return {name for name in _reads(suite) if STRICT_FLAG.match(name)}


def _env_names(block: object) -> set[str]:
    return {str(key) for key in block} if isinstance(block, dict) else set()


def _env_values(*blocks: object) -> dict[str, str]:
    values: dict[str, str] = {}
    for block in blocks:
        if isinstance(block, dict):
            values.update({str(k): str(v) for k, v in block.items()})
    return values


def steps() -> list[Step]:
    out: list[Step] = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        workflow_env = _env_names(doc.get("env"))
        for job_id, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            job_env = workflow_env | _env_names(job.get("env"))
            defaults = ((job.get("defaults") or {}).get("run") or {}).get("working-directory", "")
            for step in job.get("steps") or []:
                if not isinstance(step, dict) or "run" not in step:
                    continue
                run = str(step["run"])
                # Only a step that runs pytest can run a suite; a lint step or
                # a path filter naming the file does not.
                if "pytest" not in run:
                    continue
                workdir = str(step.get("working-directory") or defaults or "")
                # A suite path held in an env var the command expands
                # (`SUITE: ../../tests/...` then `pytest "$SUITE"`).
                values = _env_values(doc.get("env"), job.get("env"), step.get("env"))
                referenced = " ".join(v for k, v in values.items() if re.search(rf"\$\{{?{k}\b|env\.{k}\b", run))
                paths: set[str] = set()
                for token in _PATH_TOKEN.findall(run + " " + referenced):
                    resolved = posixpath.normpath(posixpath.join(workdir, token))
                    if not resolved.startswith(".."):
                        paths.add(resolved)
                env = job_env | _env_names(step.get("env")) | set(_INLINE_ASSIGN.findall(run))
                out.append(Step(path.name, str(job_id), str(step.get("name") or ""), frozenset(paths), frozenset(env)))
    return out


def covers(step: Step, relative: str) -> bool:
    for path in step.paths:
        if path == relative or relative.startswith(path.rstrip("/") + "/"):
            return True
    return False


def check() -> tuple[list[str], int]:
    all_steps = steps()
    suites = live_suites()
    errors: list[str] = []
    for suite in suites:
        relative = suite.relative_to(REPO_ROOT).as_posix()
        needs = required_env(suite)
        flags = strict_flags(suite)
        running = [step for step in all_steps if covers(step, relative)]
        if not running:
            errors.append(f"{relative}: no workflow step runs it, so it has never run in CI")
            continue
        if flags and not any(step.env & flags and (not needs or step.env & needs) for step in running):
            where = "; ".join(f"{s.workflow} {s.job}: {s.name or '(unnamed)'}" for s in running[:3])
            errors.append(
                f"{relative}: runs in [{where}] but no step sets {sorted(flags)}, so an unreachable "
                "backing service is a skip there rather than a failure. Run it from a step that sets it."
            )
            continue
        if needs and not any(step.env & needs for step in running):
            where = "; ".join(f"{s.workflow} {s.job}: {s.name or '(unnamed)'}" for s in running[:3])
            errors.append(
                f"{relative}: runs in [{where}] without any of {sorted(needs)}, so it skips there. "
                "Set one in that step's env, or run it from a step that has one."
            )
    return errors, len(suites)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit non-zero on any live suite CI never really runs")
    parser.parse_args(argv)

    if not WORKFLOWS.is_dir():
        print(f"live-suites: no {WORKFLOWS}; nothing checked is not nothing wrong, so this fails", file=sys.stderr)
        return 1
    errors, count = check()
    if count == 0:
        print("live-suites: found no *_live.py suites; the walk is broken or the tree is empty", file=sys.stderr)
        return 1
    if errors:
        print(f"LIVE SUITE GATE FAILED ({len(errors)} of {count} suites):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"live-suites: OK. All {count} live suites run in a workflow step that points them at their backing service")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
