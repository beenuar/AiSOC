"""A workflow GitHub cannot parse runs nothing, and reports nothing either.

What happened
-------------
GitHub refuses any string field that contains a `${{ }}` expression and is
longer than 21,000 characters, and when one string is refused the whole
workflow file is. The run then shows up named by its file path, with no jobs,
and every check the file would have produced is simply absent: on 24 Dec
2026 sixteen pull requests were missing the required
`Backup → destroy → restore (Postgres via S3)` check for that reason, with
nothing red to say so.

The string that crossed the line was the `Resolve the areas touched` step in
`integration.yml`. Its `migration_paths=` filter is one shell assignment about
5,800 characters long, and parallel branches kept adding a second, third and
fourth copy instead of extending the one there. The file already said not to:
in shell the last assignment wins silently, so every earlier copy is inert,
and main itself carried two.

What is asserted
----------------
* Every `run:` script in every workflow that GitHub would evaluate as an
  expression stays under the 21,000-character limit, with headroom.
* `integration.yml` assigns `migration_paths` exactly once.
* Editing an API live suite in the migrations job selects that job on a pull request.
"""

from __future__ import annotations

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
INTEGRATION = ROOT / ".github" / "workflows" / "integration.yml"

#: GitHub's limit on a string that carries an expression.
GITHUB_EXPRESSION_LIMIT = 21_000
#: Fail well before the limit, so the next added path is not the one that
#: silently switches the whole file off.
CEILING = 19_000


def _run_scripts() -> list[tuple[str, str, int]]:
    found = []
    for path in WORKFLOWS:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for job_id, job in (doc.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                run = step.get("run") if isinstance(step, dict) else None
                if isinstance(run, str) and "${{" in run:
                    found.append((f"{path.name} :: {job_id} :: {step.get('name', '?')}", run, len(run)))
    return found


def test_the_ceiling_sits_below_the_limit() -> None:
    assert CEILING < GITHUB_EXPRESSION_LIMIT


def test_no_run_script_with_an_expression_approaches_the_limit() -> None:
    scripts = _run_scripts()
    assert scripts, "no run script carrying an expression was found; the scan is not looking where it should"
    over = [f"{where}: {length} characters" for where, _, length in scripts if length > CEILING]
    assert not over, f"over {CEILING} characters (GitHub rejects the whole file past {GITHUB_EXPRESSION_LIMIT}): {over}"


def test_migration_paths_is_assigned_once() -> None:
    text = INTEGRATION.read_text(encoding="utf-8")
    assignments = re.findall(r"^\s*migration_paths=", text, flags=re.MULTILINE)
    assert len(assignments) == 1, (
        f"integration.yml assigns migration_paths {len(assignments)} times; in shell the last one wins and the "
        "others are inert. Extend the one assignment."
    )


def test_each_api_live_suite_selects_the_migrations_job() -> None:
    """A test-only PR must run its PostgreSQL suite even when no service file changes."""
    jobs = yaml.safe_load(INTEGRATION.read_text(encoding="utf-8"))["jobs"]
    selector = next(step["run"] for step in jobs["changes"]["steps"] if "migration_paths=" in step.get("run", ""))
    paths = re.search(r"(?m)^\s*migration_paths='([^']+)'", selector)
    assert paths, "Expected the migration_paths prefix list in the changes job"
    # The selector accepts additional prefixes after the shared path list.
    call = re.search(r'(?m)^\s*decide\s+migrations\s+"\${migration_paths}"(.*)$', selector.replace("\\\n", " "))
    assert call, "Expected the migrations selector to consume migration_paths"
    prefixes = (*paths.group(1).split(), *call.group(1).split())
    suites = {
        (pathlib.Path(step.get("working-directory", ".")) / name).as_posix()
        for step in jobs["migrations"]["steps"]
        for name in re.findall(r"(?:services/api/)?tests/test_\w+_live\.py\b", step.get("run", ""))
    }
    api_suites = {path for path in suites if path.startswith("services/api/tests/")}
    assert api_suites, "No API live suites found in the migrations job"
    missing = sorted(path for path in api_suites if not path.startswith(prefixes))
    assert not missing, f"Changes to these live suites alone skip the migrations job. Extend migration_paths for {missing}"
