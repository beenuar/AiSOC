#!/usr/bin/env python3
"""Find workflow runs that completed with zero jobs, and re-dispatch them.

The failure this closes, measured on PR #2174: `CI` and `Grading integrity`
were created for the head commit at 19:44:30, held **no jobs at all** for
twenty minutes while sixty smaller checks on the same commit completed, and
were stamped `failure` at 20:04:18 -- the moment the pull request was
admin-merged. Thirteen required contexts from one workflow and two from the
other therefore never reported, and branch protection read that as a block.

Issue #2186 attributed this to path filters. It is not: `ci.yml` carries no
`paths:` or `paths-ignore:` on either trigger, and nothing in the run was
filtered. A run with zero jobs after minutes of queueing is **runner-pool
starvation of the largest matrices** -- the small workflows slip through the
queue while the two big ones wait, and a watcher who only reads the PR page
sees sixty green checks and an eternal BLOCKED.

What this does:

* Scans open pull requests' head commits for workflow runs that are
  `completed` with conclusion `failure`/`startup_failure` **and zero jobs**.
  A legitimate failure always has at least the job that failed; zero jobs
  means nothing was ever scheduled, so the conclusion describes the queue,
  not the code.
* Re-dispatches each via the rerun API, bounded per invocation so a stuck
  queue is not made worse.
* Exits 1 when it re-dispatched anything (so the scheduled run is visible in
  the Actions list as having acted), 0 when there was nothing to do. It
  deliberately does NOT exit non-zero for runs it cannot fix -- it is a
  remediation loop, not a gate, and the gate on grading completeness is
  `check_main_run_cancellations.py`.

Usage::

    python3 scripts/check_zero_job_runs.py [--repo OWNER/NAME] [--dry-run]
    python3 scripts/check_zero_job_runs.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass

#: Re-dispatch at most this many runs per invocation. A saturated queue is
#: the condition this exists for; flooding it with simultaneous re-runs is
#: how a remediation loop becomes a second incident.
MAX_REDISPATCHES = 5

#: Conclusions a zero-job run can legitimately wear. `cancelled` is excluded
#: on purpose: a run cancelled by concurrency superseding has zero jobs *and
#: its successor carries the grading*, so re-dispatching it would grade a
#: stale commit alongside the real one.
ZERO_JOB_CONCLUSIONS = frozenset({"failure", "startup_failure"})


@dataclass
class ZeroJobRun:
    run_id: int
    workflow: str
    pr_number: int
    head_sha: str


def _gh(args: list[str]) -> str:
    out = subprocess.run(["gh", *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}… failed: {out.stderr.strip()[:200]}")
    return out.stdout


def zero_job_runs(repo: str) -> list[ZeroJobRun]:
    """Completed runs with no jobs, on open pull requests' head commits."""
    found: list[ZeroJobRun] = []
    prs = json.loads(_gh(["api", f"repos/{repo}/pulls?state=open&per_page=50"]))
    for pr in prs:
        sha = pr["head"]["sha"]
        runs = json.loads(
            _gh(["api", f"repos/{repo}/actions/runs?head_sha={sha}&per_page=100"])
        ).get("workflow_runs", [])
        for run in runs:
            if run.get("status") != "completed":
                continue
            if run.get("conclusion") not in ZERO_JOB_CONCLUSIONS:
                continue
            jobs = json.loads(
                _gh(["api", f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=1"])
            )
            if jobs.get("total_count", 0) == 0:
                found.append(
                    ZeroJobRun(
                        run_id=run["id"],
                        workflow=run.get("name", "?"),
                        pr_number=pr["number"],
                        head_sha=sha[:8],
                    )
                )
    return found


def redispatch(repo: str, run: ZeroJobRun, dry_run: bool) -> bool:
    if dry_run:
        print(f"  would re-dispatch: run {run.run_id} ({run.workflow}) on #{run.pr_number}")
        return True
    try:
        _gh(["api", "-X", "POST", f"repos/{repo}/actions/runs/{run.run_id}/rerun"])
        print(f"  re-dispatched: run {run.run_id} ({run.workflow}) on #{run.pr_number} @ {run.head_sha}")
        return True
    except RuntimeError as exc:
        print(f"  could not re-dispatch run {run.run_id}: {exc}", file=sys.stderr)
        return False


def self_test() -> int:
    """The classification logic, both directions, with no network.

    The distinction this tool exists for: a conclusion of `failure` means
    the queue only when the job count is zero. One job is a real failure
    and must be left alone; `cancelled` with zero jobs is concurrency doing
    its job and must be left alone.
    """
    cases = [
        ("failure with zero jobs", "failure", 0, True),
        ("startup_failure with zero jobs", "startup_failure", 0, True),
        ("failure with one job is a real failure", "failure", 1, False),
        ("success with zero jobs is not ours to touch", "success", 0, False),
        ("cancelled with zero jobs is concurrency, not the queue", "cancelled", 0, False),
    ]
    failures = 0
    for name, conclusion, jobs, should_flag in cases:
        flagged = conclusion in ZERO_JOB_CONCLUSIONS and jobs == 0
        ok = flagged == should_flag
        failures += not ok
        print(f"  self-test [{'ok' if ok else 'FAIL'}] {name}")
    print(
        f"check_zero_job_runs: self-test {'OK' if not failures else f'FAILED ({failures})'}"
        f" — {len(cases)} cases, both directions"
    )
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "beenuar/AiSOC"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    runs = zero_job_runs(args.repo)
    if not runs:
        print("check_zero_job_runs: no completed run with zero jobs on any open pull request")
        return 0

    print(f"check_zero_job_runs: {len(runs)} zero-job run(s) found")
    acted = 0
    for run in runs[:MAX_REDISPATCHES]:
        acted += redispatch(args.repo, run, args.dry_run)
    skipped = len(runs) - min(len(runs), MAX_REDISPATCHES)
    if skipped:
        print(f"  {skipped} more left for the next tick, so a stuck queue is not flooded")
    return 1 if acted else 0


if __name__ == "__main__":
    raise SystemExit(main())
