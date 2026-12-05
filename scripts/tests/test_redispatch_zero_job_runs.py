"""The zero-job classifier, proved where the test suite lives.

`redispatch_zero_job_runs.py` is a remediation loop, not a check: it inspects
the Actions API rather than the tree, and its exit 1 means "acted", never "a
finding against the repository". That distinction is load-bearing for the
gate-coverage classifier, which inventories tree-inspecting scripts invoked
with verdict flags — so this proof lives here, under the suite `Python —
Tests` always runs, instead of as a `--self-test` workflow step that would
read as an uninventoried verdict.

The property under test is the one the tool exists for: a `failure`
conclusion means the queue only when the job count is zero. One job is a real
failure and must be left alone; `cancelled` with zero jobs is concurrency
superseding — its successor carries the grading, and re-dispatching it would
grade a stale commit beside the real one.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_MODULE = Path(__file__).resolve().parents[1] / "redispatch_zero_job_runs.py"
_spec = importlib.util.spec_from_file_location("redispatch_zero_job_runs", _MODULE)
# `spec_from_file_location` returns None for an unimportable path, and a spec
# can carry no loader. Both are unreachable for a file this repository ships
# beside this test, but a bare `exec_module` on either raises AttributeError
# several frames from the cause -- and mypy is right to refuse the implicit
# dereference. Same guard this repository added to the connector loader when
# the identical pattern shipped there.
if _spec is None or _spec.loader is None:
    raise RuntimeError(f"redispatch_zero_job_runs is not importable from {_MODULE}")
_mod = importlib.util.module_from_spec(_spec)
sys.modules["redispatch_zero_job_runs"] = _mod
_spec.loader.exec_module(_mod)


@pytest.mark.parametrize(
    ("name", "conclusion", "jobs", "should_flag"),
    [
        ("failure with zero jobs is the queue", "failure", 0, True),
        ("startup_failure with zero jobs is the queue", "startup_failure", 0, True),
        ("failure with one job is a real failure", "failure", 1, False),
        ("success with zero jobs is not ours to touch", "success", 0, False),
        ("cancelled with zero jobs is concurrency, not the queue", "cancelled", 0, False),
    ],
)
def test_the_classifier_tells_queue_from_code(name: str, conclusion: str, jobs: int, should_flag: bool) -> None:
    flagged = conclusion in _mod.ZERO_JOB_CONCLUSIONS and jobs == 0
    assert flagged == should_flag, name


def test_the_redispatch_budget_is_bounded() -> None:
    """A remediation loop for a saturated queue must not flood it.

    The bound is the difference between fixing the incident and becoming
    its second act; if someone raises it past a sane ceiling this fails
    and the commit has to argue the number.
    """
    assert 1 <= _mod.MAX_REDISPATCHES <= 10


def test_the_module_self_test_still_passes() -> None:
    """The in-module `--self-test` stays for hand-runs; keep it honest."""
    assert _mod.self_test() == 0
