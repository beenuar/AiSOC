"""A hang in the agents suite must end the job and say where it stopped.

What happened
-------------
On 24 Dec 2026 the `Python — Tests` job hung inside `Run agents unit tests`
three times: on main (run for 0538c8062) and on two pull requests. Each time
the log stopped at 80%, after
<<<<<<< HEAD
`services/agents/tests/test_replay_runner.py::test_the_envelope_does_not_invent_a_fusion_confidence`,
=======
`tests/test_replay_runner.py::test_the_envelope_does_not_invent_a_fusion_confidence`,
>>>>>>> d05a1ddef (ci: bound the Python tests job and the agents step, and dump a hung test's stack)
so the test that hung was the next one in collection order. The job declared
no `timeout-minutes`, so GitHub's six-hour default was the only bound: the
step normally takes about two minutes, and the whole job about thirty.

Two things were missing. Nothing ended the job, so a hang held a runner and
kept the pull request's checks pending for hours instead of failing. And
nothing recorded where the hang was: pytest prints a test's name only when it
finishes, so a cancelled run names the test before the one that hung and
gives no stack.

What is asserted
----------------
* The job and the agents step each declare a `timeout-minutes`, with room
  above their normal duration and far below six hours.
* `services/agents/pyproject.toml` sets pytest's `faulthandler_timeout`, so a
  test that runs longer than it dumps every thread's stack into the log.
* That dump comes before the step's timeout, or the step is cancelled first
  and the log still says nothing.
"""

from __future__ import annotations

import pathlib
import tomllib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
AGENTS_PYPROJECT = ROOT / "services" / "agents" / "pyproject.toml"

JOB_ID = "python-test"
STEP_NAME_PREFIX = "Run agents unit tests"

#: The step takes about two minutes and the job about thirty on an idle
#: runner. These ceilings only say "far below the six-hour default"; the
#: values in ci.yml carry the headroom.
JOB_CEILING_MINUTES = 90
STEP_CEILING_MINUTES = 30


def _job() -> dict:
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    return workflow["jobs"][JOB_ID]


def _agents_step(job: dict) -> dict:
    steps = [s for s in job["steps"] if str(s.get("name", "")).startswith(STEP_NAME_PREFIX)]
    assert len(steps) == 1, f"expected one step named {STEP_NAME_PREFIX!r} in {JOB_ID}, found {len(steps)}"
    return steps[0]


def _faulthandler_timeout_seconds() -> int:
    config = tomllib.loads(AGENTS_PYPROJECT.read_text(encoding="utf-8"))
    options = config["tool"]["pytest"]["ini_options"]
    assert "faulthandler_timeout" in options, (
        "services/agents/pyproject.toml sets no faulthandler_timeout: a hung test is cancelled without a stack"
    )
    return int(options["faulthandler_timeout"])


def test_the_job_declares_a_timeout() -> None:
    minutes = _job().get("timeout-minutes")
    assert isinstance(minutes, int), f"{JOB_ID} declares no timeout-minutes, so a hang runs for six hours"
    assert 0 < minutes <= JOB_CEILING_MINUTES


def test_the_agents_step_declares_a_timeout() -> None:
    minutes = _agents_step(_job()).get("timeout-minutes")
    assert isinstance(minutes, int), f"the {STEP_NAME_PREFIX!r} step declares no timeout-minutes"
    assert 0 < minutes <= STEP_CEILING_MINUTES


def test_a_hung_test_dumps_its_stack_before_the_step_is_cancelled() -> None:
    seconds = _faulthandler_timeout_seconds()
    step_minutes = _agents_step(_job())["timeout-minutes"]
    assert 0 < seconds < step_minutes * 60, (
        f"faulthandler_timeout is {seconds}s but the step is cancelled at {step_minutes * 60}s, "
        "so the cancel would land before any stack is written"
    )
