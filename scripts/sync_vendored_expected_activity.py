#!/usr/bin/env python3
"""Keep ``services/api/app/_vendor/expected_activity.py`` in lockstep with its source.

The expected-activity evaluator lives canonically under
``services/agents/app/context/expected_activity.py``, where the triage worker
assesses each finding with it. The API's preview route
(``GET /api/v1/expected-activity/preview``) runs the same evaluator over a
stored finding so an operator sees what triage would conclude. The
``aisoc-api`` image is built with ``services/api`` as its context, so the API
ships a mirror, and a preview that drifted from the worker would show an
operator a conclusion triage never reaches.

Run modes
---------
* ``python scripts/sync_vendored_expected_activity.py``          copies source to vendored.
* ``python scripts/sync_vendored_expected_activity.py --check``  fails (exit 1) if the
  vendored file is missing or differs from the source. CI uses this mode.

AiSOC — open-source AI Security Operations Center (AGPL-3.0).
"""

from __future__ import annotations

import argparse
import filecmp
import shutil
import sys
from pathlib import Path

# `scripts/` is on sys.path when this file is run as a program, but not when a
# test loads it by path with importlib. gate_toolkit sits beside it either way.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested

self_test_if_requested(__file__)

REPO_ROOT = repo_root()
SOURCE_FILE = REPO_ROOT / "services" / "agents" / "app" / "context" / "expected_activity.py"
VENDORED_FILE = REPO_ROOT / "services" / "api" / "app" / "_vendor" / "expected_activity.py"


def _check() -> int:
    if not SOURCE_FILE.is_file():
        print(f"FAIL: source file missing: {SOURCE_FILE}", file=sys.stderr)
        return 1
    if not VENDORED_FILE.is_file():
        print(f"FAIL: vendored file missing: {VENDORED_FILE}", file=sys.stderr)
        return 1
    if not filecmp.cmp(SOURCE_FILE, VENDORED_FILE, shallow=False):
        print(
            "FAIL: vendored expected_activity.py is out of sync with source.\n"
            f"  Source:   {SOURCE_FILE.relative_to(REPO_ROOT)}\n"
            f"  Vendored: {VENDORED_FILE.relative_to(REPO_ROOT)}\n\n"
            "Re-run: python scripts/sync_vendored_expected_activity.py",
            file=sys.stderr,
        )
        return 1
    print("OK: vendored expected_activity.py matches source.")
    return 0


def _sync() -> int:
    if not SOURCE_FILE.is_file():
        print(f"FAIL: source file missing: {SOURCE_FILE}", file=sys.stderr)
        return 1
    VENDORED_FILE.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SOURCE_FILE, VENDORED_FILE)
    print(f"copied {SOURCE_FILE.relative_to(REPO_ROOT)} -> {VENDORED_FILE.relative_to(REPO_ROOT)}")
    print("\nDone. Don't forget to commit services/api/app/_vendor/expected_activity.py.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with a non-zero exit code if the vendored file is out of sync.",
    )
    args = parser.parse_args()
    return _check() if args.check else _sync()


if __name__ == "__main__":
    raise SystemExit(main())
