#!/usr/bin/env python3
"""Keep the agents' copy of the residency region rules identical to the API's.

``services/api/app/services/residency_regions.py`` decides where a model
endpoint or bucket processes data and whether that keeps a tenant in region.
The agents service enforces the same rule at its own model-call chokepoint and
ships in a separate image that cannot import the API package, so it carries a
copy at ``services/agents/app/llm/residency_regions.py``. Two services giving
different answers about the same endpoint is the drift this prevents.

Run modes
---------
* ``python scripts/sync_vendored_residency_regions.py``          copy source to the copy.
* ``python scripts/sync_vendored_residency_regions.py --check``  fail (exit 1) if they differ. CI uses this mode.
"""

from __future__ import annotations

import argparse
import filecmp
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested

self_test_if_requested(__file__)

REPO_ROOT = repo_root()
SOURCE_FILE = REPO_ROOT / "services" / "api" / "app" / "services" / "residency_regions.py"
COPY_FILE = REPO_ROOT / "services" / "agents" / "app" / "llm" / "residency_regions.py"


def _check() -> int:
    for path in (SOURCE_FILE, COPY_FILE):
        if not path.is_file():
            print(f"FAIL: missing: {path.relative_to(REPO_ROOT)}", file=sys.stderr)
            return 1
    if not filecmp.cmp(SOURCE_FILE, COPY_FILE, shallow=False):
        print(
            "FAIL: the agents' residency_regions.py differs from the API's.\n"
            f"  Source: {SOURCE_FILE.relative_to(REPO_ROOT)}\n"
            f"  Copy:   {COPY_FILE.relative_to(REPO_ROOT)}\n\n"
            "Re-run: python scripts/sync_vendored_residency_regions.py",
            file=sys.stderr,
        )
        return 1
    print("OK: the agents' residency region rules match the API's.")
    return 0


def _sync() -> int:
    shutil.copy2(SOURCE_FILE, COPY_FILE)
    print(f"copied {SOURCE_FILE.relative_to(REPO_ROOT)} -> {COPY_FILE.relative_to(REPO_ROOT)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the copy differs from the source")
    args = parser.parse_args()
    return _check() if args.check else _sync()


if __name__ == "__main__":
    sys.exit(main())
