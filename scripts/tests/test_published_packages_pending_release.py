"""A package due in the release being prepared is not reported as a failed upload.

Release prep bumps a published package to the product's version in the same
commit as `VERSION`; the release job uploads it after the tag is pushed. In
between, the registry cannot hold the new version, and the gate used to say
"The last release did not upload it", which was false: that release had not
happened. Once the tag exists, a missing upload fails exactly as before, and a
package on a version of its own is never excused by this.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

spec = importlib.util.spec_from_file_location("check_published_packages", REPO / "scripts" / "check_published_packages.py")
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
sys.modules["check_published_packages"] = gate
spec.loader.exec_module(gate)


def _tree(tmp_path: Path, product: str, package_version: str) -> tuple[Path, list]:
    (tmp_path / "VERSION").write_text(product + "\n")
    pkg = tmp_path / "packages" / "sdk-py"
    pkg.mkdir(parents=True)
    (pkg / "pyproject.toml").write_text(f'[project]\nname = "aisoc-sdk"\nversion = "{package_version}"\n')
    package = gate.Package(name="aisoc-sdk", registry="pypi", directory="packages/sdk-py", published=True, reason="", install=None)
    return tmp_path, [package]


def test_a_version_due_in_the_untagged_release_is_pending(tmp_path) -> None:
    root, packages = _tree(tmp_path, "25.4.0", "25.4.0")
    observed = {"pypi:aisoc-sdk": {"4.0.0"}}
    assert gate._check_registry_state(packages, observed, root, release_tagged=False) == []


def test_once_the_release_is_tagged_a_missing_upload_fails(tmp_path) -> None:
    root, packages = _tree(tmp_path, "25.4.0", "25.4.0")
    observed = {"pypi:aisoc-sdk": {"4.0.0"}}
    failures = gate._check_registry_state(packages, observed, root, release_tagged=True)
    assert len(failures) == 1 and "did not upload it" in failures[0]


def test_a_package_on_its_own_version_line_is_never_excused(tmp_path) -> None:
    root, packages = _tree(tmp_path, "25.4.0", "4.1.0")
    observed = {"pypi:aisoc-sdk": {"4.0.0"}}
    assert gate._check_registry_state(packages, observed, root, release_tagged=False)


def test_a_package_missing_from_the_registry_entirely_is_never_excused(tmp_path) -> None:
    root, packages = _tree(tmp_path, "25.4.0", "25.4.0")
    assert gate._check_registry_state(packages, {"pypi:aisoc-sdk": None}, root, release_tagged=False)


def test_the_tag_lookup_reads_this_repository(tmp_path) -> None:
    # A tag this repository has shipped, and one it never will.
    assert gate.release_tagged("25.3.0", REPO) is True
    assert gate.release_tagged("0.0.1-never", REPO) is False
