"""`scripts/external_benchmarks.py` never publishes a figure it did not measure.

The outside-benchmark block is the one place on the scoreboard where a
number comes from somebody else's scorer, which makes a wrong number there
the most damaging kind. These tests hold the two failure shapes that matter:
a run that could not happen writing a zero, and the page drifting from the
snapshot the console renders.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("external_benchmarks", ROOT / "scripts" / "external_benchmarks.py")
assert _spec and _spec.loader
xb = importlib.util.module_from_spec(_spec)
sys.modules["external_benchmarks"] = xb
_spec.loader.exec_module(xb)


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    snapshot = tmp_path / "external-benchmarks.json"
    page = tmp_path / "benchmark.md"
    page.write_text(f"intro\n{xb.BEGIN}\n{xb.END}\nrest\n", encoding="utf-8")
    monkeypatch.setattr(xb, "SNAPSHOT", snapshot)
    monkeypatch.setattr(xb, "BENCHMARK_MD", page)
    return snapshot, page


def test_the_committed_snapshot_and_page_agree() -> None:
    snapshot = json.loads(xb.SNAPSHOT.read_text(encoding="utf-8"))
    assert xb.validate_snapshot(snapshot) == []
    assert xb.sync_page(xb.BENCHMARK_MD, xb.render_block(snapshot), write=False) == []


def test_a_run_with_no_key_writes_not_measured_and_no_figure(tree: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot_path, page = tree
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)

    def _no_fetch(_workdir: Path) -> Path:
        raise AssertionError("a run with no key must not reach the network")

    monkeypatch.setattr(xb, "fetch", _no_fetch)
    assert xb.main(["--run", "--models", "gpt-4o-mini", "--write"]) == 0
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot["measured"] is False
    assert "no model key" in snapshot["reason"]
    text = page.read_text(encoding="utf-8")
    assert "Not measured" in text and "%" not in text.split(xb.BEGIN, 1)[1]


def test_a_failed_upstream_run_is_recorded_per_suite_not_as_zero(tree: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot_path, _ = tree
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    monkeypatch.setattr(xb, "fetch", lambda workdir: workdir)
    monkeypatch.setattr(xb, "prepare_reports", lambda root: None)

    def _fails(*_a: object, **_k: object) -> Path:
        raise OSError("runner missing")

    monkeypatch.setattr(xb, "run_suite", _fails)
    assert xb.main(["--run", "--models", "m1", "--write"]) == 0
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert xb.validate_snapshot(snapshot) == []
    for suite in snapshot["suites"].values():
        (entry,) = suite["models"]
        assert entry["measured"] is False and "exact_match" not in entry


def test_upstream_stats_are_reported_as_upstream_computed_them(
    tree: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    snapshot_path, page = tree
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    monkeypatch.setattr(xb, "fetch", lambda workdir: workdir)
    monkeypatch.setattr(xb, "prepare_reports", lambda root: None)
    stats = tmp_path / "stats.json"
    stats.write_text(
        json.dumps({"m1": {"stat_per_model": {"correct_mc_count": 30, "incorrect_mc_count": 70, "avg_score": 0.55}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(xb, "run_suite", lambda *a, **k: stats)
    assert xb.main(["--run", "--models", "m1", "--write"]) == 0
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    entry = snapshot["suites"]["malware_analysis"]["models"][0]
    assert entry == {"model": "m1", "measured": True, "exact_match": 0.3, "jaccard": 0.55, "correct": 30, "graded": 100, "unparseable": 0}
    assert "30.0% (30/100)" in page.read_text(encoding="utf-8")


def test_a_page_edited_by_hand_fails_the_check(tree: tuple[Path, Path]) -> None:
    snapshot_path, page = tree
    snapshot_path.write_text(json.dumps(xb.unmeasured_snapshot("no run")), encoding="utf-8")
    assert xb.main(["--check", "--write"]) == 0
    page.write_text(page.read_text(encoding="utf-8").replace("not measured", "61.0%", 1), encoding="utf-8")
    assert xb.main(["--check"]) == 1
