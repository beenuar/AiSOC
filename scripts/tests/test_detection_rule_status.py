"""Every rule's status is published, agrees with the truth table and the
field gate, and a pull request that touches a rule gets a report naming it.

The truth table only gives totals, so a contributor has no list of rules to
fix. `scripts/detection_rule_status.py` writes one row per rule. These tests
hold its counts to the two gates that already decide executability, so the
list can never drift from what CI enforces.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def status():
    return _load("detection_rule_status")


@pytest.fixture(scope="module")
def table(status):
    return status.rows()


def test_one_row_per_rule_file_and_totals_match_the_truth_table(table):
    truth = _load("detection_truth_table").compute()
    assert len(table) == truth.total
    loaded = sum(1 for r in table if r["status"] in {"executable", "cannot_fire"})
    assert loaded == truth.executable
    reasons: dict[str, int] = {}
    for r in table:
        if r["status"] == "not_executable":
            reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
    assert reasons == truth.non_exec_reason


def test_cannot_fire_is_exactly_what_the_field_gate_says(table):
    derived, _vendor, _ns, _total = _load("check_detection_fields").scan()
    assert {r["id"] for r in table if r["status"] == "cannot_fire"} == {rule_id for rule_id, _ in derived}


def test_every_not_executable_row_says_why(table):
    reasons = {r["reason"] for r in table if r["status"] == "not_executable"}
    assert "" not in reasons
    assert reasons <= {
        "quarantine_dir",
        "disabled",
        "no_compiled_spec",
        "untranslated_upstream_language",
        "unparseable",
    }


def test_sample_column_follows_the_fixture_on_disk(table):
    for row in table[:200]:
        stem = Path(row["path"]).stem
        expected = (REPO / "detections" / "fixtures" / "positive" / f"{stem}.json").exists()
        assert (row["sample"] == "yes") is expected, row["path"]


def test_committed_csv_is_current(status, table):
    assert status.OUT.read_text(encoding="utf-8") == status.render(table)
    parsed = list(csv.DictReader(io.StringIO(status.render(table))))
    assert parsed[0].keys() == set(status.COLUMNS)


def test_check_fails_on_a_stale_csv(status, tmp_path, monkeypatch):
    stale = tmp_path / "rule-status.csv"
    stale.write_text("id,status\n", encoding="utf-8")
    monkeypatch.setattr(status, "OUT", stale)
    assert status.main(["--check"]) == 1


def test_pr_report_names_the_rule_a_change_touched(status, table, monkeypatch):
    executable = next(r for r in table if r["status"] == "executable" and r["sample"] == "yes")
    quarantined = next(r for r in table if r["status"] == "not_executable")
    monkeypatch.setattr(status, "_changed_rule_paths", lambda base: [executable["path"], quarantined["path"]])
    report = status.pr_report("origin/main", table)
    assert executable["id"] in report
    assert "fires on its positive sample, silent on its negative" in report
    assert quarantined["reason"] in report


def test_pr_report_with_no_rule_changes_says_so(status, table, monkeypatch):
    monkeypatch.setattr(status, "_changed_rule_paths", lambda base: [])
    assert "No rule files changed." in status.pr_report("origin/main", table)


def test_pr_report_reads_the_real_git_diff(status):
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=REPO)
    if head.returncode != 0:
        pytest.skip("not a git checkout")
    assert status._changed_rule_paths("HEAD") == []
