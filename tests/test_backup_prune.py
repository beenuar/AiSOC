"""Retention pruning sees nested layouts, compares instants, and reports first.

#2565, reproduced by its reporter three ways: the nonrecursive listing
answered `PRE <dir>/` for qdrant/<collection>/ and clickhouse/<table>/ so
nothing nested was ever pruned; the age test compared `LastModified` text
against an ISO cutoff, which inverts under the CLI's v1 wire format; and a
failed listing exited 0. Every test here drives the real `s3_delete_old`
through a fake `aws` on PATH that serves paginated `list-objects-v2` JSON
and records deletions, so the function is graded on what it deletes, keeps,
reports and refuses — not on what it logs.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

OLD = (datetime.now(UTC) - timedelta(days=35)).replace(microsecond=0)
FRESH = (datetime.now(UTC) - timedelta(days=2)).replace(microsecond=0)

#: One page per continuation token; the second page proves pagination is
#: followed rather than truncating at the first 1,000 keys.
PAGES = {
    "": {
        "Contents": [
            # Nested qdrant snapshot, ISO timestamp, expired.
            {"Key": "p/qdrant/actors/qdrant-actors-20261118T120000Z.snapshot.enc", "LastModified": OLD.isoformat()},
            # Nested clickhouse export, v1 WIRE timestamp, expired.
            {"Key": "p/clickhouse/events/events-20261118T120000Z.tsv.gz.enc", "LastModified": OLD.strftime("%a, %d %b %Y %H:%M:%S GMT")},
            # Flat postgres dump, fresh — must stay.
            {"Key": f"p/postgres/postgres-{FRESH:%Y%m%dT%H%M%SZ}.sql.gz.enc", "LastModified": FRESH.isoformat()},
            # Unrelated object sharing the prefix — never a candidate, however old.
            {"Key": "p/postgres/operator-notes.txt", "LastModified": OLD.isoformat()},
        ],
        "NextContinuationToken": "page2",
    },
    "page2": {
        "Contents": [
            # Expired flat postgres dump arriving on the second page.
            {"Key": "p/postgres/postgres-20261118T120000Z.sql.gz.enc", "LastModified": OLD.isoformat()},
        ],
    },
}

AWS = """#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
log = open(os.path.join(here, "aws-calls.log"), "a")
print(" ".join(args), file=log)
if "list-objects-v2" in args:
    if os.path.exists(os.path.join(here, "list.fail")):
        sys.exit(255)
    token = ""
    if "--continuation-token" in args:
        token = args[args.index("--continuation-token") + 1]
    pages = json.load(open(os.path.join(here, "pages.json")))
    print(json.dumps(pages[token]))
elif args[:2] == ["s3", "rm"]:
    open(os.path.join(here, "deleted.log"), "a").write(args[2] + "\\n")
sys.exit(0)
"""

RUNNER = """
set -euo pipefail
DRY_RUN=false
BACKUP_S3_BUCKET=s3://test
BACKUP_RETENTION_DAYS=30
log() { echo "$@"; }
source /dev/null
# Extract just s3_delete_old from the real script, then call it.
eval "$(awk '/^s3_delete_old\\(\\)/,/^}/' "$1")"
s3_delete_old "s3://test/p/${2}"
"""


@pytest.fixture
def harness(tmp_path: Path):
    shim = tmp_path / "aws"
    shim.write_text(AWS)
    shim.chmod(shim.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "pages.json").write_text(json.dumps(PAGES))
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}")

    def run(component: str, **extra_env: str):
        env_run = dict(env, **extra_env)
        return subprocess.run(
            ["bash", "-c", RUNNER, "_", str(ROOT / "scripts" / "backup.sh"), component],
            capture_output=True,
            text=True,
            env=env_run,
            cwd=tmp_path,
        )

    return tmp_path, run


def _deleted(tmp_path: Path) -> list[str]:
    p = tmp_path / "deleted.log"
    return p.read_text().splitlines() if p.exists() else []


def test_report_mode_deletes_nothing_and_names_every_candidate(harness):
    tmp_path, run = harness
    result = run("postgres")
    assert result.returncode == 0, result.stderr
    assert _deleted(tmp_path) == []
    out = result.stdout
    assert "RETENTION CANDIDATE (kept): p/qdrant/actors/qdrant-actors-20261118T120000Z.snapshot.enc" in out
    assert "RETENTION CANDIDATE (kept): p/clickhouse/events/events-20261118T120000Z.tsv.gz.enc" in out
    assert "RETENTION CANDIDATE (kept): p/postgres/postgres-20261118T120000Z.sql.gz.enc" in out
    assert "BACKUP_PRUNE_BACKLOG=delete" in out
    assert "operator-notes.txt" not in out


def test_delete_mode_prunes_nested_and_both_timestamp_formats(harness):
    tmp_path, run = harness
    result = run("postgres", BACKUP_PRUNE_BACKLOG="delete")
    assert result.returncode == 0, result.stderr
    deleted = _deleted(tmp_path)
    assert "s3://test/p/qdrant/actors/qdrant-actors-20261118T120000Z.snapshot.enc" in deleted
    assert "s3://test/p/clickhouse/events/events-20261118T120000Z.tsv.gz.enc" in deleted
    assert "s3://test/p/postgres/postgres-20261118T120000Z.sql.gz.enc" in deleted
    assert len(deleted) == 3, deleted  # fresh dump and unrelated file stay


def test_the_fresh_object_survives_the_boundary(harness):
    tmp_path, run = harness
    run("postgres", BACKUP_PRUNE_BACKLOG="delete")
    assert not any("postgres-" + FRESH.strftime("%Y%m%dT%H%M%SZ") in k for k in _deleted(tmp_path))


def test_an_unrelated_object_is_never_a_candidate(harness):
    tmp_path, run = harness
    run("postgres", BACKUP_PRUNE_BACKLOG="delete")
    assert not any("operator-notes" in k for k in _deleted(tmp_path))


def test_a_failed_listing_is_a_loud_failure_not_an_empty_pass(harness):
    tmp_path, run = harness
    (tmp_path / "list.fail").touch()
    result = run("postgres", BACKUP_PRUNE_BACKLOG="delete")
    assert result.returncode != 0
    assert "retention pass aborted" in result.stdout + result.stderr
    assert _deleted(tmp_path) == []


def test_pagination_reaches_the_second_page(harness):
    tmp_path, run = harness
    run("postgres", BACKUP_PRUNE_BACKLOG="delete")
    calls = (tmp_path / "aws-calls.log").read_text()
    assert "--continuation-token page2" in calls


@pytest.mark.parametrize("mode", ["report", "delete"])
def test_plugin_retention_only_targets_artifacts_written_by_backup_plugins(harness, mode):
    tmp_path, run = harness
    # Include both the original plaintext layout and today's encrypted objects.
    expected = {
        "marketplace-index-20261118T120000Z.json",
        "web-marketplace-index-20261118T120000Z.json.enc",
        "detections-20261118T120000Z.tar.gz.enc",
        "plugin-sdk-go-20261118T120000Z.tar.gz",
        "plugin-sdk-py-20261118T120000Z.tar.gz.enc",
    }
    unrelated = {
        "release.zip",
        "manual-20261118T120000Z.tar.gz",
        "other/marketplace-index-20261118T120000Z.json.enc",
        "archive/detections-20261118T120000Z.tar.gz",
        "marketplace-index.json",
        "postgres-20261118T120000Z.sql.gz.enc",
    }
    objects = [{"Key": f"p/plugins/{name}", "LastModified": OLD.isoformat()} for name in expected | unrelated]
    fresh = "marketplace-index-20261221T120000Z.json.enc"
    objects.append({"Key": f"p/plugins/{fresh}", "LastModified": FRESH.isoformat()})
    (tmp_path / "pages.json").write_text(json.dumps({"": {"Contents": objects}}))

    result = run("plugins", BACKUP_PRUNE_BACKLOG=mode)
    assert result.returncode == 0, result.stdout + result.stderr
    if mode == "report":
        assert _deleted(tmp_path) == []
        listed = {line.split(": ", 1)[1] for line in result.stdout.splitlines() if line.startswith("RETENTION CANDIDATE")}
        assert listed == {f"p/plugins/{name}" for name in expected}
    else:
        assert set(_deleted(tmp_path)) == {f"s3://test/p/plugins/{name}" for name in expected}
