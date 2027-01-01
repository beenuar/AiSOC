"""Exercise the restore CLI with a disposable checkout and no live stores."""

from __future__ import annotations

import gzip
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TS = "20261222T120000Z"
KEY = secrets.token_hex(32)

# The ClickHouse list operation returns table prefixes. Record actual downloads
# so skipping the entire restore cannot make a rehearsal pass.
AWS = """#!/bin/sh
src="$PWD/bucket/${3#s3://test/p/}"
case "$2" in
    ls) case "$3" in
            s3://test/p/clickhouse/)
                [ -f "$src/list.error" ] && exit 255
                test -d "$src/events" && echo 'PRE events/' ;;
            s3://test/p/clickhouse/events/*)
                [ -f "$src.list.error" ] && exit 255
                test -f "$src" ;;
            s3://test/p/qdrant/)
                [ -f "$src/list.error" ] && exit 255
                test -d "$src" && echo 'PRE actors/' ;;
            *) test -f "$src" ;;
        esac ;;
    cp) [ -e "$src.error" ] && exit 1; cp "$src" "$4" || exit 1; basename "$src" >> downloads ;;
    *) exit 1 ;;
esac
"""


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("restore.sh", "backup_crypt.py"):
        shutil.copy(ROOT / "scripts" / name, scripts)
    for cmd in ("aws", "psql", "curl"):
        stub = scripts / cmd
        stub.write_text(AWS if cmd == "aws" else "#!/bin/sh\ncat >> writes\n")
        stub.chmod(0o755)

    bucket = tmp_path / "bucket"
    for directory in ("postgres", "clickhouse/events", "plugins"):
        (bucket / directory).mkdir(parents=True)
    (bucket / f"postgres/postgres-{TS}.sql.gz").write_bytes(gzip.compress(b"SELECT 1;\n"))
    (bucket / f"clickhouse/events/events-{TS}.tsv.gz").write_bytes(gzip.compress(b"id\n17\n"))
    (bucket / f"plugins/marketplace-index-{TS}.json").write_text("[]")
    for directory in ("marketplace", "apps/web/public/marketplace"):
        (tmp_path / directory).mkdir(parents=True)
        (tmp_path / directory / "index.json").write_text("[1]")
    (tmp_path / "packages").mkdir()
    for name in ("detections", "plugin-sdk-go"):
        with tarfile.open(bucket / f"plugins/{name}-{TS}.tar.gz", "w:gz") as archive:
            archive.add(bucket / f"plugins/marketplace-index-{TS}.json", arcname=f"{name}/data.json")
    return tmp_path


def restore(checkout: Path, component: str, *flags: str, success: bool = True) -> None:
    run = subprocess.run(
        ["bash", "scripts/restore.sh", "--timestamp", TS, "--component", component, *flags],
        cwd=checkout,
        env={
            "PATH": f"{checkout}/scripts:{os.environ['PATH']}",
            "BACKUP_S3_BUCKET": "s3://test",
            "BACKUP_S3_PREFIX": "p",
            "POSTGRES_URL": "" if component == "all" else "test",
            "QDRANT_URL": "test",
            "BACKUP_ENCRYPTION_KEY": KEY,
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert (run.returncode == 0) == success, run.stdout + run.stderr


@pytest.mark.parametrize("component", ["postgres", "clickhouse", "plugins", "all"])
def test_rehearsal_downloads_without_writing_to_targets(checkout: Path, component: str) -> None:
    source = checkout / "bucket"
    if component != "all":
        source /= component

    restore(checkout, component, "--dry-run")
    assert set((checkout / "downloads").read_text().splitlines()) == {p.name for p in source.rglob("*") if p.is_file()}
    assert not (checkout / "writes").exists()
    assert (checkout / "marketplace/index.json").read_text() == "[1]"
    assert (checkout / "apps/web/public/marketplace/index.json").read_text() == "[1]"
    assert not (checkout / "detections").exists()
    assert not (checkout / "packages/plugin-sdk-go").exists()


def test_normal_restore_still_writes(checkout: Path) -> None:
    for component in ("postgres", "clickhouse", "plugins"):
        restore(checkout, component)
    assert (checkout / "writes").read_bytes() == b"SELECT 1;\nid\n17\n"
    assert (checkout / "marketplace/index.json").read_text() == "[]"
    assert (checkout / "apps/web/public/marketplace/index.json").read_text() == "[]"
    assert (checkout / "detections/data.json").read_text() == "[]"
    assert (checkout / "packages/plugin-sdk-go/data.json").read_text() == "[]"


def test_encrypted_plugins_are_staged_before_replay(checkout: Path) -> None:
    plugins = checkout / "bucket/plugins"
    (plugins / f"web-marketplace-index-{TS}.json").write_text("[2]")
    for artifact in list(plugins.iterdir()):
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/backup_crypt.py"), "encrypt", str(artifact)],
            env={"BACKUP_ENCRYPTION_KEY": KEY},
            check=True,
        )
        artifact.unlink()

    restore(checkout, "plugins", "--dry-run")
    assert set((checkout / "downloads").read_text().splitlines()) == {p.name for p in plugins.iterdir()}
    assert (checkout / "marketplace/index.json").read_text() == "[1]"
    assert (checkout / "apps/web/public/marketplace/index.json").read_text() == "[1]"
    assert not (checkout / "detections").exists()
    assert not (checkout / "packages/plugin-sdk-go").exists()

    restore(checkout, "plugins")
    assert (checkout / "marketplace/index.json").read_text() == "[]"
    assert (checkout / "apps/web/public/marketplace/index.json").read_text() == "[2]"
    assert (checkout / "detections/data.json").read_text() == "[]"
    assert (checkout / "packages/plugin-sdk-go/data.json").read_text() == "[]"


@pytest.mark.parametrize("component", ["postgres", "clickhouse"])
def test_rehearsal_rejects_incomplete_dumps(checkout: Path, component: str) -> None:
    dump = next((checkout / "bucket" / component).rglob("*.gz"))
    dump.write_bytes(dump.read_bytes()[:-6])
    restore(checkout, component, "--dry-run", success=False)
    assert not (checkout / "writes").exists()


def test_present_but_unreadable_optional_artifact_is_a_failure(checkout: Path) -> None:
    artifact = checkout / f"bucket/redis/redis-{TS}.rdb"
    artifact.parent.mkdir()
    artifact.touch()
    artifact.with_suffix(".rdb.error").touch()
    restore(checkout, "redis", "--dry-run", success=False)


@pytest.mark.parametrize("prefix", ["qdrant-", ""])
def test_qdrant_rehearsal_and_replay_use_the_uploaded_snapshot(checkout: Path, prefix: str) -> None:
    # backup.sh includes the store name in the key. Keep accepting the
    # shorter spelling that restore.sh originally looked for as well.
    snapshot = checkout / f"bucket/qdrant/actors/{prefix}actors-{TS}.snapshot"
    snapshot.parent.mkdir(parents=True)
    data = b"collection snapshot"
    snapshot.write_bytes(data)
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/backup_crypt.py"), "encrypt", str(snapshot)],
        env={"BACKUP_ENCRYPTION_KEY": KEY},
        check=True,
    )
    snapshot.unlink()
    # Capture the file passed to curl's multipart upload.
    (checkout / "scripts/curl").write_text("""#!/bin/sh
for arg do
    case "$arg" in
        snapshot=@*) cat "${arg#snapshot=@}" > writes; exit $? ;;
    esac
done
exit 1
""")

    (checkout / "downloads").touch()
    restore(checkout, "qdrant", "--dry-run")
    assert (checkout / "downloads").read_text().splitlines() == [snapshot.name + ".enc"]
    assert not (checkout / "writes").exists()

    restore(checkout, "qdrant")
    assert (checkout / "writes").read_bytes() == data


def test_qdrant_skips_other_dates_but_fails_on_an_unreadable_snapshot(checkout: Path) -> None:
    directory = checkout / "bucket/qdrant/actors"
    directory.mkdir(parents=True)
    (directory / "qdrant-actors-20261221T120000Z.snapshot").touch()
    restore(checkout, "qdrant", "--dry-run")

    snapshot = directory / f"qdrant-actors-{TS}.snapshot"
    snapshot.touch()
    snapshot.with_suffix(".snapshot.error").touch()
    restore(checkout, "qdrant", "--dry-run", success=False)


def test_qdrant_listing_failure_is_not_an_empty_backup(checkout: Path) -> None:
    directory = checkout / "bucket/qdrant"
    directory.mkdir()
    (directory / "list.error").touch()
    restore(checkout, "qdrant", "--dry-run", success=False)


@pytest.mark.parametrize("flags", [(), ("--dry-run",)])
@pytest.mark.parametrize("failure", ["directory", "plain", "encrypted"])
def test_clickhouse_listing_failure_is_not_an_empty_backup(checkout: Path, flags: tuple[str, ...], failure: str) -> None:
    directory = checkout / "bucket/clickhouse"
    dump = directory / f"events/events-{TS}.tsv.gz"
    if failure == "directory":
        (directory / "list.error").touch()
    elif failure == "plain":
        dump.with_suffix(".gz.list.error").touch()
    else:
        dump.rename(dump.with_suffix(".gz.enc"))
        dump.with_suffix(".gz.enc.list.error").touch()

    restore(checkout, "clickhouse", *flags, success=False)
    assert not (checkout / "downloads").exists()
    assert not (checkout / "writes").exists()


def test_clickhouse_skips_empty_prefix_and_other_dates(checkout: Path) -> None:
    directory = checkout / "bucket/clickhouse/events"
    dump = directory / f"events-{TS}.tsv.gz"
    dump.rename(directory / "events-20261221T120000Z.tsv.gz")
    restore(checkout, "clickhouse", "--dry-run")
    shutil.rmtree(directory)
    restore(checkout, "clickhouse", "--dry-run")
    assert not (checkout / "downloads").exists()
    assert not (checkout / "writes").exists()
