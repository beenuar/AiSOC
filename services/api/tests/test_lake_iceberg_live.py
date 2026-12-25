"""The archive as an Iceberg table, through the shipped app on real PostgreSQL.

The archive objects are Parquet files in an S3 API (moto's ``moto_server``,
found on PATH, listening on this machine's private address because the
archive refuses loopback endpoints), written where the archive writes them.
ClickHouse is not involved here: exporting and verifying are covered by
``tests/isolation/test_lake_archive_live.py``; this proves the step after,
that verified months become an Iceberg table an independent reader can open
from its metadata location alone.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import time
import uuid
from datetime import UTC, date, datetime

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

BUCKET = "aisoc-archive-test"


def _private_address() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))
        return str(probe.getsockname()[0])
    finally:
        probe.close()


@pytest.fixture(scope="module")
def s3_endpoint():
    binary = shutil.which("moto_server")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if binary is None:
        if required:
            pytest.fail("moto_server must be on PATH: the S3 API this proof writes to")
        pytest.skip("no S3-compatible server on PATH")
    # The archive refuses loopback, so the stand-in listens on this host's
    # private address, and only there.
    host = _private_address()
    with socket.socket() as s:
        s.bind((host, 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([binary, "-H", host, "-p", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603
    endpoint = f"http://{host}:{port}"
    for _ in range(100):
        try:
            httpx.get(endpoint, timeout=0.5)
            break
        except httpx.HTTPError:
            time.sleep(0.1)
    try:
        yield endpoint
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _s3(endpoint: str):
    import boto3

    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id="ak", aws_secret_access_key="sk")


def _write_month(endpoint: str, tenant: uuid.UUID, month: date, rows: int) -> dict:
    """One archive object in the shape the export writes (ids and IPs as strings)."""
    import hashlib

    import pyarrow as pa
    import pyarrow.parquet as pq
    from app.services.lake_archive import object_path

    table = pa.table(
        {
            "event_id": [str(uuid.uuid4()) for _ in range(rows)],
            "tenant_id": [str(tenant)] * rows,
            "event_time": pa.array([datetime(month.year, month.month, 2, i, tzinfo=UTC) for i in range(rows)], type=pa.timestamp("ms")),
            "source_ip": ["203.0.113.7"] * rows,
            "dest_ip": ["198.51.100.9"] * rows,
            "connector_type": ["okta"] * rows,
            "raw_event": [json.dumps({"n": i}) for i in range(rows)],
        }
    )
    buf = io.BytesIO()
    pq.write_table(table, buf)
    body = buf.getvalue()
    key = object_path(tenant, month)
    _s3(endpoint).put_object(Bucket=BUCKET, Key=key, Body=body)
    return {
        "tenant_id": str(tenant),
        "month": f"{month:%Y-%m}",
        "row_count": rows,
        "format": "parquet",
        "files": [{"path": key, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}],
    }


@pytest_asyncio.fixture
async def env(s3_endpoint, monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the Iceberg archive proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.core.config import settings
    from app.db.database import engine as app_engine
    from app.main import app
    from app.security.credential_vault import get_vault

    monkeypatch.setattr(settings, "ARCHIVE_ALLOW_PRIVATE_ENDPOINTS", True)
    s3 = _s3(s3_endpoint)
    existing = {b["Name"] for b in s3.list_buckets().get("Buckets", [])}
    if BUCKET not in existing:
        s3.create_bucket(Bucket=BUCKET)

    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    who = {"tenant": tenant}
    perms = {"settings:read", "settings:write"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=who["tenant"], role="admin", email="lead@example.test", resolved_permissions=frozenset(perms)
        )

    vault = get_vault()
    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'ice', :slug)"), {"id": t, "slug": "ice-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"{uid.hex[:6]}@example.test"},
        )
        await conn.execute(
            text(
                "INSERT INTO lake_archive_policies (tenant_id, enabled, archive_years, s3_endpoint, s3_bucket, s3_region, "
                "s3_access_key_enc, s3_secret_key_enc, worm_declared) VALUES (:t, true, 7, :ep, :b, 'us-east-1', :ak, :sk, false)"
            ),
            {"t": tenant, "ep": s3_endpoint, "b": BUCKET, "ak": vault.encrypt("ak"), "sk": vault.encrypt("sk")},
        )

    async def verified(month: date, rows: int) -> dict:
        manifest = _write_month(s3_endpoint, tenant, month, rows)
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO lake_archive_partitions (id, tenant_id, month, status, manifest, exported_at, verified_at) "
                    "VALUES (:id, :t, :m, 'verified', CAST(:mf AS jsonb), now(), now())"
                ),
                {"id": uuid.uuid4(), "t": tenant, "m": month, "mf": json.dumps(manifest)},
            )
        return manifest

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, s3_endpoint, verified, who, tenant, other, perms, seed
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


def _read_independently(endpoint: str, metadata_location: str):
    """Open the table from its metadata file alone, as an outside engine would."""
    from pyiceberg.table import StaticTable

    table = StaticTable.from_metadata(
        metadata_location,
        properties={
            "s3.endpoint": endpoint,
            "s3.access-key-id": "ak",
            "s3.secret-access-key": "sk",
            "s3.region": "us-east-1",
            "s3.force-virtual-addressing": "false",
        },
    )
    files = sorted(task.file.file_path for task in table.scan().plan_files())
    return table.scan().to_arrow(), files


async def test_verified_months_become_an_iceberg_table_any_reader_can_open(env) -> None:
    client, endpoint, verified, _who, tenant, _other, _perms, seed = env
    assert (await client.get("/api/v1/lake/iceberg")).json()["metadataLocation"] is None, "no table before a verified month"
    september = await verified(date(2026, 9, 1), 3)
    october = await verified(date(2026, 10, 1), 2)

    first = await client.post("/api/v1/lake/iceberg/register")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["added"] == ["2026-09", "2026-10"] and body["rowCount"] == 5
    assert body["metadataLocation"].startswith(f"s3://{BUCKET}/aisoc-archive/iceberg/tenant={tenant}/")

    data, files = _read_independently(endpoint, body["metadataLocation"])
    assert data.num_rows == 5 and set(data.column("tenant_id").to_pylist()) == {str(tenant)}
    assert files == sorted(f"s3://{BUCKET}/{m['files'][0]['path']}" for m in (september, october)), (
        "data files referenced in place, not copied"
    )

    await verified(date(2026, 11, 1), 4)
    second = (await client.post("/api/v1/lake/iceberg/register")).json()
    assert second["added"] == ["2026-11"] and second["rowCount"] == 9
    assert second["metadataLocation"] != body["metadataLocation"], "a commit writes new metadata"
    assert _read_independently(endpoint, second["metadataLocation"])[0].num_rows == 9
    assert _read_independently(endpoint, body["metadataLocation"])[0].num_rows == 5, "the earlier snapshot still reads"

    again = (await client.post("/api/v1/lake/iceberg/register")).json()
    assert again["added"] == [] and again["rowCount"] == 9, "registering twice adds nothing"

    shown = (await client.get("/api/v1/lake/iceberg")).json()
    assert shown["months"] == ["2026-09", "2026-10", "2026-11"] and shown["rowCount"] == 9
    assert shown["read"]["duckdb"] == f"SELECT count(*) FROM iceberg_scan('{second['metadataLocation']}');"
    async with seed.connect() as conn:
        audit = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'lake.iceberg.register'"), {"t": tenant}
            )
        ).scalar_one()
    assert audit == 3


async def test_a_failed_commit_keeps_the_previous_table_and_says_why(env) -> None:
    client, endpoint, verified, who, tenant, other, perms, seed = env
    await verified(date(2026, 8, 1), 2)
    good = (await client.post("/api/v1/lake/iceberg/register")).json()

    missing = {"month": "2026-07", "row_count": 1, "files": [{"path": f"aisoc-archive/tenant={tenant}/month=2026-07/events.parquet"}]}
    async with seed.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO lake_archive_partitions (id, tenant_id, month, status, manifest, exported_at, verified_at) "
                "VALUES (:id, :t, '2026-07-01', 'verified', CAST(:mf AS jsonb), now(), now())"
            ),
            {"id": uuid.uuid4(), "t": tenant, "mf": json.dumps(missing)},
        )
    failed = await client.post("/api/v1/lake/iceberg/register")
    assert failed.status_code == 502
    shown = (await client.get("/api/v1/lake/iceberg")).json()
    assert shown["metadataLocation"] == good["metadataLocation"] and shown["lastError"]
    assert _read_independently(endpoint, shown["metadataLocation"])[0].num_rows == 2

    who["tenant"] = other
    assert (await client.get("/api/v1/lake/iceberg")).json()["metadataLocation"] is None, "another tenant's table is not visible"
    assert (await client.post("/api/v1/lake/iceberg/register")).status_code == 409, "no archive, no table"
    perms.discard("settings:write")
    assert (await client.post("/api/v1/lake/iceberg/register")).status_code == 403
