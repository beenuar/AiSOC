"""AiSOC findings delivered into Security Lake, on real PostgreSQL and a real S3 API.

The S3 side is an S3-compatible server (moto's, run as its own process from
the binary named by ``AISOC_TEST_MOTO_SERVER``) reached over HTTP by boto3,
the same client production uses against AWS. Each object is read back from
the bucket and opened as Parquet, so the assertions are on what Security Lake
would ingest: the partition path, one OCSF class per object, Zstandard, rows
sorted by time, and the Detection Finding fields.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

BUCKET = "aws-security-data-lake-us-east-1-aisoctest"
LOCATION = f"s3://{BUCKET}/ext/aisoc/"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def s3_endpoint():
    binary = os.environ.get("AISOC_TEST_MOTO_SERVER", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if not binary or not os.path.exists(binary):
        if required:
            pytest.fail("AISOC_TEST_MOTO_SERVER must name the S3-compatible server binary")
        pytest.skip("no S3-compatible server binary")
    port = _free_port()
    proc = subprocess.Popen([binary, "-H", "127.0.0.1", "-p", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603
    endpoint = f"http://127.0.0.1:{port}"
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

    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")


@pytest_asyncio.fixture
async def env(s3_endpoint, monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the Security Lake proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    monkeypatch.setenv("AISOC_SSRF_ALLOW_HOSTS", "127.0.0.1")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    perms = {"settings:read", "settings:write"}

    def _user() -> CurrentUser:
        return CurrentUser(user_id=uid, tenant_id=tenant, role="admin", email="lead@example.test", resolved_permissions=frozenset(perms))

    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'lake', :slug)"), {"id": t, "slug": "sl-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"{uid.hex[:6]}@example.test"},
        )

    async def add_alert(t: uuid.UUID, title: str, created: datetime, updated: datetime, **extra: object) -> uuid.UUID:
        aid = uuid.uuid4()
        cols = {
            "severity": "high",
            "status": "new",
            "mitre_tactics": [],
            "mitre_techniques": [],
            "affected_ips": [],
            "affected_hosts": [],
            "affected_users": [],
            "iocs": [],
        } | extra
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, status, rule_id, rule_name, mitre_tactics, mitre_techniques, "
                    "affected_ips, affected_hosts, affected_users, iocs, created_at, updated_at) VALUES (:id, :t, :title, :sev, :st, "
                    ":rid, :rname, CAST(:mta AS jsonb), CAST(:mte AS jsonb), CAST(:ips AS jsonb), CAST(:hosts AS jsonb), "
                    "CAST(:users AS jsonb), CAST(:iocs AS jsonb), :c, :u)"
                ),
                {
                    "id": aid,
                    "t": t,
                    "title": title,
                    "sev": cols["severity"],
                    "st": cols["status"],
                    "rid": cols.get("rule_id"),
                    "rname": cols.get("rule_name"),
                    "mta": json.dumps(cols["mitre_tactics"]),
                    "mte": json.dumps(cols["mitre_techniques"]),
                    "ips": json.dumps(cols["affected_ips"]),
                    "hosts": json.dumps(cols["affected_hosts"]),
                    "users": json.dumps(cols["affected_users"]),
                    "iocs": json.dumps(cols["iocs"]),
                    "c": created,
                    "u": updated,
                },
            )
        return aid

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, tenant, other, add_alert
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


def _settings(endpoint: str, **over: object) -> dict[str, object]:
    return {
        "enabled": True,
        "sourceLocation": LOCATION,
        "region": "us-east-1",
        "accountId": "external",
        "s3Endpoint": endpoint,
        "accessKey": "lake-access-id",
        "secretKey": "lake-secret-value",
    } | over


def _read(endpoint: str, key: str):
    import pyarrow.parquet as pq

    body = _s3(endpoint).get_object(Bucket=BUCKET, Key=key)["Body"].read()
    return body, pq.ParquetFile(io.BytesIO(body))


async def test_findings_land_as_ocsf_detection_findings_partitioned_for_security_lake(env, s3_endpoint) -> None:
    client, _perms, seed, tenant, other, add_alert = env
    s3 = _s3(s3_endpoint)
    try:
        s3.create_bucket(Bucket=BUCKET)
    except s3.exceptions.BucketAlreadyOwnedByYou:
        pass
    now = datetime.now(UTC)
    early = await add_alert(
        tenant,
        "Credential stuffing against VPN",
        now - timedelta(hours=27),
        now - timedelta(hours=2),
        severity="critical",
        rule_id="det-auth-001",
        rule_name="VPN spray",
        mitre_tactics=["credential-access"],
        mitre_techniques=["T1110.003"],
        affected_users=["alice@example.com", "svc-backup"],
        affected_ips=["203.0.113.7"],
        iocs=[{"type": "domain", "value": "examp1e-login.com"}],
    )
    late = await add_alert(tenant, "Beacon to rare domain", now - timedelta(hours=3), now - timedelta(hours=1), severity="medium")
    await add_alert(other, "Someone else's finding", now - timedelta(hours=3), now - timedelta(hours=1))

    saved = await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint))
    assert saved.status_code == 200, saved.text
    assert saved.json()["keysStored"] is True
    assert "lake-access-id" not in saved.text and "lake-secret-value" not in saved.text, "keys are never echoed"

    run = (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"]
    assert [d["status"] for d in run] == ["delivered", "delivered"], run
    days = sorted(d["event_day"] for d in run)
    assert days == sorted({(now - timedelta(hours=27)).date().isoformat(), (now - timedelta(hours=3)).date().isoformat()})

    seen_ids: set[str] = set()
    for d in run:
        key = d["object_key"].removeprefix(f"s3://{BUCKET}/")
        day = d["event_day"].replace("-", "")
        assert key.startswith(f"ext/aisoc/region=us-east-1/accountId=external/eventDay={day}/") and key.endswith(".parquet")
        body, pf = _read(s3_endpoint, key)
        assert hashlib.sha256(body).hexdigest() == d["sha256"] and len(body) == d["bytes"]
        assert pf.metadata.row_group(0).column(0).compression == "ZSTD"
        rows = pf.read().to_pylist()
        assert len(rows) == d["rows"]
        assert {r["class_uid"] for r in rows} == {2004}, "one OCSF class per object"
        assert [r["time"] for r in rows] == sorted(r["time"] for r in rows)
        for r in rows:
            seen_ids.add(r["finding_info"]["uid"])
            assert (r["activity_id"], r["type_uid"], r["category_uid"]) == (1, 200401, 2)
            assert r["metadata"]["version"] == "1.3.0" and r["metadata"]["tenant_uid"] == str(tenant)
            assert r["metadata"]["product"]["name"] == "AiSOC"
            if r["finding_info"]["uid"] == str(early):
                assert (r["severity_id"], r["status_id"]) == (5, 1)
                assert r["finding_info"]["analytic"] == {"uid": "det-auth-001", "name": "VPN spray", "type_id": 1, "type": "Rule"}
                assert r["finding_info"]["attacks"] == [{"technique": {"uid": "T1110.003"}, "tactic": {"name": "credential-access"}}]
                assert {(o["type_id"], o["value"]) for o in r["observables"]} == {
                    (5, "alice@example.com"),
                    (4, "svc-backup"),
                    (2, "203.0.113.7"),
                    (1, "examp1e-login.com"),
                }
    assert seen_ids == {str(early), str(late)}, "only this tenant's findings"

    # Resolving one finding delivers it again, as a Close.
    async with seed.begin() as conn:
        await conn.execute(text("UPDATE alerts SET status = 'resolved', updated_at = clock_timestamp() WHERE id = :id"), {"id": late})
    again = (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"]
    assert len(again) == 1
    (_, pf) = _read(s3_endpoint, again[0]["object_key"].removeprefix(f"s3://{BUCKET}/"))
    (row,) = pf.read().to_pylist()
    assert (row["finding_info"]["uid"], row["activity_id"], row["type_uid"], row["status_id"]) == (str(late), 3, 200403, 4)
    assert (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"] == [], "nothing changed, nothing written"

    log = (await client.get("/api/v1/security-lake/deliveries")).json()["items"]
    assert [i["status"] for i in log] == ["delivered"] * 3


async def test_a_failed_write_is_recorded_and_the_watermark_holds(env, s3_endpoint) -> None:
    client, _perms, seed, tenant, _other, add_alert = env
    now = datetime.now(UTC)
    await add_alert(tenant, "Lateral movement", now - timedelta(hours=2), now - timedelta(hours=1))
    missing = "aws-security-data-lake-us-east-1-missing"
    assert (
        await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint, sourceLocation=f"s3://{missing}/ext/aisoc/"))
    ).status_code == 200
    failed = (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"]
    assert [d["status"] for d in failed] == ["failed"] and "NoSuchBucket" in failed[0]["error"]
    assert (await client.get("/api/v1/security-lake/settings")).json()["lastExportedAt"] is None

    s3 = _s3(s3_endpoint)
    s3.create_bucket(Bucket=missing)
    retried = (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"]
    assert [d["status"] for d in retried] == ["delivered"] and retried[0]["rows"] == 1, "the failed window is delivered on the next run"


async def test_assumes_the_provider_role_when_one_is_given(env, s3_endpoint) -> None:
    client, _perms, _seed, tenant, _other, add_alert = env
    s3 = _s3(s3_endpoint)
    try:
        s3.create_bucket(Bucket=BUCKET)
    except s3.exceptions.BucketAlreadyOwnedByYou:
        pass
    now = datetime.now(UTC)
    await add_alert(tenant, "Role path", now - timedelta(hours=2), now - timedelta(hours=1))
    body = _settings(s3_endpoint, roleArn="arn:aws:iam::123456789012:role/AmazonSecurityLake-Provider-aisoc", externalId="aisoc-ext")
    assert (await client.put("/api/v1/security-lake/settings", json=body)).status_code == 200
    run = (await client.post("/api/v1/security-lake/deliveries/run")).json()["deliveries"]
    assert [d["status"] for d in run] == ["delivered"]


async def test_settings_are_validated_and_permissioned(env, s3_endpoint) -> None:
    client, perms, seed, tenant, _other, _add = env
    assert (await client.get("/api/v1/security-lake/settings")).json()["configured"] is False
    assert (await client.post("/api/v1/security-lake/deliveries/run")).status_code == 409, "off until the tenant turns it on"
    bad = await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint, sourceLocation="https://example.com/x"))
    assert bad.status_code == 422 and "source_location" in bad.text
    meta = await client.put("/api/v1/security-lake/settings", json=_settings("http://169.254.169.254"))
    assert meta.status_code == 422
    assert (
        await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint, accessKey="only-one", secretKey=""))
    ).status_code == 422
    ok = await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint, enabled=False))
    assert ok.status_code == 200
    async with seed.connect() as conn:
        stored = (
            await conn.execute(text("SELECT access_key_enc FROM aisoc_security_lake_settings WHERE tenant_id = :t"), {"t": tenant})
        ).scalar_one()
        audit = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'security_lake.settings.update'"), {"t": tenant}
            )
        ).scalar_one()
    assert stored.startswith("vault:") and audit == 1
    perms.discard("settings:write")
    assert (await client.put("/api/v1/security-lake/settings", json=_settings(s3_endpoint))).status_code == 403
    perms.discard("settings:read")
    assert (await client.get("/api/v1/security-lake/deliveries")).status_code == 403
