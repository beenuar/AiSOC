"""AiSOC findings delivered into the customer's Amazon Security Lake.

Security Lake accepts a custom source as Apache Parquet holding one OCSF event
class per object, under the S3 location it returns when the source is
registered, partitioned ``region=<region>/accountId=<account>/eventDay=<YYYYMMDD>``
with the event day in UTC, and records in each object sorted by time. It takes
OCSF 1.3 and earlier and prefers Zstandard compression. This module writes a
tenant's alerts that way, as OCSF 1.3.0 Detection Findings (class 2004).

Each run reads the alerts whose ``updated_at`` passed the tenant's watermark.
An alert first seen in this run is a ``Create`` (activity 1); one seen before
is an ``Update`` (2), or a ``Close`` (3) when its status is resolved. Every
object written is recorded with its row count and SHA-256, and a failure is
recorded with its reason, so what reached the lake can be checked from the
console and against the bucket.

Credentials: a deployment in AWS normally gives no keys and assumes the
provider role Security Lake issued for the source (``role_arn`` with its
``external_id``); keys, when given, are vault-encrypted at rest and decrypted
only for the run.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import io
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app._vendor.ssrf_guard import validate_outbound_url
from app.security.credential_vault import get_vault
from app.services.alert_status import RESOLVED_STATUSES

OCSF_VERSION = "1.3.0"
CLASS_UID = 2004
CATEGORY_UID = 2
FIRST_RUN_LOOKBACK = timedelta(days=1)
BATCH = 5000

_SEVERITY = {"info": 1, "informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_SEVERITY_NAME = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
# Finding status (OCSF finding.json): 1 New, 2 In Progress, 3 Suppressed, 4 Resolved.
_STATUS_NAME = {1: "New", 2: "In Progress", 3: "Suppressed", 4: "Resolved"}
_ACTIVITY_NAME = {1: "Create", 2: "Update", 3: "Close"}
# Observable type_id values from the OCSF 1.3.0 dictionary.
_OBS_HOSTNAME, _OBS_IP, _OBS_USER, _OBS_EMAIL, _OBS_URL, _OBS_FILE, _OBS_HASH = 1, 2, 4, 5, 6, 7, 8
_IOC_OBSERVABLE = {
    "ip": (_OBS_IP, "IP Address"),
    "domain": (_OBS_HOSTNAME, "Hostname"),
    "hostname": (_OBS_HOSTNAME, "Hostname"),
    "url": (_OBS_URL, "URL String"),
    "email": (_OBS_EMAIL, "Email Address"),
    "hash": (_OBS_HASH, "Hash"),
    "md5": (_OBS_HASH, "Hash"),
    "sha1": (_OBS_HASH, "Hash"),
    "sha256": (_OBS_HASH, "Hash"),
    "file": (_OBS_FILE, "File Name"),
    "filename": (_OBS_FILE, "File Name"),
}

_LOCATION_RE = re.compile(r"^s3://(?P<bucket>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])/(?P<prefix>[A-Za-z0-9!_.*'()/\-]+?)/?$")
_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_ACCOUNT_RE = re.compile(r"^(\d{12}|external|external_[A-Za-z0-9\-]{1,64})$")
_ROLE_RE = re.compile(r"^arn:aws[a-z\-]*:iam::\d{12}:role/[\w+=,.@/\-]{1,512}$")


class SecurityLakeConfigError(ValueError):
    """The settings cannot name a valid Security Lake destination."""


def parse_location(location: str) -> tuple[str, str]:
    """Split the source location Security Lake returned into bucket and prefix."""
    m = _LOCATION_RE.match((location or "").strip())
    if not m:
        raise SecurityLakeConfigError(
            "source_location must be the S3 location Security Lake returned for the custom source, "
            f"such as s3://aws-security-data-lake-us-east-1-abc/ext/aisoc/ (got {location!r})"
        )
    return m["bucket"], m["prefix"].strip("/")


def validate_settings(values: dict[str, Any]) -> None:
    """Refuse settings that cannot reach a Security Lake source."""
    parse_location(str(values.get("source_location") or ""))
    if not _REGION_RE.match(str(values.get("region") or "")):
        raise SecurityLakeConfigError(f"region must be an AWS region such as us-east-1 (got {values.get('region')!r})")
    if not _ACCOUNT_RE.match(str(values.get("account_id") or "")):
        raise SecurityLakeConfigError("account_id must be a 12-digit AWS account, 'external', or 'external_<id>'")
    role = str(values.get("role_arn") or "")
    if role and not _ROLE_RE.match(role):
        raise SecurityLakeConfigError(f"role_arn must be an IAM role ARN (got {role!r})")
    endpoint = str(values.get("s3_endpoint") or "")
    if endpoint:
        validate_outbound_url(endpoint)


def object_key(prefix: str, region: str, account_id: str, day: datetime, run_id: uuid.UUID) -> str:
    return f"{prefix}/region={region}/accountId={account_id}/eventDay={day:%Y%m%d}/aisoc-{run_id}.parquet"


# ---------------------------------------------------------------------------
# OCSF mapping
# ---------------------------------------------------------------------------


@functools.cache
def ocsf_schema() -> Any:
    """The Parquet schema of one OCSF Detection Finding record.

    Built on first use so importing this module does not load pyarrow: the
    API's entrypoint is imported on its declared dependency floor without it.
    """
    import pyarrow as pa

    _STR = pa.string()
    _I32 = pa.int32()
    _I64 = pa.int64()

    _PRODUCT = pa.struct([("name", _STR), ("vendor_name", _STR), ("version", _STR)])
    _METADATA = pa.struct([("product", _PRODUCT), ("version", _STR), ("uid", _STR), ("tenant_uid", _STR), ("log_name", _STR)])
    _ANALYTIC = pa.struct([("uid", _STR), ("name", _STR), ("type_id", _I32), ("type", _STR)])
    _ATTACK = pa.struct([("technique", pa.struct([("uid", _STR)])), ("tactic", pa.struct([("name", _STR)]))])
    _FINDING_INFO = pa.struct(
        [
            ("uid", _STR),
            ("title", _STR),
            ("desc", _STR),
            ("created_time", _I64),
            ("modified_time", _I64),
            ("analytic", _ANALYTIC),
            ("attacks", pa.list_(_ATTACK)),
            ("types", pa.list_(_STR)),
        ]
    )
    _OBSERVABLE = pa.struct([("name", _STR), ("type_id", _I32), ("type", _STR), ("value", _STR)])
    _RESOURCE = pa.struct([("name", _STR), ("type", _STR)])

    return pa.schema(
        [
            ("activity_id", _I32),
            ("activity_name", _STR),
            ("category_uid", _I32),
            ("category_name", _STR),
            ("class_uid", _I32),
            ("class_name", _STR),
            ("type_uid", _I64),
            ("type_name", _STR),
            ("severity_id", _I32),
            ("severity", _STR),
            ("status_id", _I32),
            ("status", _STR),
            ("time", _I64),
            ("message", _STR),
            ("confidence_score", _I32),
            ("metadata", _METADATA),
            ("finding_info", _FINDING_INFO),
            ("observables", pa.list_(_OBSERVABLE)),
            ("resources", pa.list_(_RESOURCE)),
        ]
    )


def _ms(value: datetime | None) -> int | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return int(value.timestamp() * 1000)


def _status_id(status: str | None) -> int:
    s = (status or "").lower()
    if s in RESOLVED_STATUSES:
        return 4
    if s in ("suppressed", "snoozed"):
        return 3
    if s in ("new", ""):
        return 1
    return 2


def _strings(values: Any) -> list[str]:
    return [str(v) for v in (values or []) if v not in (None, "")]


def _observables(alert: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    def add(name: str, type_id: int, type_name: str, value: str) -> None:
        if (type_id, value) not in seen:
            seen.add((type_id, value))
            out.append({"name": name, "type_id": type_id, "type": type_name, "value": value})

    for ip in _strings(alert.affected_ips):
        add("affected_ip", _OBS_IP, "IP Address", ip)
    for host in _strings(alert.affected_hosts):
        add("affected_host", _OBS_HOSTNAME, "Hostname", host)
    for user in _strings(alert.affected_users):
        if "@" in user:
            add("affected_user", _OBS_EMAIL, "Email Address", user)
        else:
            add("affected_user", _OBS_USER, "User Name", user)
    for ioc in alert.iocs or []:
        if not isinstance(ioc, dict):
            continue
        value = str(ioc.get("value") or "")
        kind = str(ioc.get("type") or ioc.get("ioc_type") or "").lower()
        if value and kind in _IOC_OBSERVABLE:
            type_id, type_name = _IOC_OBSERVABLE[kind]
            add("ioc", type_id, type_name, value)
    return out


def to_ocsf(alert: Any, tenant_id: uuid.UUID, previous_watermark: datetime | None, product_version: str) -> dict[str, Any]:
    """One alert as an OCSF 1.3.0 Detection Finding."""
    created = alert.created_at
    first_delivery = previous_watermark is None or created > previous_watermark
    status_id = _status_id(alert.status)
    activity_id = 1 if first_delivery else (3 if status_id == 4 else 2)
    severity_id = _SEVERITY.get((alert.severity or "").lower(), 0)
    event_time = created if activity_id == 1 else alert.updated_at
    techniques = _strings(alert.mitre_techniques)
    tactics = _strings(alert.mitre_tactics)
    attacks = [{"technique": {"uid": t}, "tactic": {"name": tactics[0]} if tactics else None} for t in techniques]
    rule_uid = alert.rule_id or None
    resources = [{"name": h, "type": "host"} for h in _strings(alert.affected_hosts)] + [
        {"name": a, "type": "asset"} for a in _strings(alert.affected_assets)
    ]
    return {
        "activity_id": activity_id,
        "activity_name": _ACTIVITY_NAME[activity_id],
        "category_uid": CATEGORY_UID,
        "category_name": "Findings",
        "class_uid": CLASS_UID,
        "class_name": "Detection Finding",
        "type_uid": CLASS_UID * 100 + activity_id,
        "type_name": f"Detection Finding: {_ACTIVITY_NAME[activity_id]}",
        "severity_id": severity_id,
        "severity": _SEVERITY_NAME[severity_id],
        "status_id": status_id,
        "status": _STATUS_NAME[status_id],
        "time": _ms(event_time),
        "message": alert.title,
        "confidence_score": alert.confidence,
        "metadata": {
            "product": {"name": "AiSOC", "vendor_name": "AiSOC", "version": product_version},
            "version": OCSF_VERSION,
            "uid": str(alert.id),
            "tenant_uid": str(tenant_id),
            "log_name": "aisoc-findings",
        },
        "finding_info": {
            "uid": str(alert.id),
            "title": alert.title,
            "desc": alert.ai_summary or alert.description,
            "created_time": _ms(created),
            "modified_time": _ms(alert.updated_at),
            "analytic": {"uid": rule_uid, "name": alert.rule_name, "type_id": 1, "type": "Rule"} if rule_uid else None,
            "attacks": attacks,
            "types": [alert.category] if alert.category else [],
        },
        "observables": _observables(alert),
        "resources": resources,
    }


def to_parquet(records: list[dict[str, Any]]) -> bytes:
    """Records sorted by time, written as one Zstandard Parquet object."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    ordered = sorted(records, key=lambda r: r["time"] or 0)
    table = pa.Table.from_pylist(ordered, schema=ocsf_schema())
    buf = io.BytesIO()
    pq.write_table(table, buf, compression="zstd", data_page_size=1024 * 1024)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Destination:
    bucket: str
    prefix: str
    region: str
    account_id: str
    endpoint: str
    role_arn: str
    external_id: str
    access_key: str
    secret_key: str


def destination_from_row(row: Any) -> Destination:
    values = dict(row._mapping)
    validate_settings(values)
    bucket, prefix = parse_location(values["source_location"])
    vault = get_vault()
    return Destination(
        bucket=bucket,
        prefix=prefix,
        region=values["region"],
        account_id=values["account_id"],
        endpoint=values["s3_endpoint"] or "",
        role_arn=values["role_arn"] or "",
        external_id=values["external_id"] or "",
        access_key=vault.decrypt(values["access_key_enc"]) if values["access_key_enc"] else "",
        secret_key=vault.decrypt(values["secret_key_enc"]) if values["secret_key_enc"] else "",
    )


def _s3_client(dest: Destination) -> Any:
    import boto3

    base: dict[str, Any] = {"region_name": dest.region}
    if dest.endpoint:
        base["endpoint_url"] = dest.endpoint
    if dest.access_key and dest.secret_key:
        base["aws_access_key_id"] = dest.access_key
        base["aws_secret_access_key"] = dest.secret_key
    if dest.role_arn:
        sts = boto3.client("sts", **base)
        assume: dict[str, Any] = {"RoleArn": dest.role_arn, "RoleSessionName": "aisoc-security-lake"}
        if dest.external_id:
            assume["ExternalId"] = dest.external_id
        creds = sts.assume_role(**assume)["Credentials"]
        base["aws_access_key_id"] = creds["AccessKeyId"]
        base["aws_secret_access_key"] = creds["SecretAccessKey"]
        base["aws_session_token"] = creds["SessionToken"]
    return boto3.client("s3", **base)


def _put(dest: Destination, key: str, body: bytes) -> None:
    _s3_client(dest).put_object(Bucket=dest.bucket, Key=key, Body=body, ContentType="application/vnd.apache.parquet")


# Literal statements, not composed at runtime, so no part of the SQL text is
# built from a variable.
_SETTINGS_SQL = text(
    "SELECT enabled, source_location, region, account_id, role_arn, external_id, s3_endpoint, access_key_enc, "
    "secret_key_enc, last_exported_at FROM aisoc_security_lake_settings WHERE tenant_id = :t"
)
_CHANGED_ALERTS_SQL = text(
    "SELECT id, title, description, severity, status, category, mitre_tactics, mitre_techniques, rule_id, rule_name, "
    "confidence, ai_summary, affected_ips, affected_hosts, affected_users, affected_assets, iocs, created_at, updated_at "
    "FROM alerts WHERE tenant_id = :t AND updated_at > :since AND updated_at <= :now ORDER BY updated_at LIMIT :n"
)


async def settings_row(db: AsyncSession, tenant_id: uuid.UUID) -> Any:
    return (
        await db.execute(
            _SETTINGS_SQL,
            {"t": tenant_id},
        )
    ).first()


async def _record(db: AsyncSession, tenant_id: uuid.UUID, **values: Any) -> dict[str, Any]:
    row = (
        await db.execute(
            text(
                "INSERT INTO aisoc_security_lake_deliveries "
                "(tenant_id, status, event_day, object_key, rows, bytes, sha256, window_end, error) "
                "VALUES (:t, :status, :event_day, :object_key, :rows, :bytes, :sha256, :window_end, :error) "
                "RETURNING id, created_at"
            ),
            {"t": tenant_id, "event_day": None, "object_key": None, "rows": 0, "bytes": 0, "sha256": None, "error": None} | values,
        )
    ).one()
    return {"id": str(row.id), **{k: v for k, v in values.items() if k != "window_end"}}


async def deliver_tenant(
    db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None, product_version: str = "unknown"
) -> list[dict[str, Any]]:
    """Write the tenant's changed alerts to its Security Lake source.

    Returns what was recorded: one entry per object delivered, or one failure.
    The watermark only moves when every object of the run was written.
    """
    now = now or datetime.now(UTC)
    row = await settings_row(db, tenant_id)
    if row is None or not row.enabled:
        return []
    try:
        dest = destination_from_row(row)
    except (SecurityLakeConfigError, ValueError) as exc:
        return [await _record(db, tenant_id, status="failed", error=f"settings: {exc}", window_end=now)]

    previous = row.last_exported_at
    since = previous or now - FIRST_RUN_LOOKBACK
    alerts = (
        await db.execute(
            _CHANGED_ALERTS_SQL,
            {"t": tenant_id, "since": since, "now": now, "n": BATCH},
        )
    ).all()
    if not alerts:
        await db.execute(
            text("UPDATE aisoc_security_lake_settings SET last_exported_at = :w WHERE tenant_id = :t"), {"w": now, "t": tenant_id}
        )
        return []

    by_day: dict[datetime, list[dict[str, Any]]] = defaultdict(list)
    for alert in alerts:
        record = to_ocsf(alert, tenant_id, previous, product_version)
        day = datetime.fromtimestamp(record["time"] / 1000, tz=UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        by_day[day].append(record)

    window_end = alerts[-1].updated_at if len(alerts) == BATCH else now
    run_id = uuid.uuid4()
    results: list[dict[str, Any]] = []
    for day in sorted(by_day):
        body = to_parquet(by_day[day])
        key = object_key(dest.prefix, dest.region, dest.account_id, day, run_id)
        try:
            await asyncio.to_thread(_put, dest, key, body)
        except Exception as exc:  # noqa: BLE001 - the failure is recorded and the watermark stays
            reason = f"{type(exc).__name__}: {str(exc)[:300]}"
            results.append(await _record(db, tenant_id, status="failed", event_day=day.date(), error=reason, window_end=window_end))
            return results
        results.append(
            await _record(
                db,
                tenant_id,
                status="delivered",
                event_day=day.date(),
                object_key=f"s3://{dest.bucket}/{key}",
                rows=len(by_day[day]),
                bytes=len(body),
                sha256=hashlib.sha256(body).hexdigest(),
                window_end=window_end,
            )
        )
    await db.execute(
        text("UPDATE aisoc_security_lake_settings SET last_exported_at = :w WHERE tenant_id = :t"), {"w": window_end, "t": tenant_id}
    )
    return results


__all__ = [
    "ocsf_schema",
    "SecurityLakeConfigError",
    "deliver_tenant",
    "object_key",
    "parse_location",
    "settings_row",
    "to_ocsf",
    "to_parquet",
    "validate_settings",
]
