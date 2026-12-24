"""The archive tier as an Apache Iceberg table per tenant.

The archive writes one Parquet object per (tenant, month) and proves it by
reading it back (:mod:`app.services.lake_archive`). Those objects are already
the data an Iceberg table needs; what was missing is the table: snapshots,
manifests and a schema that any Iceberg engine (Athena, Trino, Spark,
Snowflake, DuckDB) can read without AiSOC.

So once a month is **verified**, its object is added to the tenant's table with
Iceberg's ``add_files``: the Parquet object is referenced where it is, never
rewritten, and the commit writes new metadata beside it under
``<prefix>/iceberg/tenant=<id>/``. The table's current metadata location is
kept in ``lake_archive_iceberg`` and moves only after a commit has landed, so
a failed commit leaves the previous table readable and is recorded as the
reason.

The table is created from the first month's own Parquet schema, which is the
archive's ``raw_events`` export schema (``ARCHIVE_SCHEMA_VERSION``), and is not
partitioned: each month is one data file, and Iceberg's per-file column
statistics let an engine skip months outside a time filter.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.lake_archive import Destination

NAMESPACE = "aisoc_archive"
TABLE = "events"

_STATE_SQL = text("SELECT metadata_location, months, row_count FROM lake_archive_iceberg WHERE tenant_id = :t")
_SAVE_SQL = text(
    "INSERT INTO lake_archive_iceberg (tenant_id, metadata_location, months, row_count, last_registered_at, last_error, updated_at) "
    "VALUES (:t, :loc, CAST(:months AS jsonb), :rows, :now, NULL, :now) "
    "ON CONFLICT (tenant_id) DO UPDATE SET metadata_location = EXCLUDED.metadata_location, months = EXCLUDED.months, "
    "row_count = EXCLUDED.row_count, last_registered_at = EXCLUDED.last_registered_at, last_error = NULL, updated_at = EXCLUDED.updated_at"
)
_ERROR_SQL = text(
    "INSERT INTO lake_archive_iceberg (tenant_id, last_error, updated_at) VALUES (:t, :e, :now) "
    "ON CONFLICT (tenant_id) DO UPDATE SET last_error = EXCLUDED.last_error, updated_at = EXCLUDED.updated_at"
)


def warehouse_uri(dest: Destination, tenant_id: uuid.UUID, prefix: str = "aisoc-archive") -> str:
    return f"s3://{dest.bucket}/{prefix}/iceberg/tenant={tenant_id}"


def _io_properties(dest: Destination, region: str | None) -> dict[str, str]:
    return {
        "s3.endpoint": dest.endpoint,
        "s3.access-key-id": dest.access_key,
        "s3.secret-access-key": dest.secret_key,
        "s3.region": region or "us-east-1",
        # The archive's endpoints are path-style (MinIO, S3-compatible stores).
        "s3.force-virtual-addressing": "false",
    }


def _commit(
    tenant_id: uuid.UUID, dest: Destination, region: str | None, metadata_location: str | None, data_files: list[str]
) -> tuple[str, int]:
    """Add ``data_files`` to the tenant's table; return (metadata location, rows)."""
    import pyarrow.parquet as pq
    from pyarrow import fs as pafs
    from pyiceberg.catalog.memory import InMemoryCatalog

    props = _io_properties(dest, region)
    catalog = InMemoryCatalog("aisoc", warehouse=warehouse_uri(dest, tenant_id), **props)
    catalog.create_namespace_if_not_exists(NAMESPACE)
    identifier = f"{NAMESPACE}.{TABLE}"
    if metadata_location:
        table = catalog.register_table(identifier, metadata_location)
    else:
        s3 = pafs.S3FileSystem(
            endpoint_override=dest.endpoint,
            access_key=dest.access_key,
            secret_key=dest.secret_key,
            region=props["s3.region"],
            scheme="https" if dest.endpoint.startswith("https") else "http",
        )
        schema = pq.read_schema(data_files[0].removeprefix("s3://"), filesystem=s3)
        table = catalog.create_table(identifier, schema=schema, location=f"{warehouse_uri(dest, tenant_id)}/{NAMESPACE}/{TABLE}")
    table.add_files(data_files, check_duplicate_files=True)
    table = catalog.load_table(identifier)
    snapshot = table.current_snapshot()
    rows = int((snapshot.summary or {}).get("total-records", 0)) if snapshot is not None else 0
    return str(table.metadata_location), rows


async def state(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    row = (await db.execute(_STATE_SQL, {"t": tenant_id})).first()
    if row is None:
        return {"metadata_location": None, "months": [], "row_count": 0}
    months = row.months if isinstance(row.months, list) else json.loads(row.months or "[]")
    return {"metadata_location": row.metadata_location, "months": months, "row_count": int(row.row_count or 0)}


async def register_months(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    dest: Destination,
    manifests: list[dict[str, Any]],
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Add the verified months not yet in the table, in one commit.

    Returns what the table now holds. A failure is recorded on the tenant's
    row and re-raised; the previous metadata location stays current.
    """
    current = await state(db, tenant_id)
    known = set(current["months"])
    pending = sorted(
        (str(m["month"]), [f"s3://{dest.bucket}/{f['path']}" for f in m.get("files") or []])
        for m in manifests
        if str(m.get("month")) not in known and m.get("files")
    )
    if not pending:
        return {**current, "added": []}
    files = [path for _month, paths in pending for path in paths]
    try:
        location, rows = await asyncio.to_thread(_commit, tenant_id, dest, region, current["metadata_location"], files)
    except Exception as exc:
        await db.execute(_ERROR_SQL, {"t": tenant_id, "e": f"{type(exc).__name__}: {str(exc)[:400]}", "now": datetime.now(UTC)})
        raise
    months = sorted(known | {m for m, _ in pending})
    await db.execute(_SAVE_SQL, {"t": tenant_id, "loc": location, "months": json.dumps(months), "rows": rows, "now": datetime.now(UTC)})
    return {"metadata_location": location, "months": months, "row_count": rows, "added": [m for m, _ in pending]}


_POLICY_SQL = text(
    "SELECT enabled, s3_endpoint, s3_bucket, s3_region, s3_access_key_enc, s3_secret_key_enc "
    "FROM lake_archive_policies WHERE tenant_id = :t"
)
_VERIFIED_SQL = text("SELECT manifest FROM lake_archive_partitions WHERE tenant_id = :t AND status = 'verified' ORDER BY month")


async def register_verified(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Add every verified month of the tenant's archive that the table lacks."""
    from app.services import lake_archive

    policy = (await db.execute(_POLICY_SQL, {"t": tenant_id})).first()
    if policy is None or not policy.enabled:
        raise lake_archive.ArchiveConfigError("the archive tier is not enabled for this tenant")
    dest = lake_archive.destination_from_policy(dict(policy._mapping))
    manifests = [m if isinstance(m, dict) else json.loads(m) for m in (await db.execute(_VERIFIED_SQL, {"t": tenant_id})).scalars().all()]
    return await register_months(db, tenant_id, dest, manifests, region=policy.s3_region or None)


__all__ = ["NAMESPACE", "TABLE", "register_months", "register_verified", "state", "warehouse_uri"]
