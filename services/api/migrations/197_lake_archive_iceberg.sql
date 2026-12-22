-- The archive as an Apache Iceberg table per tenant.
--
-- The archive tier writes one Parquet object per (tenant, month) and verifies
-- it by reading it back (see app/services/lake_archive.py). Once a month is
-- verified, app/services/lake_iceberg.py adds that object to the tenant's
-- Iceberg table, whose metadata lives in the same bucket, so any Iceberg
-- engine can read the archive from its metadata location without AiSOC.
--
-- This row is the table's current pointer: Iceberg commits write a new
-- metadata file, and the pointer moves to it only after the commit landed.
CREATE TABLE IF NOT EXISTS lake_archive_iceberg (
    tenant_id           UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    metadata_location   TEXT,
    months              JSONB       NOT NULL DEFAULT '[]'::jsonb,
    row_count           BIGINT      NOT NULL DEFAULT 0,
    last_registered_at  TIMESTAMPTZ,
    last_error          TEXT,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE lake_archive_iceberg ENABLE ROW LEVEL SECURITY;
ALTER TABLE lake_archive_iceberg FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS lake_archive_iceberg_tenant ON lake_archive_iceberg;
CREATE POLICY lake_archive_iceberg_tenant ON lake_archive_iceberg
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON lake_archive_iceberg TO aisoc_app';
    END IF;
END $$;
