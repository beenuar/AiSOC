-- AiSOC findings delivered into the customer's Amazon Security Lake.
--
-- Security Lake takes a custom source as OCSF Parquet under the location it
-- returns when the source is registered, partitioned by region, account and
-- UTC event day. app/services/security_lake.py writes each tenant's alerts
-- as OCSF Detection Findings (class 2004) there; app/workers/security_lake.py
-- runs it on a schedule.
--
-- aisoc_security_lake_settings: one row per tenant, off until the tenant
-- turns it on. The static keys are optional and vault-encrypted at rest; a
-- deployment in AWS normally leaves them empty and assumes role_arn with the
-- external ID Security Lake issued for the source. last_exported_at is the
-- watermark on alerts.updated_at.
-- aisoc_security_lake_deliveries: every object written, or the failure, with
-- its row count and SHA-256 so a delivery can be checked against the bucket.
CREATE TABLE IF NOT EXISTS aisoc_security_lake_settings (
    tenant_id         UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled           BOOLEAN     NOT NULL DEFAULT FALSE,
    source_location   TEXT        NOT NULL DEFAULT '',
    region            TEXT        NOT NULL DEFAULT '',
    account_id        TEXT        NOT NULL DEFAULT 'external',
    role_arn          TEXT        NOT NULL DEFAULT '',
    external_id       TEXT        NOT NULL DEFAULT '',
    s3_endpoint       TEXT        NOT NULL DEFAULT '',
    access_key_enc    TEXT        NOT NULL DEFAULT '',
    secret_key_enc    TEXT        NOT NULL DEFAULT '',
    last_exported_at  TIMESTAMPTZ,
    updated_by        UUID,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aisoc_security_lake_deliveries (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    status        VARCHAR(20) NOT NULL CHECK (status IN ('delivered', 'failed')),
    event_day     DATE,
    object_key    TEXT,
    rows          INTEGER     NOT NULL DEFAULT 0,
    bytes         BIGINT      NOT NULL DEFAULT 0,
    sha256        TEXT,
    window_end    TIMESTAMPTZ,
    error         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_lake_deliveries_tenant ON aisoc_security_lake_deliveries (tenant_id, created_at DESC);

ALTER TABLE aisoc_security_lake_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_security_lake_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_security_lake_settings_tenant ON aisoc_security_lake_settings;
CREATE POLICY aisoc_security_lake_settings_tenant ON aisoc_security_lake_settings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE aisoc_security_lake_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_security_lake_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_security_lake_deliveries_tenant ON aisoc_security_lake_deliveries;
CREATE POLICY aisoc_security_lake_deliveries_tenant ON aisoc_security_lake_deliveries
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_security_lake_settings, aisoc_security_lake_deliveries TO aisoc_app';
    END IF;
END $$;
