-- 215_expected_telemetry_sources.sql: hosts and collectors that should be heard from.
--
-- An absence of alerts reads the same as an absence of telemetry, so a
-- machine that stopped logging, or a collector that stopped relaying, looks
-- healthy. A row here says a host or collector is expected to send
-- telemetry, and after how long without a line it counts as stale. The
-- status is computed from the lake on read (app/services/host_inventory.py)
-- and never stored, so it cannot go stale itself.
--
-- `name` is matched without regard to case, because the same Windows machine
-- arrives as WS-01 from one source and ws-01 from another; the unique index
-- enforces that one name is registered once per tenant and kind.

CREATE TABLE IF NOT EXISTS expected_telemetry_sources (
    id                   UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind                 TEXT        NOT NULL CHECK (kind IN ('host', 'collector')),
    name                 TEXT        NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 255),
    stale_after_minutes  INTEGER     NOT NULL DEFAULT 60 CHECK (stale_after_minutes BETWEEN 5 AND 10080),
    note                 TEXT        NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    created_by           UUID,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS expected_telemetry_sources_name_uq
    ON expected_telemetry_sources (tenant_id, kind, lower(name));

ALTER TABLE expected_telemetry_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE expected_telemetry_sources FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS expected_telemetry_sources_tenant ON expected_telemetry_sources;
CREATE POLICY expected_telemetry_sources_tenant ON expected_telemetry_sources
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, DELETE ON expected_telemetry_sources TO aisoc_app';
    END IF;
END $$;
