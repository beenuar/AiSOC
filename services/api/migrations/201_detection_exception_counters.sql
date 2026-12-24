-- One cumulative counter per exception and input partition. Fusion consumes
-- each partition in order; retaining its high-water mark makes retries safe.
CREATE TABLE IF NOT EXISTS detection_exception_counters (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    exception_id TEXT NOT NULL,
    topic TEXT NOT NULL,
    partition_id INTEGER NOT NULL,
    last_offset BIGINT NOT NULL,
    hits BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, rule_id, exception_id, topic, partition_id)
);
ALTER TABLE detection_exception_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection_exception_counters FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS detection_exception_counters_tenant ON detection_exception_counters;
CREATE POLICY detection_exception_counters_tenant ON detection_exception_counters
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON detection_exception_counters TO aisoc_app;
    END IF;
END $$;
