-- Per-tenant response execution switches.
--
-- Playbook action execution and SIEM writeback were process-wide environment
-- variables, so a deployment serving several customers could only turn
-- vendor-touching execution on for all of them at once, and every change was
-- a restart. One row per tenant; NULL in a column means "inherit the
-- deployment default", which keeps every existing install's behaviour.
CREATE TABLE IF NOT EXISTS tenant_execution_switches (
    tenant_id                 UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    playbook_actions_execute  BOOLEAN,
    siem_writeback_execute    BOOLEAN,
    updated_by                UUID,
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE tenant_execution_switches IS
    'Per-tenant opt-in or opt-out for vendor-touching execution. The '
    'deployment environment variable stays the kill switch: when it is off, '
    'nothing here can turn execution on.';

ALTER TABLE tenant_execution_switches ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_execution_switches FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_execution_switches_tenant ON tenant_execution_switches;
CREATE POLICY tenant_execution_switches_tenant ON tenant_execution_switches
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_execution_switches TO aisoc_app';
    END IF;
END $$;
