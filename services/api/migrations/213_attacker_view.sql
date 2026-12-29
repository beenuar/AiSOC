-- 213_attacker_view.sql: what an AI attack agent would find, re-read on a schedule.
--
-- An agent re-reads a target's surface continuously, so the day a service
-- starts answering without a login or an undeclared endpoint appears is the
-- day it is found. The attacker's-eye view re-reads the same surface for a
-- tenant that turns it on: assets the exposure score puts in the critical or
-- high band, services the missing-login sweep found open, and undeclared API
-- endpoints an agent asked for or that are sensitive. Each run is a
-- snapshot; what is in a snapshot and was not in the one before raises an
-- alert. The first snapshot is the baseline and raises nothing.

CREATE TABLE IF NOT EXISTS attacker_view_settings (
    tenant_id       UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled         BOOLEAN     NOT NULL DEFAULT false,
    interval_hours  INTEGER     NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 168),
    run_sweep       BOOLEAN     NOT NULL DEFAULT true,
    last_run_at     TIMESTAMPTZ,
    updated_by      UUID,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS attacker_view_snapshots (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    taken_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    items       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    summary     JSONB       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS attacker_view_snapshots_tenant_idx ON attacker_view_snapshots (tenant_id, taken_at DESC);

ALTER TABLE attacker_view_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE attacker_view_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS attacker_view_settings_tenant ON attacker_view_settings;
CREATE POLICY attacker_view_settings_tenant ON attacker_view_settings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE attacker_view_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE attacker_view_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS attacker_view_snapshots_tenant ON attacker_view_snapshots;
CREATE POLICY attacker_view_snapshots_tenant ON attacker_view_snapshots
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON attacker_view_settings TO aisoc_app';
        EXECUTE 'GRANT SELECT, INSERT, DELETE ON attacker_view_snapshots TO aisoc_app';
    END IF;
END $$;
