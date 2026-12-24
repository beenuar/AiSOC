-- Fixtures for tenant-authored detection rules.
--
-- A custom rule could be switched on, and its body rewritten while it was on,
-- with nothing to show it still fired on the attack it was written for or
-- stayed quiet on the benign activity that looks like it. Each row here is one
-- event the rule must fire on ('positive') or must not fire on ('negative').
-- The API refuses to make a custom rule active without at least one of each,
-- and refuses a body change that breaks any of them.
CREATE TABLE IF NOT EXISTS detection_rule_fixtures (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_id     UUID        NOT NULL REFERENCES detection_rules(id) ON DELETE CASCADE,
    kind        VARCHAR(10) NOT NULL CHECK (kind IN ('positive', 'negative')),
    label       VARCHAR(200) NOT NULL DEFAULT '',
    event       JSONB       NOT NULL,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_detection_rule_fixtures_rule ON detection_rule_fixtures (tenant_id, rule_id);

COMMENT ON TABLE detection_rule_fixtures IS
    'Events a tenant-authored detection rule must fire on (positive) or stay '
    'silent on (negative). Required before the rule is active; re-run on every '
    'body change.';

ALTER TABLE detection_rule_fixtures ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection_rule_fixtures FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS detection_rule_fixtures_tenant ON detection_rule_fixtures;
CREATE POLICY detection_rule_fixtures_tenant ON detection_rule_fixtures
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON detection_rule_fixtures TO aisoc_app';
    END IF;
END $$;
