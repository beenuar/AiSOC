-- Threat intelligence turned into action.
--
-- When an alert's enrichment says a user's credentials are circulating, or
-- that a domain impersonates the tenant's brand, the intel-actions sweep
-- (app/workers/intel_actions.py) proposes a governed password reset or opens
-- a takedown case. A proposal still needs an analyst's approval; nothing here
-- executes a response by itself.
--
-- aisoc_intel_action_settings: one row per tenant, both switches on unless
-- the tenant turns them off; last_swept_at is the sweep's watermark.
-- aisoc_intel_actions: what each signal led to, so a repeated signal for the
-- same user or domain links to the open proposal or case instead of making
-- another.
CREATE TABLE IF NOT EXISTS aisoc_intel_action_settings (
    tenant_id             UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    leaked_credentials    BOOLEAN     NOT NULL DEFAULT TRUE,
    brand_impersonation   BOOLEAN     NOT NULL DEFAULT TRUE,
    last_swept_at         TIMESTAMPTZ,
    updated_by            UUID,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aisoc_intel_actions (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alert_id      UUID        NOT NULL,
    kind          VARCHAR(40) NOT NULL CHECK (kind IN ('leaked_credential', 'brand_impersonation')),
    subject       TEXT        NOT NULL,
    source        TEXT        NOT NULL,
    outcome       VARCHAR(40) NOT NULL CHECK (outcome IN ('approval_proposed', 'case_opened', 'linked_existing')),
    approval_id   UUID,
    case_id       UUID,
    evidence      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT aisoc_intel_actions_once UNIQUE (tenant_id, alert_id, kind, subject)
);

CREATE INDEX IF NOT EXISTS idx_intel_actions_subject ON aisoc_intel_actions (tenant_id, kind, subject, created_at DESC);

ALTER TABLE aisoc_intel_action_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_intel_action_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_intel_action_settings_tenant ON aisoc_intel_action_settings;
CREATE POLICY aisoc_intel_action_settings_tenant ON aisoc_intel_action_settings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE aisoc_intel_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_intel_actions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_intel_actions_tenant ON aisoc_intel_actions;
CREATE POLICY aisoc_intel_actions_tenant ON aisoc_intel_actions
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_intel_action_settings, aisoc_intel_actions TO aisoc_app';
    END IF;
END $$;
