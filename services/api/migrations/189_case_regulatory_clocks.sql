-- Regulatory reporting clocks on a case.
--
-- An incident that triggers a reporting duty has a deadline measured from a
-- moment the regulator defines (awareness, or a materiality determination),
-- and those deadlines are short: six hours to CERT-In, 24 hours for a NIS2
-- early warning, 72 hours for GDPR Article 33, four business days for an SEC
-- Item 1.05 filing. Nothing on a case recorded which duties applied, when
-- each clock started or whether the report went. One row per (case, regime).
CREATE TABLE IF NOT EXISTS case_regulatory_clocks (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id     UUID        NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    regime      TEXT        NOT NULL CHECK (regime IN (
                    'cert_in', 'nis2_early_warning', 'nis2_notification', 'nis2_final_report',
                    'gdpr_art33', 'sec_8k_item_105'
                )),
    started_at  TIMESTAMPTZ NOT NULL,
    due_at      TIMESTAMPTZ NOT NULL,
    status      TEXT        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'filed', 'not_required')),
    filed_at    TIMESTAMPTZ,
    filed_by    UUID,
    reference   TEXT,
    note        TEXT,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT case_regulatory_clocks_one_per_regime UNIQUE (tenant_id, case_id, regime),
    CONSTRAINT case_regulatory_clocks_filed_has_time CHECK (status <> 'filed' OR filed_at IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_case_regulatory_clocks_open
    ON case_regulatory_clocks (tenant_id, due_at) WHERE status = 'open';

COMMENT ON TABLE case_regulatory_clocks IS
    'Reporting deadlines started on a case, one per regime. due_at is computed '
    'by app.services.regulatory_clocks from started_at and the regime''s rule.';

ALTER TABLE case_regulatory_clocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_regulatory_clocks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS case_regulatory_clocks_tenant ON case_regulatory_clocks;
CREATE POLICY case_regulatory_clocks_tenant ON case_regulatory_clocks
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON case_regulatory_clocks TO aisoc_app';
    END IF;
END $$;
