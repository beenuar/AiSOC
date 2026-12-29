-- 214_agentic_lab.sql: attempts at the AI attack agent training lab.
--
-- The drills ship with the product (app/data/agentic_lab.json) and are
-- synthetic by design; what is stored is each person's answers and score.
-- Nothing here touches an alert, a case or a policy.

CREATE TABLE IF NOT EXISTS agentic_lab_attempts (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id      UUID        NOT NULL,
    scenario_id  TEXT        NOT NULL CHECK (scenario_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    answers      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    score        INTEGER     NOT NULL CHECK (score BETWEEN 0 AND 100),
    breakdown    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS agentic_lab_attempts_user_idx ON agentic_lab_attempts (tenant_id, user_id, created_at DESC);

ALTER TABLE agentic_lab_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_lab_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agentic_lab_attempts_tenant ON agentic_lab_attempts;
CREATE POLICY agentic_lab_attempts_tenant ON agentic_lab_attempts
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT ON agentic_lab_attempts TO aisoc_app';
    END IF;
END $$;
