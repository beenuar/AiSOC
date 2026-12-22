-- Training mode: an analyst works a closed incident again, blind, and is scored.
--
-- The scenario is one of the tenant's own resolved or closed cases whose
-- outcome was recorded (a decided disposition on its alerts). The attempt
-- stores what the analyst answered and, once submitted, the score and its
-- breakdown against what actually happened. Nothing here changes the case.
CREATE TABLE IF NOT EXISTS aisoc_training_attempts (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id       UUID        NOT NULL,
    user_email    TEXT,
    case_id       UUID        NOT NULL,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    submitted_at  TIMESTAMPTZ,
    answers       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    score         INTEGER     CHECK (score IS NULL OR score BETWEEN 0 AND 100),
    breakdown     JSONB       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_training_attempts_user ON aisoc_training_attempts (tenant_id, user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_training_attempts_case ON aisoc_training_attempts (tenant_id, case_id);

COMMENT ON TABLE aisoc_training_attempts IS
    'Blind re-runs of closed incidents by analysts, with the score against the recorded outcome.';

ALTER TABLE aisoc_training_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_training_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_training_attempts_tenant ON aisoc_training_attempts;
CREATE POLICY aisoc_training_attempts_tenant ON aisoc_training_attempts
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_training_attempts TO aisoc_app';
    END IF;
END $$;
