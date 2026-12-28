-- 208_agentic_containment_records.sql: what a live containment did, and when.
--
-- Containment for AI attack agents (migration 207) exists to be faster than
-- the agent. Whether it is can only be read off two clocks: when the
-- activity behind the alert happened, and when the containment's actions
-- finished. The agents service writes one row per live containment run when
-- the run ends, whether it ended straight away or after an approval; the
-- API reads it beside the alert and the attack story the alert belongs to,
-- whose stages give the attacker's own pace.
--
-- `actions` is what each containment step reported: the capability, whether
-- a vendor was touched (`executed`), and the dispatch status. `contained` is
-- true only when at least one step executed. A run whose every step was
-- held for an analyst, or had no integration configured, is recorded too,
-- with `contained` false, because "containment ran and touched nothing" is
-- an answer an operator needs, not a gap in the data.

CREATE TABLE IF NOT EXISTS agentic_containment_records (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alert_id     UUID        NOT NULL,
    scenario     TEXT        NOT NULL CHECK (scenario ~ '^[a-z][a-z0-9_]{1,63}$'),
    run_id       TEXT        NOT NULL CHECK (length(run_id) BETWEEN 1 AND 64),
    status       TEXT        NOT NULL CHECK (status IN ('completed', 'failed', 'cancelled')),
    actions      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    contained    BOOLEAN     NOT NULL,
    finished_at  TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, run_id)
);

CREATE INDEX IF NOT EXISTS agentic_containment_records_tenant_time_idx
    ON agentic_containment_records (tenant_id, finished_at DESC);

ALTER TABLE agentic_containment_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_containment_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agentic_containment_records_tenant ON agentic_containment_records;
CREATE POLICY agentic_containment_records_tenant ON agentic_containment_records
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON agentic_containment_records TO aisoc_app';
    END IF;
END $$;
