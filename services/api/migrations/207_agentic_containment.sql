-- 207_agentic_containment.sql — containment at machine speed, opted into per
-- tenant and per scenario, with authorised tests that stand it down and
-- approvals that escalate instead of going quiet.
--
-- An AI attack agent moves from first foothold to the next stage in minutes.
-- A human reading the alert, opening a ticket and then revoking a session
-- arrives after it has gone. The response has to be able to run as fast as
-- the attacker, and it must never run unless the tenant chose that for that
-- kind of intrusion. So:
--
-- agentic_containment_policies
--   One row per tenant and scenario (a web shell chain, a credential burst,
--   a decoy credential used later, ...). No row means `off`: a fresh tenant
--   contains nothing. `preview` runs the containment playbook as a dry run
--   whose plan is attached to the alert; `live` lets it act. The actions are
--   a subset of what the scenario allows, checked in the application against
--   the scenario catalogue, so a tenant cannot widen a credential-burst
--   scenario into host isolation by writing a row.
--
-- authorised_tests
--   A red team or a purple-team exercise looks exactly like the thing this
--   containment exists to stop. A registered test names its source networks,
--   its targets and its window, and the API signs that scope when it is
--   registered. Containment stands down for an alert inside a test whose
--   signature still verifies, and records the test on the alert. Editing the
--   row in the database breaks the signature, so a test cannot be widened
--   after it was approved without registering a new one.
--
-- Approval escalation
--   `aisoc_playbook_pauses.escalate_at` is when an unanswered containment
--   approval is put in front of the tenant's admins, and `escalated_at` is
--   when that happened (set once, by the claim that sends it).
--   `agent_approvals.escalated_at` records it on the approval the responder
--   app shows.

CREATE TABLE IF NOT EXISTS agentic_containment_policies (
    tenant_id              UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    scenario               TEXT        NOT NULL CHECK (scenario ~ '^[a-z][a-z0-9_]{1,63}$'),
    mode                   TEXT        NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'preview', 'live')),
    actions                TEXT[]      NOT NULL DEFAULT '{}' CHECK (cardinality(actions) <= 8),
    require_approval       BOOLEAN     NOT NULL DEFAULT TRUE,
    approval_minutes       INTEGER     NOT NULL DEFAULT 15 CHECK (approval_minutes BETWEEN 1 AND 1440),
    escalate_after_minutes INTEGER     CHECK (escalate_after_minutes IS NULL OR escalate_after_minutes BETWEEN 1 AND 1440),
    version                INTEGER     NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_by             UUID,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, scenario),
    -- Escalating after the approval has already expired would never happen.
    CHECK (escalate_after_minutes IS NULL OR escalate_after_minutes < approval_minutes)
);

ALTER TABLE agentic_containment_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_containment_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agentic_containment_policies_tenant ON agentic_containment_policies;
CREATE POLICY agentic_containment_policies_tenant ON agentic_containment_policies
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

CREATE TABLE IF NOT EXISTS authorised_tests (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name             TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    tester           TEXT        NOT NULL CHECK (length(tester) BETWEEN 1 AND 200),
    source_networks  CIDR[]      NOT NULL CHECK (cardinality(source_networks) BETWEEN 1 AND 50),
    target_patterns  TEXT[]      NOT NULL CHECK (cardinality(target_patterns) BETWEEN 1 AND 50),
    starts_at        TIMESTAMPTZ NOT NULL,
    ends_at          TIMESTAMPTZ NOT NULL,
    signature        TEXT        NOT NULL CHECK (length(signature) = 64),
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at       TIMESTAMPTZ,
    revoked_by       UUID,
    -- A test is a window, not a standing exception.
    CHECK (ends_at > starts_at AND ends_at - starts_at <= INTERVAL '31 days')
);

CREATE INDEX IF NOT EXISTS authorised_tests_tenant_window_idx
    ON authorised_tests (tenant_id, ends_at) WHERE revoked_at IS NULL;

ALTER TABLE authorised_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorised_tests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authorised_tests_tenant ON authorised_tests;
CREATE POLICY authorised_tests_tenant ON authorised_tests
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE aisoc_playbook_pauses ADD COLUMN IF NOT EXISTS escalate_at TIMESTAMPTZ;
ALTER TABLE aisoc_playbook_pauses ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS aisoc_playbook_pauses_escalate_idx
    ON aisoc_playbook_pauses (tenant_id, escalate_at)
    WHERE status = 'waiting' AND escalated_at IS NULL AND escalate_at IS NOT NULL;

ALTER TABLE agent_approvals ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON agentic_containment_policies TO aisoc_app';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON authorised_tests TO aisoc_app';
    END IF;
END $$;
