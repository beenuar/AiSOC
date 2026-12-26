-- Outside agents AiSOC can hand work to over A2A, and the work it handed them.
--
-- The inbound half (AiSOC's own Agent Card and its JSON-RPC endpoint) keeps
-- no table: an A2A task there is an investigation run, and the run is the
-- record. This is the outbound half. A remote agent is registered from the URL
-- of its Agent Card; the card is fetched, checked and kept as it was read, so
-- a later change to it is a re-registration an operator sees. The credential
-- AiSOC presents to it is CredentialVault ciphertext and is never returned.
--
-- A delegation is one message sent to one remote agent, optionally on behalf
-- of a case, and the task or reply it came back with.
CREATE TABLE IF NOT EXISTS aisoc_a2a_remote_agents (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name             TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    card_url         TEXT        NOT NULL,
    endpoint_url     TEXT        NOT NULL,
    protocol_version VARCHAR(10) NOT NULL,
    card             JSONB       NOT NULL,
    auth_ciphertext  TEXT,
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT aisoc_a2a_remote_agents_card UNIQUE (tenant_id, card_url)
);

CREATE TABLE IF NOT EXISTS aisoc_a2a_delegations (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    remote_agent_id  UUID        NOT NULL REFERENCES aisoc_a2a_remote_agents(id) ON DELETE CASCADE,
    case_id          UUID,
    request_text     TEXT        NOT NULL,
    remote_task_id   TEXT,
    context_id       TEXT,
    state            VARCHAR(40) NOT NULL,
    response         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    error            TEXT,
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_a2a_delegations_tenant_case ON aisoc_a2a_delegations (tenant_id, case_id, created_at DESC);

ALTER TABLE aisoc_a2a_remote_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_a2a_remote_agents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_a2a_remote_agents_tenant ON aisoc_a2a_remote_agents;
CREATE POLICY aisoc_a2a_remote_agents_tenant ON aisoc_a2a_remote_agents
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE aisoc_a2a_delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_a2a_delegations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_a2a_delegations_tenant ON aisoc_a2a_delegations;
CREATE POLICY aisoc_a2a_delegations_tenant ON aisoc_a2a_delegations
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_a2a_remote_agents, aisoc_a2a_delegations TO aisoc_app';
    END IF;
END $$;
