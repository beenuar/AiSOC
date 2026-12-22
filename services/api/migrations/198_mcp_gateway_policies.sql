-- Per-agent tool allow-lists for the MCP gateway.
--
-- The gateway (packages/aisoc-ai-sdk, `aisoc-mcp-gateway`) sits between an
-- agent and the MCP servers it uses. It reads the row for its agent from
-- here, refuses any tool the row does not allow, and reports every call to
-- AiSOC. One row per (tenant, agent). An agent with no row gets no tools:
-- the gateway is default-deny unless it was started to monitor only.
--
-- allowed_tools maps an MCP server name to the tool names that agent may
-- call on it; ["*"] allows every tool on that server. mode 'monitor' reports
-- what would have been refused but forwards it.
CREATE TABLE IF NOT EXISTS aisoc_mcp_gateway_policies (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_id         TEXT        NOT NULL CHECK (length(agent_id) BETWEEN 1 AND 200),
    mode             VARCHAR(10) NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce', 'monitor')),
    allowed_tools    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    block_injection  BOOLEAN     NOT NULL DEFAULT TRUE,
    updated_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT aisoc_mcp_gateway_policies_agent UNIQUE (tenant_id, agent_id)
);

COMMENT ON TABLE aisoc_mcp_gateway_policies IS
    'Per-agent MCP tool allow-lists the MCP gateway enforces. No row means no '
    'tools for that agent.';

ALTER TABLE aisoc_mcp_gateway_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_mcp_gateway_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_mcp_gateway_policies_tenant ON aisoc_mcp_gateway_policies;
CREATE POLICY aisoc_mcp_gateway_policies_tenant ON aisoc_mcp_gateway_policies
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_mcp_gateway_policies TO aisoc_app';
    END IF;
END $$;
