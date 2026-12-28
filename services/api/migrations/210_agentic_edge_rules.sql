-- 210_agentic_edge_rules.sql: fingerprint blocks and virtual patches placed at the edge.
--
-- An AI attack agent rotates addresses and keeps its client, so the edge can
-- block the client's TLS fingerprint (JA4 or JA3); and a path an agent is
-- exploiting can be closed at the edge for one host while the fix is
-- written (a virtual patch). Each one an analyst places through the API is a
-- row here, with the vendor's handle for the rule it made, so it can be
-- removed by exactly that handle: on request, or when its time is up.
--
-- `state` is what the edge holds: active (the rule is in place), held (the
-- capability contract wants an analyst's approval first; nothing was
-- placed), previewed (the tenant does not let actions execute), failed (the
-- vendor or the validator refused; `detail` says why), removed (taken down),
-- removal_held / removal_failed (a removal that did not complete).

CREATE TABLE IF NOT EXISTS agentic_edge_rules (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind         TEXT        NOT NULL CHECK (kind IN ('fingerprint', 'virtual_patch')),
    target       TEXT        NOT NULL CHECK (length(target) BETWEEN 1 AND 600),
    params       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    reason       TEXT        NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    vendor_id    TEXT        NOT NULL DEFAULT 'cloudflare',
    handle       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    state        TEXT        NOT NULL CHECK (state IN ('active', 'held', 'previewed', 'failed', 'removing', 'removed',
                                                       'removal_held', 'removal_failed')),
    detail       TEXT,
    expires_at   TIMESTAMPTZ,
    created_by   UUID,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    removed_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS agentic_edge_rules_tenant_idx ON agentic_edge_rules (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS agentic_edge_rules_due_idx
    ON agentic_edge_rules (tenant_id, expires_at) WHERE state = 'active' AND expires_at IS NOT NULL;

ALTER TABLE agentic_edge_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_edge_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agentic_edge_rules_tenant ON agentic_edge_rules;
CREATE POLICY agentic_edge_rules_tenant ON agentic_edge_rules
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON agentic_edge_rules TO aisoc_app';
    END IF;
END $$;
