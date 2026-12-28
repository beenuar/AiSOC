-- 211_api_inventory.sql: the API endpoints a tenant says it serves.
--
-- An AI attack agent finds the endpoints nobody documented: an old version
-- left running, a debug route, an internal API that answers from the
-- internet. Shadow API discovery compares the endpoints the lake saw traffic
-- on with this list, so the list is what makes "undocumented" mean
-- something. Each row is one host and one path template, where a segment in
-- braces ({id}) stands for any single segment. `source` says how the row got
-- here: an analyst declared it, or it came from an imported OpenAPI document.

CREATE TABLE IF NOT EXISTS api_inventory (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    host           TEXT        NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    path_template  TEXT        NOT NULL CHECK (left(path_template, 1) = '/' AND length(path_template) <= 600),
    source         TEXT        NOT NULL CHECK (source IN ('declared', 'openapi')),
    note           TEXT        CHECK (note IS NULL OR length(note) <= 500),
    created_by     UUID,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, host, path_template)
);

CREATE INDEX IF NOT EXISTS api_inventory_tenant_idx ON api_inventory (tenant_id, host);

ALTER TABLE api_inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_inventory FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS api_inventory_tenant ON api_inventory;
CREATE POLICY api_inventory_tenant ON api_inventory
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, DELETE ON api_inventory TO aisoc_app';
    END IF;
END $$;
