-- 212_auth_sweep.sql: what the missing-authentication sweep last saw on each service.
--
-- An AI attack agent tries the services whose default configuration has no
-- login (Redis, Elasticsearch, the Docker API, kubelet, Jupyter, Ollama and
-- the like) before anything else, because the default is so often what is
-- running. The sweep asks each such service on the tenant's own discovered
-- external assets one read-only question without a credential and records
-- the answer. It never tries a password.
--
-- One row per target and port, replaced by each sweep. `state`:
--   no_auth        the service answered the question without a credential
--   auth_required  the service asked for one
--   unreachable    nothing answered within the timeout
--   inconclusive   something answered, but not recognisably that service
--   refused_target the sweep would not probe it (a private, loopback,
--                  link-local or reserved address, or air-gapped mode)

CREATE TABLE IF NOT EXISTS auth_sweep_findings (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    target      TEXT        NOT NULL CHECK (length(target) BETWEEN 1 AND 253),
    address     TEXT,
    port        INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    service     TEXT        NOT NULL,
    state       TEXT        NOT NULL CHECK (state IN ('no_auth', 'auth_required', 'unreachable', 'inconclusive', 'refused_target')),
    evidence    TEXT        NOT NULL DEFAULT '' CHECK (length(evidence) <= 300),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, target, port)
);

CREATE INDEX IF NOT EXISTS auth_sweep_findings_tenant_idx ON auth_sweep_findings (tenant_id, state);

ALTER TABLE auth_sweep_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_sweep_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS auth_sweep_findings_tenant ON auth_sweep_findings;
CREATE POLICY auth_sweep_findings_tenant ON auth_sweep_findings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON auth_sweep_findings TO aisoc_app';
    END IF;
END $$;
