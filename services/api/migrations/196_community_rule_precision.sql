-- Opt-in sharing of each community rule's real-world precision.
--
-- A tenant may consent to its analysts' verdicts on shipped corpus rules being
-- counted into this deployment's contribution (aisoc_precision_sharing). The
-- deployment publishes only counts per shipped rule, keyed by a key that is
-- the same in every deployment, under a random deployment id that names no
-- tenant (aisoc_precision_deployment). A deployment that runs the collector
-- keeps one row per contributing deployment (aisoc_community_precision_submissions)
-- and publishes a rule's figure only once enough deployments contribute.
-- See app/services/community_precision.py.
CREATE TABLE IF NOT EXISTS aisoc_precision_sharing (
    tenant_id   UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled     BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_by  UUID,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE aisoc_precision_sharing ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_precision_sharing FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_precision_sharing_tenant ON aisoc_precision_sharing;
CREATE POLICY aisoc_precision_sharing_tenant ON aisoc_precision_sharing
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

-- One row: this deployment's pseudonymous id and the state of its exchange
-- with the collector. Holds no tenant data.
CREATE TABLE IF NOT EXISTS aisoc_precision_deployment (
    singleton          BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    deployment_id      UUID        NOT NULL DEFAULT gen_random_uuid(),
    last_published_at  TIMESTAMPTZ,
    last_publish_error TEXT,
    last_fetched_at    TIMESTAMPTZ,
    last_fetch_error   TEXT,
    community          JSONB
);

-- Collector side: the latest contribution from each deployment.
CREATE TABLE IF NOT EXISTS aisoc_community_precision_submissions (
    deployment_id  UUID        PRIMARY KEY,
    window_days    INTEGER     NOT NULL,
    rules          JSONB       NOT NULL,
    submitted_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_precision_sharing, aisoc_precision_deployment, '
                'aisoc_community_precision_submissions TO aisoc_app';
    END IF;
END $$;
