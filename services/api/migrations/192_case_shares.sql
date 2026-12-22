-- Sharing a case with responders outside the tenant.
--
-- One row per grant: who it was for, what of the case they may see, until
-- when. The link carries a random token; only its SHA-256 is stored, so the
-- table cannot be used to reconstruct a working link. A grant ends at
-- expires_at or when revoked, whichever is first, and every use of it is
-- written to the audit log under the tenant that granted it.
--
-- scopes is a subset of: alerts, iocs, comments (read the case's comments),
-- comment (add one). The case's title, severity, status and description are
-- always included; a grant with no scopes shows only those.
CREATE TABLE IF NOT EXISTS aisoc_case_shares (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id          UUID        NOT NULL,
    recipient_email  TEXT        NOT NULL CHECK (length(recipient_email) BETWEEN 3 AND 320),
    recipient_org    TEXT,
    scopes           TEXT[]      NOT NULL DEFAULT '{}',
    token_sha256     CHAR(64)    NOT NULL UNIQUE,
    token_prefix     VARCHAR(24) NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    revoked_by       UUID,
    last_used_at     TIMESTAMPTZ,
    use_count        INTEGER     NOT NULL DEFAULT 0,
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT aisoc_case_shares_scopes CHECK (scopes <@ ARRAY['alerts', 'iocs', 'comments', 'comment']::TEXT[])
);

CREATE INDEX IF NOT EXISTS idx_case_shares_case ON aisoc_case_shares (tenant_id, case_id, created_at DESC);

COMMENT ON TABLE aisoc_case_shares IS
    'Expiring, revocable, audited grants that let a named outside responder see part of one case.';

ALTER TABLE aisoc_case_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_case_shares FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS aisoc_case_shares_tenant ON aisoc_case_shares;
CREATE POLICY aisoc_case_shares_tenant ON aisoc_case_shares
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON aisoc_case_shares TO aisoc_app';
    END IF;
END $$;
