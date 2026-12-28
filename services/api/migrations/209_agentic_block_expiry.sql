-- 209_agentic_block_expiry.sql: blocks placed by agentic containment that end.
--
-- An AI attack agent rotates addresses within minutes and the addresses it
-- leaves behind are reassigned within weeks. A block that never ends turns
-- an incident's automation into a permanent outage for whoever gets the
-- address next. So a tenant can say, per scenario, how long a containment
-- block stands (`block_expires_minutes`, NULL meaning until someone removes
-- it), and each block placed under such a policy gets a row here.
--
-- At `expires_at` the API releases the block through the same governed
-- dispatch every response action takes: the reverse capability (`allow_ip`)
-- on the vendor that placed it, with the vendor's own handle for the block
-- (a rule id, a tag, an address group) taken from what that vendor reported
-- when the block was made. Governance still decides: removing a block is
-- graded by its own capability contract, so a release the contract holds
-- for an analyst is recorded as `held` rather than forced through.
--
-- States: pending (waiting for its time), releasing (claimed by a sweep),
-- released (the vendor confirmed it), held (an analyst must approve the
-- release), previewed (the tenant does not let playbooks execute, so the
-- release was a dry run), failed (the vendor refused; `detail` says why),
-- unsupported (the vendor reported no handle a release could use).

ALTER TABLE agentic_containment_policies
    ADD COLUMN IF NOT EXISTS block_expires_minutes INTEGER
        CHECK (block_expires_minutes IS NULL OR block_expires_minutes BETWEEN 5 AND 43200);

CREATE TABLE IF NOT EXISTS agentic_block_expiries (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    record_id      UUID        NOT NULL REFERENCES agentic_containment_records(id) ON DELETE CASCADE,
    vendor_id      TEXT        NOT NULL CHECK (length(vendor_id) BETWEEN 1 AND 64),
    target         TEXT        NOT NULL CHECK (length(target) BETWEEN 1 AND 128),
    release_params JSONB       NOT NULL DEFAULT '{}'::jsonb,
    expires_at     TIMESTAMPTZ NOT NULL,
    state          TEXT        NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending', 'releasing', 'released', 'held', 'previewed', 'failed', 'unsupported')),
    detail         TEXT,
    settled_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (record_id, vendor_id, target)
);

CREATE INDEX IF NOT EXISTS agentic_block_expiries_due_idx
    ON agentic_block_expiries (tenant_id, expires_at) WHERE state = 'pending';

ALTER TABLE agentic_block_expiries ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_block_expiries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agentic_block_expiries_tenant ON agentic_block_expiries;
CREATE POLICY agentic_block_expiries_tenant ON agentic_block_expiries
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON agentic_block_expiries TO aisoc_app';
    END IF;
END $$;
