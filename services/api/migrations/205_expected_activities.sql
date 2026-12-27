-- Expected activity: who is expected to do what, to which targets (#2558).
--
-- An analyst reviewing a group-membership change by the person who manages
-- those groups had no way to tell triage so once; every such finding was
-- re-checked by hand or hidden by a blanket exception that would also hide a
-- compromised administrator. A row here records one duty: this actor is
-- expected to perform these actions on targets matching these patterns, for
-- this reason, until this time.
--
-- What a row may and may not do is decided in code, not here, and is narrow on
-- purpose: a match is evidence toward a benign explanation and can lower
-- review priority only when other evidence corroborates it. It never changes
-- severity and never closes anything (services/agents/app/context/
-- expected_activity.py).
--
-- The constraints keep the dangerous shapes out at rest:
--
-- * `actor` is one exact identity. A bare domain (`@example.org`) or a
--   wildcard would turn "this person manages these groups" into "anyone at
--   this company may", which is the domain-only match the feature must never
--   reward.
-- * `actions` and `target_patterns` must be non-empty: a duty with no action or
--   no target scope is a blanket exception by another name.
-- * `reason` is free text for the analyst. It is never interpreted, and it
--   reaches a model only as quoted data.
-- * `source_networks` is the corroboration an operator can state up front:
--   the ranges the duty is carried out from (a corporate egress, a jump host).
-- * `version` increases on every change, and a verdict records the id and
--   version it used, so a later edit cannot rewrite an earlier explanation.

CREATE TABLE IF NOT EXISTS expected_activities (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor            TEXT        NOT NULL CHECK (
                         length(actor) BETWEEN 1 AND 320
                         AND actor = lower(actor)
                         AND actor !~ '^@'
                         AND position('*' IN actor) = 0
                         AND position('?' IN actor) = 0
                     ),
    actions          TEXT[]      NOT NULL CHECK (cardinality(actions) BETWEEN 1 AND 50),
    target_patterns  TEXT[]      NOT NULL CHECK (cardinality(target_patterns) BETWEEN 1 AND 50),
    target_exclude   TEXT[]      NOT NULL DEFAULT '{}' CHECK (cardinality(target_exclude) <= 50),
    -- Where the duty is expected to be carried out from. Empty means the
    -- duty says nothing about networks, which is neither support nor
    -- contradiction; a listed range the event comes from outside of is a
    -- contradiction.
    source_networks  CIDR[]      NOT NULL DEFAULT '{}' CHECK (cardinality(source_networks) <= 50),
    reason           TEXT        NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    expires_at       TIMESTAMPTZ,
    enabled          BOOLEAN     NOT NULL DEFAULT TRUE,
    version          INTEGER     NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE expected_activities ADD COLUMN IF NOT EXISTS source_networks CIDR[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS expected_activities_tenant_actor_idx ON expected_activities (tenant_id, actor) WHERE enabled;

ALTER TABLE expected_activities ENABLE ROW LEVEL SECURITY;
ALTER TABLE expected_activities FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS expected_activities_tenant ON expected_activities;
CREATE POLICY expected_activities_tenant ON expected_activities
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON expected_activities TO aisoc_app';
    END IF;
END $$;

-- Rollback
-- ────────
--     DROP TABLE IF EXISTS expected_activities;
--
-- Triage stops consulting expected activity; verdicts already written keep
-- the snapshot they recorded.

-- The assessment triage recorded for an alert, written once by the
-- transaction that records its verdict. The review queue reads `effect` as one
-- bounded factor in `priority_score`; nothing here changes severity, status or
-- the vendor-reported `priority`.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS expected_activity JSONB;
