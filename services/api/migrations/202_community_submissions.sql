-- Community catalog submissions survive the process that accepted them.
--
-- #2579: the community endpoints kept plugins, detections and playbooks in
-- module-level dicts, so a submission the API answered 201/approved was
-- gone after a restart — the id it returned became a 404 while the operator
-- held an approval that implied durability. One table carries all three
-- kinds; the payload stays the endpoint's own JSON shape so the read paths
-- return exactly what they returned before, from storage instead of memory.
--
-- Deliberately NOT tenant-scoped: the community catalog is a
-- deployment-global surface (submissions are shared across the deployment,
-- as the in-memory dicts already were). It carries no tenant column on
-- purpose, which also keeps it out of the tenant-predicate inventory.

CREATE TABLE IF NOT EXISTS community_submissions (
    id           UUID PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('plugin', 'detection', 'playbook')),
    status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    payload      JSONB NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_community_submissions_kind_status
    ON community_submissions (kind, status);
