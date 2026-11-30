-- The crawler's own memory: what it has read, what it learned, what is next.
--
-- The capability this supports is deliberately seedless. Nobody configures a
-- source list; the crawler starts from the reference URLs already carried on
-- the vulnerability records the platform holds and expands outward from
-- there. That design needs four things persisted which the tree has nowhere
-- to put today.
--
-- `intel_sources` is what makes the expansion self-correcting. A crawler that
-- follows every link it finds will spend most of its budget on hosts that
-- yield nothing, so each host carries its own measured yield and is demoted
-- when it stops earning the fetches. The counters are observations, not a
-- score somebody tuned.
--
-- `intel_fetches` is the audit trail. Every fetch records its outcome
-- including the refusals -- an address inside the perimeter, a robots.txt
-- disallow, an air-gapped deployment -- because "we were not allowed to ask"
-- and "the page said nothing" are different facts and a reader must be able
-- to tell them apart. It also holds the ETag and Last-Modified so a re-read
-- is conditional across process restarts, which the in-memory validators in
-- the fetcher cannot survive.
--
-- `vulnerability_intel` and `vulnerability_exploit_signals` are the findings.
-- The product has had an `epss_score` column since migration 013 that nothing
-- has ever written, and its entire weaponisation model is one boolean,
-- `is_exploited`, which only CISA KEV sets. Signals are stored individually
-- with their provenance so "a proof of concept is on GitHub" and "ransomware
-- crews are using it" stop being the same fact, and so a consumer can weigh
-- them rather than inherit a score computed from inputs of unknown quality.
--
-- `agent_tasks` is the part that makes the loop a loop. Both LangGraph
-- pipelines in this tree are fixed linear DAGs with no edge that goes
-- backwards, and nothing anywhere records work an agent decided to do later.
-- Without a durable task store an "agentic loop" is a single pass that
-- forgets everything the moment it returns.

-- ── sources ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS intel_sources (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- The host, lower-cased. Reputation is per host rather than per URL
    -- because that is the unit a publisher controls and the unit politeness
    -- is applied to.
    host                TEXT NOT NULL,
    -- How this host was first reached. `reference` means it came off a
    -- vulnerability record's own reference list, which is the seedless path;
    -- `link` means a page linked to it; `feed` means it was advertised by a
    -- <link rel="alternate">. There is deliberately no `configured`.
    discovered_via      TEXT NOT NULL CHECK (discovered_via IN ('reference', 'link', 'feed', 'redirect')),
    discovered_from     TEXT,
    first_seen          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_fetch_at       TIMESTAMPTZ,
    -- Measured, never estimated: counts of what actually happened.
    fetches_attempted   BIGINT NOT NULL DEFAULT 0,
    fetches_succeeded   BIGINT NOT NULL DEFAULT 0,
    documents_parsed    BIGINT NOT NULL DEFAULT 0,
    facts_extracted     BIGINT NOT NULL DEFAULT 0,
    indicators_extracted BIGINT NOT NULL DEFAULT 0,
    -- Set when the crawler stops spending budget here, with the reason. A
    -- demoted host is kept rather than deleted so the decision is auditable
    -- and so the same host is not rediscovered and re-tried indefinitely.
    demoted_at          TIMESTAMPTZ,
    demoted_reason      TEXT,
    -- An operator's explicit override in either direction. NULL means the
    -- crawler decides, which is the default and the point.
    operator_blocked    BOOLEAN NOT NULL DEFAULT false,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT intel_sources_host_per_tenant UNIQUE (tenant_id, host)
);

CREATE INDEX IF NOT EXISTS ix_intel_sources_due
    ON intel_sources (tenant_id, last_fetch_at)
    WHERE demoted_at IS NULL AND operator_blocked = false;

-- ── fetches ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS intel_fetches (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_id       UUID REFERENCES intel_sources(id) ON DELETE SET NULL,
    url             TEXT NOT NULL,
    -- The URL that answered after redirects. Differs from `url` whenever a
    -- hop occurred, and a reader resolving relative links needs this one.
    final_url       TEXT,
    -- Mirrors `FetchStatus` in services/threatintel/app/crawl/fetcher.py.
    -- Free text with a CHECK rather than an enum type so adding an outcome
    -- is a migration and not a type rewrite.
    outcome         TEXT NOT NULL CHECK (outcome IN (
        'fetched', 'not_modified', 'truncated',
        'refused_ssrf', 'refused_airgap', 'refused_robots', 'refused_scheme',
        'http_error', 'transport_error', 'too_many_redirects'
    )),
    http_status     INTEGER,
    content_type    TEXT,
    bytes_read      BIGINT NOT NULL DEFAULT 0,
    -- Carried across restarts so a re-read is conditional. The fetcher holds
    -- these in memory, which does not survive a process.
    etag            TEXT,
    last_modified   TEXT,
    -- Why, for every outcome that is not a plain success. A refusal with no
    -- reason reads as an empty document.
    reason          TEXT,
    fetched_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms     INTEGER
);

CREATE INDEX IF NOT EXISTS ix_intel_fetches_url
    ON intel_fetches (tenant_id, url, fetched_at DESC);
CREATE INDEX IF NOT EXISTS ix_intel_fetches_recent
    ON intel_fetches (tenant_id, fetched_at DESC);

-- ── findings ───────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS vulnerability_intel (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    title           TEXT,
    description     TEXT,
    published_at    TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    cvss_score      DOUBLE PRECISION,
    cvss_vector     TEXT,
    severity        TEXT,
    -- The column migration 013 has carried unwritten since the beginning.
    -- NULL means not observed; 0.0 is a real and common EPSS value and the
    -- two must not collapse.
    epss_score      DOUBLE PRECISION,
    epss_percentile DOUBLE PRECISION,
    -- The strongest signal observed, derived from the rows in
    -- `vulnerability_exploit_signals`. `not_observed` is a statement about
    -- what the crawler read, not a claim that no exploit exists.
    exploit_maturity TEXT NOT NULL DEFAULT 'not_observed' CHECK (exploit_maturity IN (
        'not_observed', 'public_poc', 'weaponised', 'exploited_in_wild', 'ransomware'
    )),
    cwe             TEXT[] NOT NULL DEFAULT '{}',
    affected        TEXT[] NOT NULL DEFAULT '{}',
    -- Which documents contributed, so every field above can be traced back.
    sources         TEXT[] NOT NULL DEFAULT '{}',
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT vulnerability_intel_cve_per_tenant UNIQUE (tenant_id, cve_id),
    CONSTRAINT vulnerability_intel_epss_range CHECK (
        epss_score IS NULL OR (epss_score >= 0.0 AND epss_score <= 1.0)
    )
);

CREATE INDEX IF NOT EXISTS ix_vulnerability_intel_epss
    ON vulnerability_intel (tenant_id, epss_score DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS ix_vulnerability_intel_maturity
    ON vulnerability_intel (tenant_id, exploit_maturity)
    WHERE exploit_maturity <> 'not_observed';

CREATE TABLE IF NOT EXISTS vulnerability_exploit_signals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN (
        'public_poc', 'weaponised', 'exploited_in_wild', 'ransomware'
    )),
    -- Which document said so, and where it can be read. Both required in
    -- practice: an exploitation claim with no provenance is a rumour.
    source          TEXT NOT NULL,
    url             TEXT,
    observed_at     TIMESTAMPTZ,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT vulnerability_exploit_signal_unique UNIQUE (tenant_id, cve_id, kind, source, url)
);

CREATE INDEX IF NOT EXISTS ix_exploit_signals_cve
    ON vulnerability_exploit_signals (tenant_id, cve_id);

CREATE TABLE IF NOT EXISTS intel_references (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    url             TEXT NOT NULL,
    source          TEXT,
    tags            TEXT[] NOT NULL DEFAULT '{}',
    -- Whether the crawler has read it yet. This column is the seedless
    -- expansion: unfetched references are the frontier.
    fetched_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT intel_reference_unique UNIQUE (tenant_id, cve_id, url)
);

CREATE INDEX IF NOT EXISTS ix_intel_references_frontier
    ON intel_references (tenant_id, created_at)
    WHERE fetched_at IS NULL;

-- Ranks exploitation maturity so an upsert can refuse to weaken it. A
-- document that does not mention exploitation is not evidence that
-- exploitation stopped, so a later, quieter source must never downgrade a
-- stronger finding. Defined once in the database rather than repeated in
-- each statement, because two copies drifting apart is exactly how a
-- downgrade would slip through.
CREATE OR REPLACE FUNCTION _maturity_rank(level TEXT) RETURNS INT AS $$
    SELECT CASE level
        WHEN 'ransomware' THEN 4
        WHEN 'exploited_in_wild' THEN 3
        WHEN 'weaponised' THEN 2
        WHEN 'public_poc' THEN 1
        ELSE 0
    END
$$ LANGUAGE SQL IMMUTABLE;

-- ── the task store that makes the loop a loop ──────────────────────────────

CREATE TABLE IF NOT EXISTS agent_tasks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- What kind of work. Kept narrow on purpose: an open-ended task type
    -- would be an agent writing its own instructions, and every kind here
    -- maps to a specific deterministic handler.
    kind            TEXT NOT NULL CHECK (kind IN (
        'fetch_reference', 'expand_cve', 'resolve_exploit', 'refresh_source', 'correlate_cve'
    )),
    -- The subject: a CVE, a URL, a host. Opaque to the scheduler.
    subject         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
        'pending', 'running', 'done', 'failed', 'abandoned'
    )),
    -- Lower runs first. Set from measured source yield and CVE severity, so
    -- the loop spends its budget where the last pass actually found things.
    priority        INTEGER NOT NULL DEFAULT 100,
    attempts        INTEGER NOT NULL DEFAULT 0,
    -- Which run created this task, so a chain of work traces to a decision
    -- in the existing investigation ledger.
    created_by_run  TEXT,
    -- Why the agent decided this was worth doing. Prose, written by the
    -- deterministic planner rather than a model, so a reviewer can audit the
    -- loop's reasoning without replaying it.
    rationale       TEXT,
    last_error      TEXT,
    not_before      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ,
    CONSTRAINT agent_task_unique_open UNIQUE (tenant_id, kind, subject)
);

CREATE INDEX IF NOT EXISTS ix_agent_tasks_queue
    ON agent_tasks (tenant_id, status, priority, created_at)
    WHERE status = 'pending';

-- ── row-level security ─────────────────────────────────────────────────────

DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'intel_sources', 'intel_fetches', 'vulnerability_intel',
        'vulnerability_exploit_signals', 'intel_references', 'agent_tasks'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_tenant', t);
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL) '
            'WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)',
            t || '_tenant', t
        );
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aisoc_app', t);
        END IF;
    END LOOP;
END $$;
