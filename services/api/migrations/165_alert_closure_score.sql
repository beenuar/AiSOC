-- Per-verdict closure score so the fast-confirm band is queryable.
-- NULL means "not scored" (no active model, scorer off, or pre-scorer row) —
-- deliberately distinct from 0.0, which means "scored, not safe to close".
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS closure_score double precision;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS closure_score_model_version integer;

CREATE INDEX IF NOT EXISTS idx_alerts_closure_score
    ON alerts (closure_score) WHERE closure_score IS NOT NULL;
