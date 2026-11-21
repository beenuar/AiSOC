-- Outcome-calibrated closure scorer (replaces LLM self-reported confidence
-- at the auto-close gate). Versioned logistic weights, one active model.
CREATE TABLE IF NOT EXISTS aisoc_scorer_model (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version integer NOT NULL UNIQUE,
    features jsonb NOT NULL,
    weights jsonb NOT NULL,
    auto_close_threshold double precision NOT NULL DEFAULT 0.95,
    fast_confirm_floor double precision NOT NULL DEFAULT 0.85,
    n_samples integer NOT NULL,
    metrics jsonb NOT NULL DEFAULT '{}'::jsonb,
    source text NOT NULL DEFAULT 'manual',
    is_active boolean NOT NULL DEFAULT false,
    fitted_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Exactly one active scorer model at a time. The fit script flips versions
-- inside a transaction; this index makes an accidental double-active a hard
-- error rather than a coin flip at read time.
CREATE UNIQUE INDEX IF NOT EXISTS ux_aisoc_scorer_model_single_active
    ON aisoc_scorer_model (is_active) WHERE is_active;
