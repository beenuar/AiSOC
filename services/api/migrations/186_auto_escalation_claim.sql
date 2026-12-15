-- Durable admission marker for one automatic escalation attempt per run.
-- Existing graph_step evidence is checked by the claimant; no historic
-- spend or verdict is rewritten by this migration.
ALTER TABLE investigation_runs
    ADD COLUMN IF NOT EXISTS auto_escalation_claimed_at TIMESTAMPTZ;
