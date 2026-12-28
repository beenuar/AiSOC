-- The hypothesis scheduler's new-intel selection source.
--
-- Indicators attributed to an agentic offensive framework (tagged
-- `agentic-offensive-framework`, or whose malware family names a framework
-- AiSOC maps) are a reason to hunt: the framework's infrastructure may have
-- touched the estate before anyone knew it was hostile. The scheduler selects
-- a campaign when such indicators arrive, and this column records how far it
-- has read, so one batch of indicators launches one campaign rather than one
-- per tick.
--
-- NULL means the tenant has never had an intel campaign; the scheduler then
-- reads the last seven days, not all history, so turning campaigns on does
-- not launch a hunt over every indicator ever recorded.

ALTER TABLE hunt_campaign_policies
    ADD COLUMN IF NOT EXISTS intel_cursor TIMESTAMPTZ;

COMMENT ON COLUMN hunt_campaign_policies.intel_cursor IS
    'Created-at of the newest agentic-framework indicator a campaign has '
    'already been selected for; the next selection reads strictly after it.';

-- Rollback
-- ────────
--     ALTER TABLE hunt_campaign_policies DROP COLUMN IF EXISTS intel_cursor;
