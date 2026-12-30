-- 216_teams_alert_notifications.sql: alert notifications to a Microsoft Teams channel (#2747).
--
-- A matching alert notifies a Teams channel through a Workflows webhook as
-- soon as it is written, whether or not a case is ever opened, so a critical
-- alert nobody has correlated still reaches the SOC. The shape follows the
-- Slack delivery in 200_slack_alert_notifications.sql: a trigger enqueues
-- atomically with the alert write, including writes made by fusion, and a
-- worker in the API delivers.
--
-- Beyond Slack's severity threshold a tenant can narrow delivery to chosen
-- detection rules and connector types; an empty list means any. An alert
-- notifies once per settings revision: the delivery row is keyed by alert,
-- and an alert that is raised to a qualifying severity later notifies when
-- it crosses the threshold, never again on a further increase.
--
-- The webhook URL is the credential (anyone holding it can post to the
-- channel), so it is stored vault-encrypted and never returned. The settings
-- row also keeps the outcome of the last attempt, so an operator can see a
-- failing destination without reading logs.

CREATE TABLE IF NOT EXISTS teams_alert_settings (
    tenant_id          UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled            BOOLEAN     NOT NULL DEFAULT FALSE,
    minimum_severity   TEXT        NOT NULL DEFAULT 'critical'
        CHECK (minimum_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    rule_ids           TEXT[]      NOT NULL DEFAULT '{}' CHECK (cardinality(rule_ids) <= 200),
    connector_types    TEXT[]      NOT NULL DEFAULT '{}' CHECK (cardinality(connector_types) <= 100),
    webhook_url_enc    TEXT,
    revision           UUID        NOT NULL DEFAULT gen_random_uuid(),
    last_attempt_at    TIMESTAMPTZ,
    last_outcome       TEXT        CHECK (last_outcome IN ('delivered', 'retrying', 'failed')),
    last_status_code   INTEGER,
    last_error         TEXT        NOT NULL DEFAULT '' CHECK (length(last_error) <= 200),
    CHECK (NOT enabled OR webhook_url_enc IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS teams_alert_deliveries (
    alert_id           UUID        PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
    tenant_id          UUID        NOT NULL REFERENCES teams_alert_settings(tenant_id) ON DELETE CASCADE,
    settings_revision  UUID        NOT NULL,
    severity           TEXT        NOT NULL,
    attempts           INT         NOT NULL DEFAULT 0,
    next_attempt_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_teams_alert_deliveries_due ON teams_alert_deliveries (next_attempt_at, alert_id);

ALTER TABLE teams_alert_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE teams_alert_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS teams_alert_settings_tenant ON teams_alert_settings;
CREATE POLICY teams_alert_settings_tenant ON teams_alert_settings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

ALTER TABLE teams_alert_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE teams_alert_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS teams_alert_deliveries_tenant ON teams_alert_deliveries;
CREATE POLICY teams_alert_deliveries_tenant ON teams_alert_deliveries
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON teams_alert_settings, teams_alert_deliveries TO aisoc_app';
    END IF;
END $$;

-- Enqueue atomically with alert writes, including those made by fusion.
CREATE OR REPLACE FUNCTION enqueue_teams_alert_delivery() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    levels CONSTANT TEXT[] := ARRAY['info', 'low', 'medium', 'high', 'critical'];
    new_rank INT := array_position(levels, NEW.severity);
    old_rank INT;
BEGIN
    IF new_rank IS NULL THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        old_rank := array_position(levels, OLD.severity);
        IF old_rank >= new_rank THEN
            RETURN NEW;
        END IF;
    END IF;

    INSERT INTO teams_alert_deliveries (alert_id, tenant_id, settings_revision, severity)
        SELECT NEW.id, tenant_id, revision, NEW.severity
        FROM teams_alert_settings
        WHERE tenant_id = NEW.tenant_id AND enabled
          AND new_rank >= array_position(levels, minimum_severity)
          AND COALESCE(old_rank, 0) < array_position(levels, minimum_severity)
          AND (cardinality(rule_ids) = 0 OR NEW.rule_id = ANY (rule_ids))
          AND (cardinality(connector_types) = 0 OR NEW.connector_type = ANY (connector_types))
    ON CONFLICT (alert_id) DO NOTHING;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS teams_alert_delivery ON alerts;
CREATE TRIGGER teams_alert_delivery AFTER INSERT OR UPDATE OF severity ON alerts
FOR EACH ROW EXECUTE FUNCTION enqueue_teams_alert_delivery();
