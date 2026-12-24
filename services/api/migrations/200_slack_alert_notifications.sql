CREATE TABLE IF NOT EXISTS slack_alert_settings (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    minimum_severity TEXT NOT NULL DEFAULT 'high'
        CHECK (minimum_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    webhook_url_enc TEXT,
    revision UUID NOT NULL DEFAULT gen_random_uuid(),
    CHECK (NOT enabled OR webhook_url_enc IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS slack_alert_deliveries (
    alert_id UUID PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES slack_alert_settings(tenant_id) ON DELETE CASCADE,
    settings_revision UUID NOT NULL,
    severity TEXT NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_slack_alert_deliveries_due ON slack_alert_deliveries (next_attempt_at, alert_id);

ALTER TABLE slack_alert_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE slack_alert_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS slack_alert_settings_tenant ON slack_alert_settings;
CREATE POLICY slack_alert_settings_tenant ON slack_alert_settings
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id());

ALTER TABLE slack_alert_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE slack_alert_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS slack_alert_deliveries_tenant ON slack_alert_deliveries;
CREATE POLICY slack_alert_deliveries_tenant ON slack_alert_deliveries
    USING (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL)
    WITH CHECK (tenant_id = current_tenant_id() OR current_tenant_id() IS NULL);

GRANT SELECT, INSERT, UPDATE, DELETE ON slack_alert_settings, slack_alert_deliveries TO aisoc_app;

-- Enqueue atomically with alert writes, including those made by fusion.
CREATE OR REPLACE FUNCTION enqueue_slack_alert_delivery() RETURNS trigger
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

    INSERT INTO slack_alert_deliveries (alert_id, tenant_id, settings_revision, severity)
        SELECT NEW.id, tenant_id, revision, NEW.severity
        FROM slack_alert_settings
        WHERE tenant_id = NEW.tenant_id AND enabled
          AND new_rank >= array_position(levels, minimum_severity)
          AND COALESCE(old_rank, 0) < array_position(levels, minimum_severity)
    ON CONFLICT (alert_id) DO NOTHING;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS slack_alert_delivery ON alerts;
CREATE TRIGGER slack_alert_delivery AFTER INSERT OR UPDATE OF severity ON alerts
FOR EACH ROW EXECUTE FUNCTION enqueue_slack_alert_delivery();
