-- Supports the alert queue's connector filter and connector options query.
CREATE INDEX IF NOT EXISTS ix_alerts_tenant_connector_type
    ON alerts (tenant_id, connector_type);
