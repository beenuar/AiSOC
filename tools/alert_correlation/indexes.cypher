CREATE INDEX correlation_incident IF NOT EXISTS FOR (n:Incident) ON (n.tenant_id,n.id);
