CREATE INDEX correlation_incident IF NOT EXISTS FOR (n:Incident) ON (n.tenant_id,n.id);
CREATE INDEX correlation_address IF NOT EXISTS FOR (n:IPAddress) ON (n.tenant_id,n.id);
CREATE INDEX correlation_resource IF NOT EXISTS FOR (n:Resource) ON (n.tenant_id,n.natural_key);
CREATE INDEX correlation_identity IF NOT EXISTS FOR (n:Identity) ON (n.tenant_id,n.natural_key);
