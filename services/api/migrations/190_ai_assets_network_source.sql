-- Migration 190: allow `network` as an AI asset discovery source.
--
-- The fusion recorder turns secure-web-gateway and DNS telemetry (Cisco
-- Umbrella, Netskope, and the other connectors in its `_NETWORK_SOURCES`)
-- into AI app sightings with `discovery_source = 'network'`. That value was
-- never added to this constraint, so Postgres rejected every one of them and
-- shadow AI seen on the network never reached the inventory. The recorder
-- also wrote its batch in one loop, so each rejection discarded the
-- sightings queued after it; the recorder now writes rows independently.
--
-- Every existing value is kept.

BEGIN;

ALTER TABLE aisoc_ai_assets DROP CONSTRAINT IF EXISTS aisoc_ai_assets_discovery_source_check;
ALTER TABLE aisoc_ai_assets ADD CONSTRAINT aisoc_ai_assets_discovery_source_check CHECK (discovery_source IN (
    'ai_runtime',
    'endpoint',
    'provider_audit',
    'oauth_audit',
    'declared',
    'provider_admin',
    'code_platform',
    'network'
));

COMMIT;
