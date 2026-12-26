-- Bind workload identities to the tenants they may act for.
--
-- A workload identity names the tenant it acts for on a header, per request,
-- and until now any existing tenant was accepted. That is right for the
-- agents worker, which triages every tenant on the deployment, and broader
-- than necessary for a workload that serves one tenant or a few: one leaked
-- credential reached every tenant.
--
-- Each identity now carries either an explicit tenant allowlist
-- (`tenant_ids`) or the separately granted deployment-wide flag
-- (`all_tenants`), never neither and never both. The API checks the binding
-- on every request, after the credential and independently of its scopes.
--
-- Existing rows were minted when every identity was deployment-wide, so they
-- keep exactly that authority. New rows default to none, and the constraint
-- makes a row that names no tenant authority impossible: absent is refused,
-- not widened.

ALTER TABLE workload_identities ADD COLUMN IF NOT EXISTS tenant_ids UUID[];
ALTER TABLE workload_identities ADD COLUMN IF NOT EXISTS all_tenants BOOLEAN;

UPDATE workload_identities SET all_tenants = TRUE WHERE all_tenants IS NULL AND tenant_ids IS NULL;
UPDATE workload_identities SET all_tenants = FALSE WHERE all_tenants IS NULL;

ALTER TABLE workload_identities ALTER COLUMN all_tenants SET DEFAULT FALSE;
ALTER TABLE workload_identities ALTER COLUMN all_tenants SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'workload_identities_tenant_authority'
    ) THEN
        ALTER TABLE workload_identities
            ADD CONSTRAINT workload_identities_tenant_authority CHECK (
                (all_tenants AND tenant_ids IS NULL)
                OR (NOT all_tenants AND cardinality(tenant_ids) > 0)
            );
    END IF;
END
$$;
