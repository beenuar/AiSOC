-- What a connector's stored credential is for: reading telemetry, or acting.
--
-- A connector carried one credential and every verb its vendor executor
-- implements could be dispatched with it, so the account an operator created
-- to pull alerts was also the account that isolated hosts whenever the
-- vendor's permissions allowed it. Least privilege needs the two separable.
--
-- `telemetry`: read-only verbs only. A response verb is refused before any
-- credential is decrypted, with a diagnostic naming what to configure.
-- `response`: every verb the connector's executor implements, which is what
-- every connector could do before this column existed. Existing rows keep it
-- so an upgrade changes no running automation; an operator narrows a row, or
-- adds a second connector for the same vendor holding the response credential
-- and marks the first `telemetry`.
--
-- Numbered 204 because 203 is taken by the workload identity tenant binding.

ALTER TABLE connectors ADD COLUMN IF NOT EXISTS credential_role TEXT;
UPDATE connectors SET credential_role = 'response' WHERE credential_role IS NULL;
ALTER TABLE connectors ALTER COLUMN credential_role SET DEFAULT 'response';
ALTER TABLE connectors ALTER COLUMN credential_role SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'connectors_credential_role_known') THEN
        ALTER TABLE connectors
            ADD CONSTRAINT connectors_credential_role_known CHECK (credential_role IN ('telemetry', 'response'));
    END IF;
END
$$;
