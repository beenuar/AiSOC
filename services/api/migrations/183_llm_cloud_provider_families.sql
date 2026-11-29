-- ============================================================
-- 183: three cloud-hosted model families for tenant BYOK.
--
-- Until now a tenant could select a model from an AI lab over a bearer
-- token, or a self-hosted runtime, and nothing else. Reaching a model
-- hosted on a cloud provider meant an operator editing `.env` and
-- recreating the gateway container -- a deployment-wide change, made
-- outside the product, for something one tenant wanted.
--
-- The three added here each have a distinct wire protocol or
-- authentication mechanism, which is the bar for being named at all:
--
--   google-gemini   Google's own OpenAI-compatible endpoint, bearer key.
--                   Named for the same reason `anthropic` is: a first-party
--                   model provider with a canonical endpoint, so a tenant
--                   pastes a key and nothing else.
--   google-vertex   Per-project, per-region endpoints, and a credential
--                   that is not a key at all -- a service account's signed
--                   assertion exchanged for a short-lived access token.
--   aws-bedrock     Per-region endpoints, and either a Bedrock API key or
--                   SigV4 request signing.
--
-- Deliberately NOT added: commercial gateways and model resellers. They
-- speak OpenAI Chat Completions over a bearer token, which the `custom`
-- provider has served since migration 038, and naming one in the console
-- is a positioning decision rather than a capability (see the close on
-- pull request #1481). The bar is a protocol, not a brand.
--
-- Forward-only, idempotent, and additive: every value previously accepted
-- is still accepted, so no existing row can be invalidated by this.
-- ============================================================

BEGIN;

ALTER TABLE tenant_llm_credentials
    DROP CONSTRAINT IF EXISTS tenant_llm_credentials_provider_check;

ALTER TABLE tenant_llm_credentials
    ADD CONSTRAINT tenant_llm_credentials_provider_check CHECK (
        provider IN (
            'openai',
            'anthropic',
            'azure-openai',
            'google-gemini',
            'google-vertex',
            'aws-bedrock',
            'local-ollama',
            'local-vllm',
            'local-litellm',
            'custom'
        )
    );

-- The non-secret half of a cloud credential -- region, project id, the
-- dated `api-version` Azure requires -- lives in the `settings` JSONB that
-- migration 038 already created. It has been written and projected since
-- then and read by nothing; these families are its first consumer. Secret
-- material stays in `api_key_vault`, encrypted, and never moves here: a
-- JSONB column is returned to the console by the credential projection.
COMMENT ON COLUMN tenant_llm_credentials.settings IS
    'Non-secret, provider-specific fields: region, project_id, api_version. '
    'Never secrets -- this column is projected to the console verbatim.';

COMMIT;
