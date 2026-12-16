'use client';

/**
 * Bring-your-own-key: choose which model serves this tenant.
 *
 * Lifted out of `SettingsView` so the setup wizard can render the same form
 * rather than sending a first-run operator to a different page with a
 * different mental model. One component, so the two surfaces cannot drift
 * into disagreeing about which providers exist or what each one needs.
 *
 * The card is deliberately self-contained apart from its four props: it owns
 * its own form state and calls the API itself, because the two places that
 * render it have nothing else in common.
 */

import clsx from 'clsx';
import type React from 'react';
import { formatDistanceToNow } from 'date-fns';
import { useEffect, useMemo, useState } from 'react';
import toast from 'react-hot-toast';

import { Skeleton } from '@/components/ui/Skeleton';

import { Field, KeyValue, StatusPill, Toggle, inputClass } from './formPrimitives';
import {
  ApiError,
  deploymentApi,
  type LlmCredentialUpsert,
  type LlmCredentialView,
  type LlmModelDiscoveryResult,
  type LlmWritableProvider,
} from '@/lib/api';

/**
 * Why each non-discoverable family cannot be listed, in its own words.
 *
 * These three share a code path -- none publishes a catalogue this console
 * can read -- and for a while they shared a *paragraph* too, so a Vertex or
 * Bedrock operator was told about Azure deployment names. The reasons are
 * genuinely different, and the remedy the reader needs differs with them.
 */
const NOT_DISCOVERABLE_HINT: Partial<Record<LlmWritableProvider, React.ReactNode>> = {
  'azure-openai': (
    <>
      Azure addresses the <strong>deployment name</strong> you chose when you created it, which is
      not always the model id and is not something this console can list for you. Enter it in the
      Model field, and set <code className="font-mono">api_version</code> in settings if your
      resource needs one other than the default.
    </>
  ),
  'google-vertex': (
    <>
      Vertex publishes its catalogue through a separate Model Garden API rather than this endpoint,
      so the console cannot list it for you. Enter the model id in the Model field (for example{' '}
      <code className="font-mono">google/gemini-3.5-flash-lite</code>), and set{' '}
      <code className="font-mono">project_id</code> in settings — and{' '}
      <code className="font-mono">region</code> if your project is not in{' '}
      <code className="font-mono">global</code>.
    </>
  ),
  'aws-bedrock': (
    <>
      Bedrock enumerates foundation models on its control plane, under different credentials from
      the runtime call, so the console cannot list them here. Enter the model id in the Model field,
      and set <code className="font-mono">region</code> in settings if your endpoint does not name
      one.
    </>
  ),
};

/** How each writable family is named in the picker. */
const PROVIDER_LABEL: Record<LlmWritableProvider, string> = {
  openai: 'OpenAI',
  anthropic: 'Anthropic',
  'azure-openai': 'Azure OpenAI',
  'google-gemini': 'Google Gemini',
  'google-vertex': 'Google Vertex AI',
  'aws-bedrock': 'AWS Bedrock',
  'local-ollama': 'Local Ollama',
  'local-vllm': 'Local vLLM',
  'local-litellm': 'Local LiteLLM',
  custom: 'Custom endpoint',
};

const WRITABLE_PROVIDERS: readonly LlmWritableProvider[] = [
  'openai',
  'anthropic',
  'azure-openai',
  'google-gemini',
  'google-vertex',
  'aws-bedrock',
  'local-ollama',
  'local-vllm',
  'local-litellm',
  'custom',
] as const;

// Mirrors `llm_credential_transport.PROVIDERS_REQUIRING_ENDPOINT`. These
// endpoints are per-resource, per-region or per-host, so nobody can default
// one -- and the server refuses a row without it rather than falling back to
// the deployment's own gateway.
const PROVIDERS_REQUIRING_BASE_URL: ReadonlySet<LlmWritableProvider> = new Set([
  'azure-openai',
  'google-vertex',
  'aws-bedrock',
  'local-ollama',
  'local-vllm',
  'local-litellm',
  'custom',
]);

const PROVIDERS_REQUIRING_API_KEY: ReadonlySet<LlmWritableProvider> = new Set([
  'openai',
  'anthropic',
  'azure-openai',
  'google-gemini',
  'google-vertex',
  'aws-bedrock',
]);

function providerHintFor(p: LlmWritableProvider): {
  baseUrlPlaceholder: string;
  baseUrlHint: string;
} {
  switch (p) {
    case 'local-ollama':
      return {
        baseUrlPlaceholder: 'http://ollama.example.local:11434',
        baseUrlHint: 'Point at your Ollama server (default port 11434).',
      };
    case 'local-vllm':
      return {
        baseUrlPlaceholder: 'http://vllm.example.local:8000/v1',
        baseUrlHint: 'OpenAI-compatible vLLM endpoint, typically /v1.',
      };
    case 'local-litellm':
      return {
        baseUrlPlaceholder: 'http://litellm.example.local:4000',
        baseUrlHint: 'LiteLLM proxy URL.',
      };
    case 'custom':
      return {
        baseUrlPlaceholder: 'https://internal-llm.example.com/v1',
        baseUrlHint: 'OpenAI-compatible HTTP(S) endpoint.',
      };
    case 'azure-openai':
      return {
        baseUrlPlaceholder: 'https://my-resource.openai.azure.com',
        baseUrlHint:
          'Your Azure OpenAI resource endpoint. Required — it is per-resource, so there is no default.',
      };
    case 'google-vertex':
      return {
        baseUrlPlaceholder: 'https://us-central1-aiplatform.googleapis.com',
        baseUrlHint:
          'Your regional Vertex AI endpoint. Paste a service account JSON key as the credential, and set project_id in settings.',
      };
    case 'aws-bedrock':
      return {
        baseUrlPlaceholder: 'https://bedrock-runtime.us-east-1.amazonaws.com',
        baseUrlHint:
          'Your regional Bedrock runtime endpoint. The credential is either a Bedrock API key or an access-key pair as JSON.',
      };
    case 'google-gemini':
      return {
        baseUrlPlaceholder: 'https://generativelanguage.googleapis.com/v1beta/openai',
        baseUrlHint: 'Optional — Gemini has one endpoint, so a key on its own is enough.',
      };
    default:
      return {
        baseUrlPlaceholder: '',
        baseUrlHint: '',
      };
  }
}

export function extractApiDetail(err: unknown, fallback = 'Something went wrong.'): string {
  if (err instanceof ApiError) {
    if (err.body) {
      try {
        const parsed = JSON.parse(err.body);
        if (parsed && typeof parsed.detail === 'string') return parsed.detail;
      } catch {
        // body wasn't JSON — fall through
      }
    }
    return err.message || fallback;
  }
  if (err instanceof Error) return err.message || fallback;
  return fallback;
}

// ─── Card: BYOK (write surface) ──────────────────────────────────────────────

export function BYOKCard({
  credential,
  isLoading,
  error,
  onChanged,
}: {
  credential: LlmCredentialView | null;
  isLoading: boolean;
  error: unknown;
  onChanged: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [testing, setTesting] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [provider, setProvider] = useState<LlmWritableProvider>('openai');
  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [daybreakBlue, setDaybreakBlue] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [discovering, setDiscovering] = useState(false);
  // Remembers which base URL the list came from: a list fetched for one
  // endpoint says nothing about another, so it is shown only while that base
  // URL is still the one in the form.
  const [discovery, setDiscovery] = useState<{
    baseUrl: string;
    provider: LlmWritableProvider;
    result: LlmModelDiscoveryResult;
  } | null>(null);

  // Reset form whenever we enter edit mode (or the underlying credential
  // moves while editing). Never preload the API key — it lives only in
  // the vault on the server.
  useEffect(() => {
    if (!editing) {
      setFormError(null);
      setApiKey('');
      return;
    }
    if (credential) {
      setProvider(credential.provider);
      setBaseUrl(credential.base_url ?? '');
      setModel(credential.model ?? '');
      setEnabled(credential.enabled);
      setDaybreakBlue(credential.provider === 'openai' && credential.settings.daybreak_blue === true);
    } else {
      setProvider('openai');
      setBaseUrl('');
      setModel('');
      setEnabled(true);
      setDaybreakBlue(false);
    }
    setApiKey('');
    setFormError(null);
  }, [editing, credential]);

  const requiresBaseUrl = PROVIDERS_REQUIRING_BASE_URL.has(provider);
  const requiresApiKey = PROVIDERS_REQUIRING_API_KEY.has(provider);

  // Only treat the existing key as "carry-over" when the user keeps the
  // same provider — switching providers must require a fresh key.
  const hasExistingKey = Boolean(
    credential?.has_api_key && credential?.provider === provider,
  );

  const providerHint = useMemo(() => providerHintFor(provider), [provider]);

  const onSave = async () => {
    setFormError(null);
    if (requiresBaseUrl && !baseUrl.trim()) {
      setFormError(`${PROVIDER_LABEL[provider]} requires a base URL.`);
      return;
    }
    if (requiresApiKey && !apiKey.trim() && !hasExistingKey) {
      setFormError(`${PROVIDER_LABEL[provider]} requires an API key.`);
      return;
    }

    const payload: LlmCredentialUpsert = {
      provider,
      base_url: baseUrl.trim() ? baseUrl.trim() : null,
      model: model.trim() ? model.trim() : null,
      api_key: apiKey.trim() ? apiKey.trim() : null,
      enabled,
      ...(provider === 'openai' && (daybreakBlue || credential?.settings.daybreak_blue === true)
        ? { settings: { daybreak_blue: daybreakBlue } }
        : {}),
    };

    setSubmitting(true);
    try {
      await deploymentApi.upsertLlmCredential(payload);
      toast.success(
        credential ? 'BYOK credential updated.' : 'BYOK credential saved.',
      );
      setEditing(false);
      onChanged();
    } catch (err) {
      const detail = extractApiDetail(err, 'Could not save BYOK credential.');
      setFormError(detail);
      toast.error(detail);
    } finally {
      setSubmitting(false);
    }
  };

  const onCancel = () => {
    setEditing(false);
  };

  // Ask the custom endpoint which chat models it serves. Uses what is in the
  // form, so it works before the credential is saved; a blank key means "use
  // the stored one", which the server sends only to the stored base URL. On
  // any failure the list stays empty and the typed model id is what is saved.
  const onDiscoverClick = async () => {
    const target = baseUrl.trim();
    setDiscovering(true);
    try {
      const result = await deploymentApi.discoverLlmModels({
        base_url: target ? target : null,
        api_key: apiKey.trim() ? apiKey.trim() : null,
        provider,
      });
      setDiscovery({ baseUrl: target, provider, result });
    } catch (err) {
      setDiscovery({
        baseUrl: target,
        provider,
        result: {
          outcome: 'refused',
          detail: extractApiDetail(err, 'Could not list models.'),
          models: [],
          listed: 0,
          excluded: 0,
          truncated: false,
        },
      });
    } finally {
      setDiscovering(false);
    }
  };

  // A listing is only shown for the base URL it was fetched for, so
  // changing the endpoint drops a stale list rather than offering models
  // the new endpoint may not serve. The provider is checked the same way.
  const shownDiscovery =
    discovery && discovery.baseUrl === baseUrl.trim() && discovery.provider === provider
      ? discovery.result
      : null;
  const discoveredModels = shownDiscovery?.models ?? [];

  // Azure addresses a *deployment* the tenant named, which its data plane
  // does not list, so offering a Discover button there would promise a
  // lookup that cannot answer. Everything else reads an OpenAI-shaped
  // catalogue from whatever base it is given.
  // Three families publish no list this console can read: Azure addresses a
  // deployment the tenant named, Vertex lists through a separate Model
  // Garden API, and Bedrock enumerates on its control plane under different
  // credentials. Offering a button there promises a lookup that cannot
  // answer, and an empty selector reads as a fetch that broke.
  const canDiscover = !(['azure-openai', 'google-vertex', 'aws-bedrock'] as string[]).includes(provider);

  // One real call with the saved credential. Reports four outcomes, and
  // `unverified` is deliberately not an error: an air-gapped deployment
  // refusing the egress is the posture working, and a red toast there would
  // send an operator to rotate a key that is fine.
  const onTestClick = async () => {
    setTesting(true);
    try {
      const result = await deploymentApi.testLlmCredential();
      const where = result.model ? ` (${result.model})` : '';
      if (result.outcome === 'ok') {
        toast.success(`${result.detail}${where}`);
      } else if (result.outcome === 'unverified') {
        toast(result.detail);
      } else {
        toast.error(result.detail);
      }
    } catch (err) {
      toast.error(extractApiDetail(err, 'Could not test the credential.'));
    } finally {
      setTesting(false);
    }
  };

  const onDeleteClick = async () => {
    if (!confirmingDelete) {
      setConfirmingDelete(true);
      return;
    }
    setSubmitting(true);
    try {
      await deploymentApi.deleteLlmCredential();
      toast.success(
        'BYOK credential removed. Falling back to platform defaults.',
      );
      setConfirmingDelete(false);
      onChanged();
    } catch (err) {
      toast.error(extractApiDetail(err, 'Could not remove BYOK credential.'));
    } finally {
      setSubmitting(false);
    }
  };

  if (isLoading && !credential) {
    return <Skeleton className="h-32 w-full rounded-lg" />;
  }

  // Credential fetch is independent of the read-only LLM snapshot, so a
  // failure here shouldn't poison the rest of the panel — render a soft
  // inline notice instead.
  if (error) {
    return (
      <section className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4">
        <p className="text-sm font-medium text-amber-200">
          BYOK panel unavailable
        </p>
        <p className="mt-1 text-xs text-amber-300/70">
          {extractApiDetail(error, 'Could not load tenant LLM credential.')}
        </p>
      </section>
    );
  }

  // ── VIEW: have credential, not editing ──────────────────────────────────
  if (credential && !editing) {
    return (
      <section className="rounded-lg border border-gray-800 bg-gray-950/40 p-5">
        <header className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-semibold text-gray-200">
                Bring-your-own-LLM (BYOK)
              </h3>
              {credential.enabled ? (
                <StatusPill tone="emerald" label="Active" />
              ) : (
                <StatusPill tone="gray" label="Disabled" />
              )}
            </div>
            <p className="mt-1 text-xs text-gray-500">
              Per-tenant override for this AiSOC workspace. The platform
              uses these settings instead of the pod-level defaults.
            </p>
          </div>
          <div className="flex shrink-0 gap-2">
            <button
              type="button"
              onClick={onTestClick}
              disabled={testing || submitting}
              className="rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800 disabled:opacity-50"
            >
              {testing ? 'Testing…' : 'Test'}
            </button>
            <button
              type="button"
              onClick={() => setEditing(true)}
              className="rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800"
            >
              Edit
            </button>
            <button
              type="button"
              onClick={onDeleteClick}
              disabled={submitting}
              className={clsx(
                'rounded-md px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50',
                confirmingDelete
                  ? 'border border-red-500/50 bg-red-500/15 text-red-200 hover:bg-red-500/25'
                  : 'border border-gray-700 bg-gray-900 text-gray-200 hover:bg-gray-800',
              )}
            >
              {confirmingDelete ? 'Confirm remove' : 'Remove'}
            </button>
          </div>
        </header>
        <dl className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <KeyValue label="Provider">
            <span className="text-sm text-gray-200">
              {PROVIDER_LABEL[credential.provider]}
            </span>
          </KeyValue>
          <KeyValue label="Endpoint">
            {credential.base_url ? (
              <span className="break-all font-mono text-xs text-gray-300">
                {credential.base_url}
              </span>
            ) : (
              <span className="text-xs text-gray-500">Provider default</span>
            )}
          </KeyValue>
          <KeyValue label="Model">
            {credential.model ? (
              <span className="font-mono text-xs text-gray-300">
                {credential.model}
              </span>
            ) : (
              <span className="text-xs text-gray-500">Provider default</span>
            )}
          </KeyValue>
          {credential.provider === 'openai' && credential.settings.daybreak_blue === true ? (
            <KeyValue label="API mode">
              <span className="text-xs text-gray-300">Daybreak Blue · Responses API</span>
            </KeyValue>
          ) : null}
          <KeyValue label="API key">
            <span
              className={clsx(
                'inline-flex items-center gap-1.5 text-xs',
                credential.has_api_key ? 'text-emerald-300' : 'text-gray-400',
              )}
            >
              <span
                aria-hidden
                className={clsx(
                  'inline-block h-1.5 w-1.5 rounded-full',
                  credential.has_api_key ? 'bg-emerald-400' : 'bg-gray-600',
                )}
              />
              {credential.has_api_key ? 'Set (vault-encrypted)' : 'Not set'}
            </span>
          </KeyValue>
          <KeyValue label="Last rotated">
            {credential.last_rotated_at ? (
              <span
                className="text-xs text-gray-300"
                title={credential.last_rotated_at}
              >
                {formatDistanceToNow(new Date(credential.last_rotated_at), {
                  addSuffix: true,
                })}
              </span>
            ) : (
              <span className="text-xs text-gray-500">Never</span>
            )}
          </KeyValue>
          <KeyValue label="Updated">
            <span
              className="text-xs text-gray-300"
              title={credential.updated_at}
            >
              {formatDistanceToNow(new Date(credential.updated_at), {
                addSuffix: true,
              })}
            </span>
          </KeyValue>
        </dl>
        {confirmingDelete ? (
          <p className="mt-4 text-xs text-amber-300/80">
            Click <span className="font-semibold">Confirm remove</span> again
            to delete this credential. The platform will fall back to the
            pod-level LLM defaults.
            <button
              type="button"
              onClick={() => setConfirmingDelete(false)}
              className="ml-2 underline hover:text-amber-200"
            >
              Cancel
            </button>
          </p>
        ) : null}
      </section>
    );
  }

  // ── EMPTY: no credential, not editing ────────────────────────────────────
  if (!credential && !editing) {
    return (
      <section className="rounded-lg border border-gray-800 bg-gray-950/40 p-5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-gray-200">
              Bring-your-own-LLM (BYOK)
            </h3>
            <p className="mt-1 text-xs text-gray-500">
              No tenant override configured. Investigations use the pod-level
              defaults shown above. Configure BYOK to point this tenant at
              your own provider — keys are stored vault-encrypted.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setEditing(true)}
            className="shrink-0 rounded-md border border-blue-500/50 bg-blue-500/15 px-3 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/25"
          >
            Configure BYOK
          </button>
        </div>
      </section>
    );
  }

  // ── EDIT: form (creating or editing) ─────────────────────────────────────
  return (
    <section className="rounded-lg border border-blue-500/30 bg-blue-500/5 p-5">
      <header className="mb-4">
        <h3 className="text-sm font-semibold text-gray-200">
          {credential ? 'Edit BYOK credential' : 'Configure BYOK credential'}
        </h3>
        <p className="mt-1 text-xs text-gray-500">
          API keys are encrypted with the platform credential vault before
          persistence and are never returned to the UI.
        </p>
      </header>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Field label="Provider">
          <select
            value={provider}
            onChange={e => {
              const selected = e.target.value as LlmWritableProvider;
              setProvider(selected);
              if (selected !== 'openai') setDaybreakBlue(false);
            }}
            disabled={submitting}
            className={inputClass()}
          >
            {WRITABLE_PROVIDERS.map(p => (
              <option key={p} value={p}>
                {PROVIDER_LABEL[p]}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="Model"
          hint={
            daybreakBlue
              ? 'Enter a model available with Daybreak Blue, for example gpt-6-luna.'
              : provider === 'openai' || provider === 'anthropic'
              ? 'Provider-specific identifier. Leave blank for the selected provider default.'
              : 'Enter the model served by this endpoint, its deployment name, or a gateway alias.'
          }
        >
          <input
            type="text"
            value={model}
            onChange={e => setModel(e.target.value)}
            placeholder={
              daybreakBlue
                ? 'gpt-6-luna'
                : provider === 'openai' || provider === 'anthropic'
                ? 'provider default'
                : 'model, deployment, or gateway alias'
            }
            disabled={submitting}
            className={inputClass()}
          />
        </Field>
        <Field
          label={`Base URL${requiresBaseUrl ? ' *' : ''}`}
          hint={
            requiresBaseUrl
              ? `Required. ${providerHint.baseUrlHint}`
              : providerHint.baseUrlHint
              ? `Optional override. ${providerHint.baseUrlHint}`
              : 'Optional override. Leave blank to use the provider default.'
          }
        >
          <input
            type="url"
            value={baseUrl}
            onChange={e => setBaseUrl(e.target.value)}
            placeholder={providerHint.baseUrlPlaceholder}
            disabled={submitting}
            className={inputClass()}
          />
        </Field>
        <Field
          label={`API key${requiresApiKey && !hasExistingKey ? ' *' : ''}`}
          hint={
            hasExistingKey
              ? 'A key is already stored. Leave blank to keep it; type a new value to rotate.'
              : requiresApiKey
              ? 'Required for hosted SaaS providers. Vault-encrypted before storage.'
              : 'Optional — most local providers do not require auth.'
          }
        >
          <input
            type="password"
            autoComplete="new-password"
            value={apiKey}
            onChange={e => setApiKey(e.target.value)}
            placeholder={
              hasExistingKey ? '•••••••• (unchanged)' : 'paste your API key'
            }
            disabled={submitting}
            className={inputClass()}
          />
        </Field>
      </div>
      {canDiscover ? (
        <div className="mt-4 flex flex-col gap-2">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <button
              type="button"
              onClick={onDiscoverClick}
              disabled={discovering || submitting || !baseUrl.trim()}
              className="shrink-0 rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800 disabled:opacity-50"
            >
              {discovering ? 'Listing models…' : 'List models from endpoint'}
            </button>
            {discoveredModels.length > 0 ? (
              <select
                aria-label="Discovered chat models"
                value={discoveredModels.some(m => m.id === model) ? model : ''}
                onChange={e => {
                  if (e.target.value) setModel(e.target.value);
                }}
                disabled={submitting}
                className={inputClass()}
              >
                <option value="">Choose a discovered model…</option>
                {discoveredModels.map(m => (
                  <option key={m.id} value={m.id}>
                    {m.name && m.name !== m.id ? `${m.id} — ${m.name}` : m.id}
                  </option>
                ))}
              </select>
            ) : null}
          </div>
          {shownDiscovery ? (
            <p
              role="status"
              className={clsx(
                'text-xs',
                shownDiscovery.outcome === 'ok' && discoveredModels.length > 0
                  ? 'text-gray-400'
                  : 'text-amber-300/80',
              )}
            >
              {shownDiscovery.outcome === 'ok' && discoveredModels.length > 0
                ? `${discoveredModels.length} chat model${
                    discoveredModels.length === 1 ? '' : 's'
                  } of ${shownDiscovery.listed} listed by the endpoint${
                    shownDiscovery.excluded > 0
                      ? ` (${shownDiscovery.excluded} image, audio, embedding or other non-chat entries hidden)`
                      : ''
                  }.${
                    shownDiscovery.truncated ? ' Only the first part of a longer list is shown.' : ''
                  } Pick one, or type any id in the Model field.`
                : `${shownDiscovery.detail} The Model field still accepts a typed id.`}
            </p>
          ) : (
            <p className="text-xs text-gray-500">
              Asks the endpoint&apos;s <code className="font-mono">/models</code>{' '}
              for the chat models it serves. Optional — a typed model id
              always works.
            </p>
          )}
        </div>
      ) : (
        <p className="mt-4 text-xs text-gray-500">{NOT_DISCOVERABLE_HINT[provider]}</p>
      )}
      <div className="mt-4 space-y-3">
        {provider === 'openai' ? (
          <Toggle
            checked={daybreakBlue}
            onChange={setDaybreakBlue}
            label="Use Daybreak Blue"
            description="For internal alert explanations and automatic triage. Requires a supported model and a key from a named OpenAI API project with Daybreak Blue enabled. Leave Base URL blank for direct OpenAI access."
          />
        ) : null}
        <Toggle
          checked={enabled}
          onChange={setEnabled}
          label="Use this credential"
          description="When disabled, the platform falls back to the pod-level defaults shown above without deleting your saved settings."
        />
      </div>
      {formError ? (
        <p className="mt-4 rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-xs text-red-200">
          {formError}
        </p>
      ) : null}
      <footer className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
        <button
          type="button"
          onClick={onCancel}
          disabled={submitting}
          className="rounded-md border border-gray-700 bg-gray-900 px-4 py-2 text-sm font-medium text-gray-200 hover:bg-gray-800 disabled:opacity-50"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={onSave}
          disabled={submitting}
          className="rounded-md bg-blue-500/80 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50"
        >
          {submitting
            ? 'Saving…'
            : credential
            ? 'Save changes'
            : 'Save credential'}
        </button>
      </footer>
    </section>
  );
}
