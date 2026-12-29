'use client';

import { useCallback, useEffect, useState } from 'react';
import { agenticApi, type ShadowApi, type ShadowApis } from '@/lib/api';

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function EndpointRow({ endpoint, onChanged }: { endpoint: ShadowApi; onChanged: () => void }) {
  const [busy, setBusy] = useState<'declare' | 'close' | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  async function declare() {
    setBusy('declare');
    setFailure(null);
    try {
      await agenticApi.declareApi({ host: endpoint.host, path_template: endpoint.path_template });
      onChanged();
    } catch (e) {
      setFailure(errorText(e));
    } finally {
      setBusy(null);
    }
  }

  async function close() {
    if (!endpoint.edge_prefix) return;
    setBusy('close');
    setFailure(null);
    try {
      const rule = await agenticApi.placeEdgeRule({
        kind: 'virtual_patch',
        host: endpoint.host,
        path: endpoint.edge_prefix,
        reason: `Undeclared endpoint ${endpoint.path_template}${endpoint.agent_hits ? ', asked for by an AI agent' : ''}`,
        expires_minutes: 24 * 60,
      });
      setResult(`Edge rule ${rule.state.replace(/_/g, ' ')}.`);
    } catch (e) {
      setFailure(errorText(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <li className="space-y-1 border-t border-surface-border pt-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className={endpoint.documented ? 'text-xs text-fg-muted' : 'text-xs text-amber-300'}>
          {endpoint.documented ? 'declared' : 'undeclared'}
        </span>
        <span className="font-mono text-fg-primary">
          {endpoint.host}
          {endpoint.path_template}
        </span>
        {endpoint.sensitive ? <span className="text-xs text-red-300">{endpoint.sensitive}</span> : null}
        {endpoint.agent_hits > 0 ? (
          <span className="text-xs text-red-300">
            {endpoint.agent_hits} request{endpoint.agent_hits === 1 ? '' : 's'} from an AI agent
          </span>
        ) : null}
        <span className="text-xs text-fg-muted">
          {endpoint.hits} requests · {endpoint.refused} refused · {endpoint.sources_at_least}+ sources
        </span>
      </div>
      {endpoint.documented ? null : (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void declare()}
            className="rounded border border-surface-border px-2 py-0.5 text-xs text-fg-primary disabled:opacity-60"
          >
            {busy === 'declare' ? 'Declaring…' : 'It is ours: declare it'}
          </button>
          {endpoint.edge_prefix ? (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void close()}
              className="rounded border border-surface-border px-2 py-0.5 text-xs text-fg-primary disabled:opacity-60"
            >
              {busy === 'close' ? 'Closing…' : `Close ${endpoint.edge_prefix} at the edge for 24 h`}
            </button>
          ) : null}
          {result ? (
            <span role="status" className="text-xs text-fg-muted">
              {result}
            </span>
          ) : null}
          {failure ? (
            <span role="alert" className="text-xs text-red-300">
              Not done: {failure}
            </span>
          ) : null}
        </div>
      )}
    </li>
  );
}

function ImportOpenApi({ onImported }: { onImported: () => void }) {
  const [doc, setDoc] = useState('');
  const [host, setHost] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function submit() {
    setBusy(true);
    setMessage(null);
    let spec: Record<string, unknown>;
    try {
      spec = JSON.parse(doc) as Record<string, unknown>;
    } catch {
      setMessage({ ok: false, text: 'That is not JSON. Paste the OpenAPI document as JSON.' });
      setBusy(false);
      return;
    }
    try {
      const r = await agenticApi.importOpenApi(spec, host.trim() || null);
      setMessage({ ok: true, text: `${r.added} added, ${r.already_present} already declared, on ${r.hosts.join(', ')}.` });
      setDoc('');
      onImported();
    } catch (e) {
      setMessage({ ok: false, text: errorText(e) });
    } finally {
      setBusy(false);
    }
  }

  const field = 'rounded border border-surface-border bg-surface-card px-1.5 py-0.5 text-sm text-fg-primary';
  return (
    <form
      className="space-y-1"
      aria-label="Import an OpenAPI document"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <textarea
        className={`${field} h-20 w-full font-mono text-xs`}
        placeholder="Paste an OpenAPI 3 or Swagger 2 document (JSON)"
        aria-label="OpenAPI document"
        value={doc}
        onChange={(e) => setDoc(e.target.value)}
      />
      <div className="flex flex-wrap items-center gap-2">
        <input
          className={field}
          placeholder="Host, when the document names none"
          aria-label="Host for the document"
          value={host}
          onChange={(e) => setHost(e.target.value)}
        />
        <button
          type="submit"
          disabled={busy || !doc.trim()}
          className="rounded border border-surface-border px-2.5 py-1 text-sm text-fg-primary disabled:opacity-60"
        >
          {busy ? 'Importing…' : 'Import paths'}
        </button>
        {message ? (
          <span role={message.ok ? 'status' : 'alert'} className={message.ok ? 'text-xs text-fg-muted' : 'text-xs text-red-300'}>
            {message.text}
          </span>
        ) : null}
      </div>
    </form>
  );
}

export function ShadowApisPanel() {
  const [data, setData] = useState<ShadowApis | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const load = useCallback(() => {
    agenticApi
      .shadowApis(7)
      .then((body) => {
        setData(body);
        setFailure(null);
      })
      .catch((e: unknown) => setFailure(errorText(e)));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <section aria-label="Shadow APIs" className="space-y-2">
      <h2 className="text-sm font-medium text-fg-primary">API endpoints nobody declared</h2>
      <p className="text-xs text-fg-muted">
        An agent finds the endpoints a team forgot by asking for them thousands of times a minute. These are the API
        endpoints your request logs saw in the last week, compared with the endpoints you say you serve. Undeclared ones,
        and ones an AI agent asked for, come first.
      </p>
      {failure ? (
        <p role="alert" className="text-sm text-red-300">
          Could not read shadow APIs: {failure}
        </p>
      ) : null}
      {!data && !failure ? <p className="text-sm text-fg-muted">Reading…</p> : null}
      {data && data.status === 'not_measured' ? (
        <p role="alert" className="text-sm text-amber-300">
          Not measured: {data.reason}
        </p>
      ) : null}
      {data && data.status === 'measured' && data.totals ? (
        <>
          <p className="text-sm text-fg-primary">
            {data.totals.shadow} of {data.totals.api_endpoints} endpoint{data.totals.api_endpoints === 1 ? '' : 's'}{' '}
            undeclared · <span className="text-red-300">{data.totals.shadow_hit_by_agents} asked for by an AI agent</span> ·{' '}
            {data.totals.sensitive} sensitive
          </p>
          {data.inventory_size === 0 ? (
            <p className="text-xs text-amber-300">
              Your API inventory is empty, so every endpoint reads as undeclared. Import your OpenAPI documents below, or
              declare an endpoint from its row.
            </p>
          ) : null}
          {data.endpoints.length === 0 ? (
            <p className="text-sm text-fg-muted">
              Request URLs reached the lake, but none were API-shaped or sensitive paths.
            </p>
          ) : (
            <ul className="space-y-1 text-sm">
              {data.endpoints.map((e) => (
                <EndpointRow key={`${e.host}${e.path_template}`} endpoint={e} onChanged={load} />
              ))}
            </ul>
          )}
        </>
      ) : null}
      <ImportOpenApi onImported={load} />
    </section>
  );
}
