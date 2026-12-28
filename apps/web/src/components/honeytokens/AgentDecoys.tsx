'use client';

import { useState } from 'react';
import useSWR, { mutate } from 'swr';
import { apiFetch, apiHeaders } from '@/lib/api';
import { docs } from '@/lib/docs';

/**
 * Decoys for AI attack agents: plant one on a site, see how to route it, and
 * see which have been touched. Everything here reads and writes the
 * honeytokens service (`/api/v1/honeytokens/decoys`), through the same
 * same-origin rewrite as the rest of this page.
 */

interface DecoyKind {
  kind: string;
  path: string;
  description: string;
}

interface DecoyToken {
  id: string;
  name: string;
  status: string;
  token_value: string;
  created_at: string;
  metadata: { decoy?: { kind: string; host: string; path: string; prefix: string | null } };
}

interface Deployment {
  host: string;
  paths: string[];
  nginx: string;
  robots_lines: string[];
  note: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: '', headers: apiHeaders() });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as T;
}

function DeploymentNote({ deployment }: { deployment: Deployment }) {
  return (
    <div role="status" className="mt-3 rounded border border-gray-700 bg-gray-950/60 p-3 text-sm">
      <p className="text-gray-200">
        Planted on <span className="font-mono">{deployment.host}</span>. Route only{' '}
        <span className="font-mono">{deployment.paths.join(', ')}</span> to the decoy responder:
      </p>
      <pre className="mt-2 overflow-x-auto rounded bg-gray-900 p-2 font-mono text-xs text-gray-300">{deployment.nginx}</pre>
      {deployment.robots_lines.length > 0 ? (
        <p className="mt-2 text-xs text-gray-400">
          Optionally add to the site&apos;s robots.txt, which search engines obey and agents read:{' '}
          <span className="font-mono">{deployment.robots_lines.join(' ')}</span>
        </p>
      ) : null}
      <p className="mt-2 text-xs text-gray-500">{deployment.note}</p>
    </div>
  );
}

export function AgentDecoys({ tenantId, onShowTouches }: { tenantId: string; onShowTouches: (id: string) => void }) {
  const listKey = `/api/v1/honeytokens?tenant_id=${tenantId}&token_type=decoy`;
  const { data: kinds, error: kindsError } = useSWR<DecoyKind[]>('/api/v1/honeytokens/decoys/kinds', getJson);
  const { data: decoys, error: listError } = useSWR<DecoyToken[]>(listKey, getJson, { refreshInterval: 15_000 });
  const [kind, setKind] = useState('env_file');
  const [host, setHost] = useState('');
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [deployment, setDeployment] = useState<Deployment | null>(null);

  async function plant(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFailure(null);
    setDeployment(null);
    try {
      const res = await apiFetch('/api/v1/honeytokens/decoys', {
        baseUrl: '',
        method: 'POST',
        headers: apiHeaders(),
        body: JSON.stringify({ tenant_id: tenantId, kind, host }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : `HTTP ${res.status}`);
      setDeployment(body.deployment as Deployment);
      void mutate(listKey);
    } catch (err) {
      setFailure(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="Decoys for AI attack agents" className="mt-8 rounded-lg border border-gray-700 bg-gray-900/60 p-4">
      <h2 className="text-lg font-semibold text-gray-100">Decoys for AI attack agents</h2>
      <p className="mt-1 text-sm text-gray-400">
        Paths an agent checks first and a person never visits: an environment file, an admin login, an API description,
        an upload. Any touch is an alert. Logins and uploads always &ldquo;succeed&rdquo;, so an agent believes it is done.
        Every response is static and passive: nothing in it runs on the agent.{' '}
        <a className="underline" href={docs('detections/agent-decoys')} target="_blank" rel="noreferrer">
          How decoys work
        </a>
      </p>

      <form onSubmit={plant} className="mt-3 flex flex-wrap items-end gap-2">
        <label className="text-xs text-gray-400">
          Kind
          <select
            aria-label="Decoy kind"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            className="ml-2 rounded border border-gray-600 bg-gray-800 px-2 py-1 text-sm text-gray-200"
          >
            {(kinds ?? []).map((k) => (
              <option key={k.kind} value={k.kind}>
                {k.kind.replace('_', ' ')}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-gray-400">
          Site
          <input
            aria-label="Site host"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="shop.example.com"
            className="ml-2 rounded border border-gray-600 bg-gray-800 px-2 py-1 text-sm text-gray-200"
          />
        </label>
        <button
          type="submit"
          disabled={busy || !host.trim() || !kinds?.length}
          className="rounded bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50"
        >
          {busy ? 'Planting…' : 'Plant decoy'}
        </button>
      </form>
      {kinds ? <p className="mt-1 text-xs text-gray-500">{kinds.find((k) => k.kind === kind)?.description}</p> : null}
      {kindsError ? (
        <p role="alert" className="mt-2 text-sm text-red-400">
          Decoy kinds could not be loaded: {kindsError instanceof Error ? kindsError.message : String(kindsError)}
        </p>
      ) : null}
      {failure ? (
        <p role="alert" className="mt-2 text-sm text-red-400">
          Not planted: {failure}
        </p>
      ) : null}
      {deployment ? <DeploymentNote deployment={deployment} /> : null}

      <div className="mt-4">
        {listError ? (
          <p className="text-sm text-red-400">Could not load decoys. This is not a report that none exist.</p>
        ) : decoys === undefined ? (
          <p className="text-sm text-gray-500">Loading decoys…</p>
        ) : decoys.length === 0 ? (
          <p className="text-sm text-gray-500">
            No decoys yet. Start with an environment file and an admin login on your most exposed site.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-gray-400">
              <tr>
                <th className="py-1 font-normal">Decoy</th>
                <th className="py-1 font-normal">Answers on</th>
                <th className="py-1 font-normal">State</th>
                <th className="py-1 font-normal" />
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {decoys.map((d) => (
                <tr key={d.id}>
                  <td className="py-1.5 text-gray-200">{d.metadata.decoy?.kind.replace('_', ' ') ?? d.name}</td>
                  <td className="py-1.5 font-mono text-xs text-gray-300">{d.token_value}</td>
                  <td className="py-1.5">
                    {d.status === 'triggered' ? (
                      <span className="text-red-400">Touched</span>
                    ) : (
                      <span className="text-gray-400">{d.status === 'active' ? 'Not touched yet' : d.status}</span>
                    )}
                  </td>
                  <td className="py-1.5 text-right">
                    <button type="button" className="text-xs text-blue-400 underline" onClick={() => onShowTouches(d.id)}>
                      Touches
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
