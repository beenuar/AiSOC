'use client';

import useSWR from 'swr';
import { msspApi, type AgenticCluster, type AgenticClusters } from '@/lib/api';
import { ErrorState } from '@/components/ui/ErrorState';

function spread(minutes: number): string {
  if (minutes < 120) return `${minutes} min`;
  if (minutes < 2880) return `${(minutes / 60).toFixed(1)} h`;
  return `${Math.round(minutes / 1440)} days`;
}

function when(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace('T', ' ').slice(0, 16);
}

function Cluster({ c }: { c: AgenticCluster }) {
  return (
    <li className="px-5 py-4 space-y-2">
      <p className="text-sm text-gray-200">
        <span className={c.mode === 'agentic' ? 'text-red-300' : 'text-amber-200'}>
          {c.mode === 'agentic' ? 'AI agent' : 'Automated source'}
        </span>{' '}
        in {c.tenants.length} customers, reaching them over {spread(c.spread_minutes)}
        <span className="ml-2 text-xs text-gray-500">
          {c.alerts} alerts · {c.fingerprints.length} fingerprint(s) · {c.addresses_total} address(es)
        </span>
      </p>
      <ol className="flex flex-wrap gap-2 text-xs" aria-label="Customers in the order it reached them">
        {c.tenants.map((t, i) => (
          <li key={t.tenant_id} className="rounded bg-gray-800 px-2 py-1 text-gray-300">
            {i + 1}. {t.tenant_name} <span className="text-gray-500">{when(t.first_seen)}</span>
          </li>
        ))}
      </ol>
      {c.not_yet_hit_total > 0 ? (
        <p className="text-xs text-amber-200">
          Not reached yet: {c.not_yet_hit.map((t) => t.tenant_name).join(', ')}
          {c.not_yet_hit_total > c.not_yet_hit.length ? ` and ${c.not_yet_hit_total - c.not_yet_hit.length} more` : ''}. Warn them
          and block {c.fingerprints.length > 0 ? 'its fingerprint' : 'its addresses'} at their edge before it gets there.
        </p>
      ) : (
        <p className="text-xs text-gray-500">It has reached every customer in your scope.</p>
      )}
    </li>
  );
}

/** AI attack agents seen in more than one customer of the portfolio. */
export function AgentClustersPanel() {
  const { data, error } = useSWR<AgenticClusters>('mssp-agentic-clusters', () => msspApi.listAgenticClusters(), {
    refreshInterval: 300_000,
  });
  return (
    <section className="rounded-xl border border-gray-800/60 bg-gray-900/40 overflow-hidden" aria-label="AI attack agents across customers">
      <div className="px-5 py-4 border-b border-gray-800/60">
        <h2 className="text-lg font-semibold text-white">AI attack agents across your customers</h2>
      </div>
      {error ? (
        <ErrorState
          title="Could not load agents across customers"
          description="The portfolio agent view did not answer. Nothing is being shown in its place."
          error={error}
          className="m-5"
        />
      ) : !data ? (
        <p className="px-5 py-6 text-sm text-gray-500" role="status">
          Loading…
        </p>
      ) : data.clusters.length === 0 ? (
        <p className="px-5 py-6 text-sm text-gray-400">
          No AI attack agent has been seen in more than one of your {data.totals.tenants_in_scope} customers in the last{' '}
          {Math.round(data.window_hours / 24)} days. Agents are recognised from WAF, CDN, load balancer and API gateway logs, so
          customers without those connected cannot be compared; connect them to see an agent move between customers.
        </p>
      ) : (
        <ul className="divide-y divide-gray-800/40">
          {data.clusters.map((c) => (
            <Cluster key={c.cluster_id} c={c} />
          ))}
        </ul>
      )}
    </section>
  );
}
