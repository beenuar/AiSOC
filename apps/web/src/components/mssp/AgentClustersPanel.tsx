'use client';

import useSWR from 'swr';
import { msspApi, type AgenticCluster, type AgenticClusters } from '@/lib/api';
import { ErrorState } from '@/components/ui/ErrorState';
import { useLocale } from '@/components/i18n/LocaleProvider';
import { formatDate, type LocaleCode } from '@/lib/i18n';

type Translate = (key: string, values?: Record<string, string | number>) => string;

function spread(minutes: number, t: Translate): string {
  if (minutes < 120) return t('msspAgents.spreadMinutes', { n: minutes });
  if (minutes < 2880) return t('msspAgents.spreadHours', { n: (minutes / 60).toFixed(1) });
  return t('msspAgents.spreadDays', { n: Math.round(minutes / 1440) });
}

function when(iso: string | null, locale: LocaleCode): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : formatDate(locale, d);
}

function Cluster({ c, t, locale }: { c: AgenticCluster; t: Translate; locale: LocaleCode }) {
  const more = c.not_yet_hit_total - c.not_yet_hit.length;
  const names = c.not_yet_hit.map((x) => x.tenant_name).join(', ') + (more > 0 ? t('msspAgents.andMore', { count: more }) : '');
  return (
    <li className="px-5 py-4 space-y-2">
      <p className="text-sm text-gray-200">
        <span className={c.mode === 'agentic' ? 'text-red-300' : 'text-amber-200'}>
          {c.mode === 'agentic' ? t('msspAgents.modeAgentic') : t('msspAgents.modeAutomated')}
        </span>{' '}
        {t('msspAgents.reach', { count: c.tenants.length, spread: spread(c.spread_minutes, t) })}
        <span className="ml-2 text-xs text-gray-500">
          {t('msspAgents.stats', {
            alerts: c.alerts,
            fingerprints: c.fingerprints.length,
            addresses: c.addresses_total,
          })}
        </span>
      </p>
      <ol className="flex flex-wrap gap-2 text-xs" aria-label={t('msspAgents.orderLabel')}>
        {c.tenants.map((tenant, i) => (
          <li key={tenant.tenant_id} className="rounded bg-gray-800 px-2 py-1 text-gray-300">
            {i + 1}. {tenant.tenant_name} <span className="text-gray-500">{when(tenant.first_seen, locale)}</span>
          </li>
        ))}
      </ol>
      {c.not_yet_hit_total > 0 ? (
        <p className="text-xs text-amber-200">
          {t('msspAgents.notReached', { names })}{' '}
          {c.fingerprints.length > 0 ? t('msspAgents.warnFingerprint') : t('msspAgents.warnAddresses')}
        </p>
      ) : (
        <p className="text-xs text-gray-500">{t('msspAgents.reachedAll')}</p>
      )}
    </li>
  );
}

/** AI attack agents seen in more than one customer of the portfolio. */
export function AgentClustersPanel() {
  const { t, locale } = useLocale();
  const { data, error } = useSWR<AgenticClusters>('mssp-agentic-clusters', () => msspApi.listAgenticClusters(), {
    refreshInterval: 300_000,
  });
  return (
    <section className="rounded-xl border border-gray-800/60 bg-gray-900/40 overflow-hidden" aria-label={t('msspAgents.title')}>
      <div className="px-5 py-4 border-b border-gray-800/60">
        <h2 className="text-lg font-semibold text-white">{t('msspAgents.title')}</h2>
      </div>
      {error || (data && !Array.isArray(data.clusters)) ? (
        <ErrorState
          title={t('msspAgents.loadFailed')}
          description={t('msspAgents.loadFailedHint')}
          error={error ?? new Error('unexpected response')}
          className="m-5"
        />
      ) : !data ? (
        <p className="px-5 py-6 text-sm text-gray-500" role="status">
          {t('common.loading')}
        </p>
      ) : data.clusters.length === 0 ? (
        <p className="px-5 py-6 text-sm text-gray-400">
          {t('msspAgents.empty', { tenants: data.totals.tenants_in_scope, days: Math.round(data.window_hours / 24) })}
        </p>
      ) : (
        <ul className="divide-y divide-gray-800/40">
          {data.clusters.map((c) => (
            <Cluster key={c.cluster_id} c={c} t={t} locale={locale} />
          ))}
        </ul>
      )}
    </section>
  );
}
