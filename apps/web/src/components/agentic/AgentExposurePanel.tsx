'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { agenticApi, type AgenticExposure, type ExposedAsset } from '@/lib/api';
import { AuthSweepPanel } from './AuthSweepPanel';

const BAND_STYLE: Record<ExposedAsset['band'], string> = {
  critical: 'text-red-300',
  high: 'text-amber-300',
  medium: 'text-fg-primary',
  low: 'text-fg-muted',
};

const FACTOR_LABEL: Record<string, string> = {
  internet_facing: 'internet-facing',
  ai_service_unauthenticated_by_default: 'AI service with no login by default',
  service_unauthenticated_by_default: 'service with no login by default',
  remote_access: 'remote access',
  database_listener: 'database listener',
  web_or_api: 'web or API',
  exploited_vulnerability: 'exploited vulnerability',
  critical_cvss: 'critical CVSS',
  likely_exploitation: 'EPSS 0.5 or more',
  asset_criticality: 'asset criticality',
  confirmed_no_auth: 'answered without a login (swept)',
};

function AssetRow({ asset }: { asset: ExposedAsset }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="space-y-1 border-t border-surface-border pt-1">
      <button
        type="button"
        className="flex w-full flex-wrap items-center gap-2 text-left"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <span className={`w-16 font-mono ${BAND_STYLE[asset.band]}`}>{asset.score}</span>
        <span className={`text-xs uppercase ${BAND_STYLE[asset.band]}`}>{asset.band}</span>
        <span className="font-mono text-fg-primary">{asset.value}</span>
        {asset.matched_asset ? (
          <span className="text-xs text-fg-muted">
            {asset.matched_asset.name} ({asset.matched_asset.criticality})
          </span>
        ) : (
          <span className="text-xs text-fg-muted">not in the asset inventory</span>
        )}
      </button>
      {open ? (
        <ul aria-label={`Why ${asset.value} scores ${asset.score}`} className="ml-16 space-y-0.5 text-xs">
          {asset.reasons.map((r) => (
            <li key={r.factor} className="flex gap-2">
              <span className="w-8 text-right font-mono text-fg-primary">+{r.points}</span>
              <span className="text-fg-primary">{FACTOR_LABEL[r.factor] ?? r.factor}</span>
              <span className="text-fg-muted">{r.detail}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

export function AgentExposurePanel() {
  const [data, setData] = useState<AgenticExposure | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const load = useCallback(() => {
    agenticApi
      .exposure()
      .then((body) => {
        setData(body);
        setFailure(null);
      })
      .catch((e: unknown) => setFailure(e instanceof Error ? e.message : String(e)));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <section aria-label="Agent-reachable exposure" className="space-y-2">
      <h2 className="text-sm font-medium text-fg-primary">What an agent gets from reaching you</h2>
      <p className="text-xs text-fg-muted">
        An attack agent sweeps your whole external surface in minutes and spends its time where a service answers
        without a login, takes a guessed password, or carries a vulnerability that is already being exploited. Each
        internet-facing asset is scored by that, and every point shows its reason.
      </p>
      {failure ? (
        <p role="alert" className="text-sm text-red-300">
          Could not read the exposure score: {failure}
        </p>
      ) : null}
      {!data && !failure ? <p className="text-sm text-fg-muted">Reading…</p> : null}
      {data && data.summary.assets_scored === 0 ? (
        <div className="space-y-1 text-sm">
          <p className="text-fg-primary">{data.next_step}</p>
          <Link className="text-xs underline text-fg-muted" href="/easm">
            Open attack surface discovery
          </Link>
        </div>
      ) : null}
      {data && data.summary.assets_scored > 0 ? (
        <>
          <p className="text-sm text-fg-primary">
            {data.summary.assets_scored} internet-facing asset{data.summary.assets_scored === 1 ? '' : 's'} ·{' '}
            <span className="text-red-300">{data.summary.by_band.critical} critical</span> ·{' '}
            <span className="text-amber-300">{data.summary.by_band.high} high</span> · {data.summary.by_band.medium} medium ·{' '}
            {data.summary.by_band.low} low · {data.summary.matched_to_inventory} matched to the asset inventory
          </p>
          {data.summary.with_vulnerability_data ? null : (
            <p className="text-xs text-amber-300">
              No vulnerability findings are loaded, so these scores cover what each asset answers on and nothing about
              what it runs. Connect a vulnerability scanner to score exploited findings.
            </p>
          )}
          <p className="text-xs text-fg-muted">{data.next_step}</p>
          <ul className="space-y-1 text-sm">
            {data.assets.map((a) => (
              <AssetRow key={`${a.asset_type}:${a.value}`} asset={a} />
            ))}
          </ul>
          <p className="text-xs text-fg-muted">{data.note}</p>
        </>
      ) : null}
      <AuthSweepPanel onSwept={load} />
    </section>
  );
}
