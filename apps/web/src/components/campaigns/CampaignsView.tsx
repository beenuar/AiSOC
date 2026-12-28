'use client';

import { useState } from 'react';
import Link from 'next/link';
import useSWR from 'swr';
import { campaignsApi, type CampaignSummary } from '@/lib/api';

const WHEN = new Intl.DateTimeFormat('en', {
  day: 'numeric',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  timeZone: 'UTC',
});

function when(iso: string): string {
  return `${WHEN.format(new Date(iso))} UTC`;
}

function span(hours: number): string {
  if (hours < 1) return 'under an hour';
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function CampaignDetailPanel({ chainId }: { chainId: string }) {
  const { data, error, isLoading } = useSWR(['campaign', chainId], () => campaignsApi.get(chainId), {
    shouldRetryOnError: false,
  });
  if (isLoading) return <p className="text-sm text-fg-muted">Loading the story…</p>;
  if (error || !data) {
    return (
      <p className="text-sm text-fg-muted">
        This story could not be loaded{error instanceof Error ? `: ${error.message}` : ''}.
      </p>
    );
  }
  return (
    <div className="space-y-4">
      <p className="text-sm leading-relaxed text-fg-primary">{data.narrative}</p>
      <p className="text-xs text-fg-muted">{data.disclaimer}</p>

      {data.stages_reached.length > 0 ? (
        <ol aria-label="Stages reached" className="flex flex-wrap gap-2">
          {data.stages_reached.map((s) => (
            <li key={s.stage} className="rounded border border-surface-border px-2 py-1 text-xs text-fg-primary">
              {s.stage} <span className="text-fg-muted">· {when(s.first_seen)}</span>
            </li>
          ))}
        </ol>
      ) : null}

      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-fg-muted">
              <th className="py-1.5 pr-3 font-medium">Observed</th>
              <th className="py-1.5 pr-3 font-medium">Stage</th>
              <th className="py-1.5 pr-3 font-medium">Alert</th>
              <th className="py-1.5 pr-3 font-medium">Severity</th>
              <th className="py-1.5 font-medium">Status</th>
            </tr>
          </thead>
          <tbody>
            {data.alerts.map((a) => (
              <tr key={a.id} className="border-t border-surface-border text-fg-primary">
                <td className="py-2 pr-3 whitespace-nowrap">{when(a.observed_at)}</td>
                <td className="py-2 pr-3">{a.stage ?? '—'}</td>
                <td className="py-2 pr-3">
                  <Link href={`/alerts/${a.id}`} className="hover:underline">
                    {a.title}
                  </Link>
                </td>
                <td className="py-2 pr-3">{a.severity}</td>
                <td className="py-2">{a.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.truncated ? <p className="text-xs text-fg-muted">Only the first 500 alerts are shown.</p> : null}

      {data.cases.length > 0 ? (
        <p className="text-sm text-fg-primary">
          Cases:{' '}
          {data.cases.map((c, i) => (
            <span key={c.id}>
              {i > 0 ? ', ' : ''}
              <Link href={`/cases/${c.id}`} className="hover:underline">
                {c.title}
              </Link>
            </span>
          ))}
        </p>
      ) : null}
    </div>
  );
}

function CampaignRow({ campaign, open, onToggle }: { campaign: CampaignSummary; open: boolean; onToggle: () => void }) {
  return (
    <li className="rounded-lg border border-surface-border bg-surface-card">
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex w-full flex-wrap items-center justify-between gap-2 px-4 py-3 text-left"
      >
        <span className="flex items-center gap-2">
          <span className="font-mono text-xs text-fg-muted">{campaign.chain_id}</span>
          {campaign.agentic ? (
            <span
              className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[11px] text-amber-200"
              title="An alert in this story came from a source whose requests show an AI attack agent's tempo"
            >
              AI agent
            </span>
          ) : null}
          {campaign.machine_speed ? (
            <span
              className="rounded border border-red-500/40 bg-red-500/10 px-1.5 py-0.5 text-[11px] text-red-200"
              title="Crossed three or more kill-chain stages inside fifteen minutes of event time"
            >
              Machine speed
            </span>
          ) : null}
        </span>
        <span className="text-sm text-fg-primary">
          {campaign.alerts} alerts · {campaign.open_alerts} open · {span(campaign.span_hours)} · highest{' '}
          {campaign.highest_severity}
        </span>
        <span className="w-full text-xs text-fg-muted">
          {when(campaign.first_seen)} to {when(campaign.last_seen)}
          {campaign.stages.length > 0 ? ` · ${campaign.stages.join(', ')}` : ''}
        </span>
      </button>
      {open ? (
        <div className="border-t border-surface-border px-4 py-4">
          <CampaignDetailPanel chainId={campaign.chain_id} />
        </div>
      ) : null}
    </li>
  );
}

/**
 * The attack stories fusion links alerts into, newest activity first. A story
 * often spans several cases or none, so this is the one place it reads whole.
 */
export function CampaignsView() {
  const [openId, setOpenId] = useState<string | null>(null);
  const { data, error, isLoading } = useSWR('campaigns:30', () => campaignsApi.list(30), { shouldRetryOnError: false });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-fg-primary">Campaigns</h1>
        <p className="mt-0.5 text-sm text-fg-muted">
          Attack stories with two or more linked alerts in the last 30 days, newest activity first.
        </p>
      </div>

      {isLoading ? <p className="text-sm text-fg-muted">Loading campaigns…</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          Campaigns could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}
      {data && data.campaigns.length === 0 ? (
        <p className="text-sm text-fg-muted">No alerts have been linked into a story of two or more in the last 30 days.</p>
      ) : null}

      {data && data.campaigns.length > 0 ? (
        <ul className="space-y-3">
          {data.campaigns.map((c) => (
            <CampaignRow
              key={c.chain_id}
              campaign={c}
              open={openId === c.chain_id}
              onToggle={() => setOpenId(openId === c.chain_id ? null : c.chain_id)}
            />
          ))}
        </ul>
      ) : null}
    </div>
  );
}
