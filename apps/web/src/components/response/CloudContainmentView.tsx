'use client';

import useSWR from 'swr';
import clsx from 'clsx';
import { cloudContainmentApi, type CloudMatrixCell } from '@/lib/api';

const CLOUD_NAME: Record<string, string> = { aws: 'AWS', azure: 'Azure', gcp: 'GCP' };

const APPROVAL: Record<string, string> = {
  analyst: 'Analyst approves',
  mandatory_human: 'Named person approves',
  automatic: 'Runs automatically',
};

const REVERSAL: Record<string, string> = {
  platform: 'Reversible here',
  self_healing: 'Undoes itself',
  manual_only: 'Undo by hand',
  none: 'Cannot be undone',
  not_applicable: 'Nothing to undo',
};

function Cell({ cell }: { cell: CloudMatrixCell }) {
  return (
    <td className="border-t border-surface-border px-3 py-3 align-top">
      <div className="flex flex-wrap items-center gap-2">
        <code className="text-xs text-fg-primary">{cell.capability ?? 'not offered'}</code>
        <span
          className={clsx(
            'rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wide',
            cell.available ? 'bg-emerald-500/15 text-emerald-300' : 'bg-gray-500/15 text-gray-400',
          )}
        >
          {cell.available ? 'available' : 'not registered'}
        </span>
      </div>
      <p className="mt-1 text-xs text-fg-muted">{cell.how}</p>
      <p className="mt-1 text-[11px] text-fg-muted">
        {cell.approval ? APPROVAL[cell.approval] ?? cell.approval : ''}
        {cell.reversal ? ` · ${REVERSAL[cell.reversal] ?? cell.reversal}` : ''}
        {cell.reverse_capability ? ` (${cell.reverse_capability})` : ''}
      </p>
    </td>
  );
}

/** Each cloud response outcome and the verb that performs it on each cloud. */
export function CloudContainmentView() {
  const { data, error, isLoading } = useSWR('cloud-containment-matrix', () => cloudContainmentApi.matrix(), {
    shouldRetryOnError: false,
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-fg-primary">Cloud containment</h1>
        <p className="mt-0.5 max-w-3xl text-sm text-fg-muted">
          The same response on every cloud. A verb shows as available only when this deployment has an executor for it;
          each one is previewed as a dry run and approved by a person before it runs.
        </p>
      </div>

      {isLoading ? <p className="text-sm text-fg-muted">Loading the matrix…</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          The matrix could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}

      {data ? (
        <div className="overflow-x-auto rounded-lg border border-surface-border bg-surface-card">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="text-left text-xs text-fg-muted">
                <th className="px-3 py-2 font-medium">Outcome</th>
                {data.clouds.map((cloud) => (
                  <th key={cloud} className="px-3 py-2 font-medium">
                    {CLOUD_NAME[cloud] ?? cloud}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.outcomes.map((row) => (
                <tr key={row.key}>
                  <th scope="row" className="border-t border-surface-border px-3 py-3 text-left align-top font-medium text-fg-primary">
                    {row.label}
                  </th>
                  {data.clouds.map((cloud) => (
                    <Cell key={cloud} cell={row.cells[cloud]} />
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
