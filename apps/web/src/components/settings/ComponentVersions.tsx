'use client';

/**
 * Settings > About: every part of the deployment and the version it
 * reported, plus a button that saves the support bundle.
 *
 * Versions come from each component's own answer. One that named no version
 * reads "Not reported" and one that did not answer reads "Unreachable" with
 * the reason: a mismatch between parts is what this table is for, so it
 * never fills a gap with another component's number.
 */

import { useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';
import { deploymentApi, type ComponentStatus } from '@/lib/api';

const STATE_LABEL: Record<ComponentStatus['state'], string> = {
  running: 'Running',
  reachable: 'Reachable',
  unreachable: 'Unreachable',
  not_configured: 'Not configured',
  current: 'Current',
  skewed: 'Out of step',
  unknown: 'Unknown',
};

const STATE_STYLE: Partial<Record<ComponentStatus['state'], string>> = {
  unreachable: 'text-red-300',
  skewed: 'text-amber-300',
  unknown: 'text-amber-300',
};

type Outcome = { kind: 'idle' | 'busy' } | { kind: 'saved' | 'failed'; text: string };

async function save(download: () => Promise<string>, set: (o: Outcome) => void) {
  set({ kind: 'busy' });
  try {
    set({ kind: 'saved', text: `Saved ${await download()}` });
  } catch (err) {
    set({ kind: 'failed', text: err instanceof Error ? err.message : 'The file could not be made' });
  }
}

function Result({ outcome }: { outcome: Outcome }) {
  if (outcome.kind === 'saved') return <p className="mt-2 text-xs text-emerald-300">{outcome.text}</p>;
  if (outcome.kind === 'failed') {
    return (
      <p role="alert" className="mt-2 text-xs text-red-300">
        {outcome.text}
      </p>
    );
  }
  return null;
}

export function ComponentVersions({ consoleVersion }: { consoleVersion: string | null }) {
  const { data, error, isLoading } = useSWR('system-components', deploymentApi.getComponents);
  const [bundle, setBundle] = useState<Outcome>({ kind: 'idle' });
  const [usage, setUsage] = useState<Outcome>({ kind: 'idle' });

  const rows: ComponentStatus[] = [
    {
      name: 'console',
      state: 'running',
      version: consoleVersion && consoleVersion !== 'unknown' ? consoleVersion : null,
      detail: 'this browser session',
    },
    ...(data?.components ?? []),
  ];

  return (
    <section aria-labelledby="components-heading">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="components-heading" className="text-sm font-semibold text-gray-200">
          Components
        </h3>
        <button
          type="button"
          onClick={() => save(deploymentApi.downloadSupportBundle, setBundle)}
          disabled={bundle.kind === 'busy'}
          className="rounded-lg border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs text-gray-200 hover:bg-gray-800 disabled:opacity-60"
        >
          Download support bundle
        </button>
      </div>
      <p className="mt-1 text-xs text-gray-500">
        The bundle holds versions, component state, the update check and connector health. It carries no configuration
        values, credentials or telemetry, so it is safe to attach to an issue.
      </p>
      <Result outcome={bundle} />
      {error ? (
        <p role="alert" className="mt-3 text-sm text-red-300">
          Components could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}
      <table className="mt-3 w-full text-sm">
        <thead>
          <tr className="text-left text-xs text-gray-500">
            <th className="py-1.5 pr-3 font-medium">Component</th>
            <th className="py-1.5 pr-3 font-medium">Version</th>
            <th className="py-1.5 pr-3 font-medium">State</th>
            <th className="py-1.5 font-medium">Detail</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.name} aria-label={row.name} className="border-t border-gray-800/60 text-gray-300">
              <td className="py-2 pr-3 font-mono text-xs">{row.name}</td>
              <td className="py-2 pr-3 font-mono text-xs">
                {row.version ?? <span className="text-gray-500">Not reported</span>}
              </td>
              <td className={clsx('py-2 pr-3 text-xs', STATE_STYLE[row.state])}>{STATE_LABEL[row.state]}</td>
              <td className="py-2 text-xs text-gray-500">{row.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {isLoading ? <p className="mt-2 text-xs text-gray-500">Asking each service…</p> : null}

      <div className="mt-5 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-gray-200">Usage report</h3>
        <button
          type="button"
          onClick={() => save(deploymentApi.downloadUsageReport, setUsage)}
          disabled={usage.kind === 'busy'}
          className="rounded-lg border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs text-gray-200 hover:bg-gray-800 disabled:opacity-60"
        >
          Download usage report
        </button>
      </div>
      <p className="mt-1 text-xs text-gray-500">
        Anonymous counts: the version, how many of each connector you run, and alerts in the last 30 days. It names no
        organization, person, host or address. Nothing is sent: if you want to help the project see how AiSOC is used,
        read the file and post it in a GitHub discussion.
      </p>
      <Result outcome={usage} />
    </section>
  );
}
