'use client';

/**
 * Drill what this tenant is exposed to.
 *
 * - **The targets are this tenant's evidence.** Techniques come ranked from
 *   its own incidents, alerts and external exposure, each with its reasons.
 *   With no evidence nothing is ranked, and the panel says that is an absence
 *   of evidence rather than an absence of exposure.
 * - **A technique that cannot be drilled is a finding.** The plan lists
 *   ranked techniques with no synced atomic test next to the ones it can run.
 * - **Queuing does not run anything.** It creates pending executions under
 *   one drill id, run out of band behind the lab scope guard like any other.
 */

import { useCallback, useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';

import { ApiError, apiErrorDetail, exposureDrillApi, type DrillPlan, type DrillTarget } from '@/lib/api';

const PLATFORMS = [
  { value: '', label: 'Any platform' },
  { value: 'windows', label: 'Windows' },
  { value: 'linux', label: 'Linux' },
  { value: 'macos', label: 'macOS' },
];

function reasonsText(t: DrillTarget): string {
  return t.reasons.map((r) => `${r.source}: ${r.count}`).join(' · ');
}

export function ExposureDrillPanel({ tenantId }: { tenantId: string }) {
  const targets = useSWR('drill-targets', () => exposureDrillApi.targets(25));
  const [platform, setPlatform] = useState('');
  const [plan, setPlan] = useState<DrillPlan | null>(null);
  const [queued, setQueued] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const priorities = (targets.data?.techniques ?? []).map((t) => ({
    technique_id: t.technique_id,
    score: t.score,
    reasons: t.reasons.map((r) => `${r.source}: ${r.count}`),
  }));

  const run = useCallback(
    async (queue: boolean) => {
      setBusy(true);
      setFailure(null);
      try {
        const body = { tenant_id: tenantId, priorities, platform };
        if (queue) {
          const result = await exposureDrillApi.queue(body);
          setPlan(result);
          setQueued(result.drill_id);
        } else {
          setPlan(await exposureDrillApi.plan(body));
          setQueued(null);
        }
      } catch (err) {
        setFailure(err instanceof ApiError ? apiErrorDetail(err.body) || err.message : 'The purple-team service did not answer.');
      } finally {
        setBusy(false);
      }
    },
    [platform, priorities, tenantId],
  );

  if (targets.isLoading) return <p className="text-sm text-gray-500">Ranking techniques…</p>;
  if (targets.error) {
    return (
      <p className="text-sm text-red-400" role="alert">
        Couldn&apos;t load the drill targets.
      </p>
    );
  }
  const data = targets.data;
  if (!data) return null;

  return (
    <div className="space-y-4">
      <section className="rounded-xl border border-gray-800 bg-gray-900/60 p-4" aria-label="Drill targets">
        <h2 className="text-sm font-semibold text-gray-200">Techniques you are exposed to</h2>
        <p className="mt-1 text-xs text-gray-500">
          From {data.evidence.cases_last_90_days} cases (90 days), {data.evidence.alerts_with_techniques_last_30_days} alerts
          (30 days), {data.evidence.internet_facing_web_assets} internet-facing web or API assets and{' '}
          {data.evidence.hosts_with_remote_access_ports} hosts with remote access ports open. The score orders the drill and
          is not a risk rating.
        </p>
        {data.techniques.length === 0 ? (
          <p className="mt-3 text-sm text-gray-400">{data.note}</p>
        ) : (
          <ul className="mt-3 space-y-1 text-xs">
            {data.techniques.map((t) => (
              <li key={t.technique_id} className="flex items-baseline gap-3">
                <span className="w-20 font-mono text-gray-200">{t.technique_id}</span>
                <span className="w-8 text-right text-gray-300">{t.score}</span>
                <span className="text-gray-500">{reasonsText(t)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {data.techniques.length > 0 && (
        <section className="rounded-xl border border-gray-800 bg-gray-900/60 p-4" aria-label="Drill plan">
          <div className="flex flex-wrap items-center gap-2">
            <div role="group" aria-label="Platform" className="flex overflow-hidden rounded-md border border-gray-700">
              {PLATFORMS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  aria-pressed={platform === p.value}
                  onClick={() => setPlatform(p.value)}
                  className={clsx('px-2 py-1 text-xs', platform === p.value ? 'bg-gray-700 text-gray-100' : 'text-gray-400 hover:bg-gray-800')}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void run(false)}
              className="rounded-md border border-gray-700 px-3 py-1.5 text-xs text-gray-200 hover:bg-gray-800 disabled:opacity-50"
            >
              Plan drill
            </button>
            {plan && plan.steps.length > 0 && !queued && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void run(true)}
                className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
              >
                Queue {plan.steps.length} {plan.steps.length === 1 ? 'test' : 'tests'}
              </button>
            )}
          </div>

          {failure && (
            <p className="mt-2 text-xs text-red-400" role="alert">
              {failure}
            </p>
          )}
          {queued && (
            <p className="mt-2 text-xs text-emerald-300">
              Queued as drill <span className="font-mono">{queued}</span>. The tests are pending and run out of band against
              lab targets only.
            </p>
          )}

          {plan && (
            <div className="mt-3 space-y-3">
              {plan.steps.length === 0 ? (
                <p className="text-sm text-gray-400">None of these techniques has a synced atomic test to run.</p>
              ) : (
                <ol className="space-y-1 text-xs">
                  {plan.steps.map((s) => (
                    <li key={s.test_guid} className="flex gap-3">
                      <span className="w-5 text-gray-500">{s.order}.</span>
                      <span className="w-36 text-gray-500">{s.tactic}</span>
                      <span className="font-mono text-gray-200">{s.technique_id}</span>
                      <span className="text-gray-300">{s.test_name}</span>
                      <span className="text-gray-500">({s.platform})</span>
                    </li>
                  ))}
                </ol>
              )}
              {plan.unrunnable.length > 0 && (
                <div>
                  <p className="text-xs font-medium text-amber-300">Exposed but not drillable</p>
                  <ul className="mt-1 space-y-0.5 text-xs text-gray-400">
                    {plan.unrunnable.map((u) => (
                      <li key={u.technique_id}>
                        <span className="font-mono">{u.technique_id}</span> (score {u.score}): {u.reason}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
