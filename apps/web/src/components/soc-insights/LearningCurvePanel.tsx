'use client';

import useSWR from 'swr';
import { feedbackApi, type LearningCurvePoint } from '@/lib/api';

const MONTH = new Intl.DateTimeFormat('en', { month: 'short', year: 'numeric', timeZone: 'UTC' });

function monthLabel(iso: string): string {
  return MONTH.format(new Date(`${iso}T00:00:00Z`));
}

function Share({ point, min }: { point: LearningCurvePoint; min: number }) {
  if (point.replaced_share === null) {
    return (
      <span className="text-fg-muted" title={`Fewer than ${min} triaged alerts`}>
        not measured
      </span>
    );
  }
  return <span>{Math.round(point.replaced_share * 100)}%</span>;
}

/**
 * Whether this tenant's feedback is changing the agent's verdicts: per month,
 * how many alerts the agent triaged, how many of those an analyst re-decided,
 * and how much organisation memory analysts' feedback wrote.
 */
export function LearningCurvePanel({ months = 6 }: { months?: number }) {
  const { data, error, isLoading } = useSWR(['feedback-learning-curve', months], () => feedbackApi.learningCurve(months), {
    shouldRetryOnError: false,
  });

  return (
    <section
      aria-labelledby="learning-curve-heading"
      className="rounded-lg border border-surface-border bg-surface-card p-4"
    >
      <h2 id="learning-curve-heading" className="text-sm font-semibold text-fg-primary">
        Is feedback changing the agent?
      </h2>
      {data ? <p className="mt-1 text-xs text-fg-muted">{data.note}</p> : null}

      {isLoading ? <p className="mt-3 text-sm text-fg-muted">Loading…</p> : null}
      {error ? (
        <p className="mt-3 text-sm text-fg-muted">
          Not measured: the learning curve could not be loaded ({error instanceof Error ? error.message : String(error)}).
        </p>
      ) : null}

      {data ? (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-fg-muted">
                <th className="py-1.5 pr-3 font-medium">Month</th>
                <th className="py-1.5 pr-3 text-right font-medium">Triaged by the agent</th>
                <th className="py-1.5 pr-3 text-right font-medium">Re-decided by an analyst</th>
                <th className="py-1.5 pr-3 text-right font-medium">Share</th>
                <th className="py-1.5 text-right font-medium">Memory written</th>
              </tr>
            </thead>
            <tbody>
              {data.months.map((point) => (
                <tr key={point.month} className="border-t border-surface-border text-fg-primary">
                  <td className="py-2 pr-3 whitespace-nowrap">{monthLabel(point.month)}</td>
                  <td className="py-2 pr-3 text-right">{point.ai_triaged}</td>
                  <td className="py-2 pr-3 text-right">{point.analyst_replaced}</td>
                  <td className="py-2 pr-3 text-right">
                    <Share point={point} min={data.min_triaged_for_share} />
                  </td>
                  <td className="py-2 text-right">{point.context_statements_written + point.overrides_remembered}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}
