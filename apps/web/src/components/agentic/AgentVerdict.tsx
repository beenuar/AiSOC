'use client';

import useSWR from 'swr';
import { agenticApi, type AgenticVerdict, type AgenticVerdictEvidence } from '@/lib/api';

const ANSWER: Record<AgenticVerdict['verdict'], { text: string; style: string }> = {
  ai_agent: { text: 'Yes, an AI agent', style: 'text-red-300' },
  likely_ai_agent: { text: 'Probably an AI agent', style: 'text-amber-300' },
  automated: { text: 'A machine, not shown to reason', style: 'text-amber-200' },
  inconclusive: { text: 'Cannot tell', style: 'text-fg-muted' },
  authorised_test: { text: 'Your own authorised test', style: 'text-emerald-300' },
};

function Lines({ title, items }: { title: string; items: AgenticVerdictEvidence[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="text-xs text-fg-muted">{title}</h4>
      <ul className="mt-1 space-y-0.5 text-sm">
        {items.map((e) => (
          <li key={e.kind} className="text-fg-primary">
            <span className="mr-2 text-xs uppercase text-fg-muted">{e.strength}</span>
            {e.detail}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** "Is this an AI agent?" for one actor or one alert, with the evidence and what would change it. */
export function AgentVerdict({ actorKey, alertId, hours = 72 }: { actorKey?: string; alertId?: string; hours?: number }) {
  const span = Math.max(hours, 72);
  const key = actorKey ? ['agentic-verdict', actorKey, span] : ['agentic-alert-verdict', alertId];
  const { data, error, isLoading } = useSWR(
    actorKey || alertId ? key : null,
    () => (actorKey ? agenticApi.verdict(actorKey, span) : agenticApi.alertVerdict(alertId as string)),
    { shouldRetryOnError: false },
  );
  if (!actorKey && !alertId) return null;
  if (isLoading) return <p className="text-sm text-fg-muted">Weighing the evidence…</p>;
  // A body without a verdict this view knows is not an answer; say so rather than guess.
  const answer = data && Object.prototype.hasOwnProperty.call(ANSWER, data.verdict) ? ANSWER[data.verdict] : undefined;
  if (error || !data || !answer) {
    return (
      <p aria-live="polite" className="text-sm text-fg-muted">
        The verdict could not be loaded{error instanceof Error ? `: ${error.message}` : ''}.
      </p>
    );
  }
  return (
    <section aria-label="Is this an AI agent?" className="space-y-2">
      <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">Is this an AI agent?</h3>
      <p className="text-sm">
        <span className={answer.style}>{answer.text}</span>
        <span className="ml-2 text-xs text-fg-muted">{data.confidence} confidence</span>
      </p>
      <p className="text-sm text-fg-primary">{data.headline}</p>
      <Lines title="For" items={data.evidence_for ?? []} />
      <Lines title="Against" items={data.evidence_against ?? []} />
      {(data.would_change ?? []).length > 0 ? (
        <div>
          <h4 className="text-xs text-fg-muted">What would change this</h4>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-fg-primary">
            {data.would_change.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
