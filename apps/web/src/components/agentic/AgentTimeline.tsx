'use client';

import Link from 'next/link';
import useSWR from 'swr';
import { agenticApi, type AgenticTimeline } from '@/lib/api';

const VERDICT: Record<AgenticTimeline['summary']['verdict'], { text: string; style: string }> = {
  contained: { text: 'Contained, and it did nothing after', style: 'text-emerald-300' },
  contained_but_kept_acting: { text: 'Contained, but it kept acting', style: 'text-amber-300' },
  not_contained: { text: 'Not contained', style: 'text-red-300' },
};

function duration(seconds: number): string {
  if (seconds < 120) return `${seconds} s`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} min`;
  return `${(seconds / 3600).toFixed(1)} h`;
}

function clock(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace('T', ' ').slice(0, 19);
}

export function AgentTimeline({ actorKey, hours }: { actorKey: string; hours: number }) {
  const span = Math.max(hours, 72);
  const { data, error, isLoading } = useSWR(['agentic-timeline', actorKey, span], () => agenticApi.timeline(actorKey, span), {
    shouldRetryOnError: false,
  });
  if (isLoading) return <p className="text-sm text-fg-muted">Loading the timeline…</p>;
  if (error || !data) {
    return (
      <p role="alert" className="text-sm text-fg-muted">
        The timeline could not be loaded{error instanceof Error ? `: ${error.message}` : ''}.
      </p>
    );
  }
  const s = data.summary;
  const verdict = VERDICT[s.verdict];
  return (
    <section aria-label="Attack timeline" className="space-y-2">
      <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">The agent and our response, on one clock</h3>
      <p className="text-sm">
        <span className={verdict.style}>{verdict.text}</span>
        {s.time_to_contain_seconds !== null ? (
          <span className="text-fg-primary">
            {' '}
            · first contained {duration(s.time_to_contain_seconds)} after it first acted, by which point it had reached{' '}
            {s.stage_reached_before_containment ?? 'no named stage'}
          </span>
        ) : (
          <span className="text-fg-primary"> · it reached {s.furthest_stage ?? 'no named stage'} and nothing contained it</span>
        )}
        {s.machine_speed ? <span className="ml-2 text-xs text-red-200">machine speed</span> : null}
      </p>
      {s.decoys_read ? null : <p className="text-xs text-fg-muted">Decoys are not deployed here, so decoy touches cannot be shown.</p>}
      <ol className="space-y-1 text-sm">
        {data.entries.map((e, i) => (
          <li key={`${e.at}-${i}`} className={`grid grid-cols-[10rem_1fr] gap-2 ${e.side === 'defender' ? 'pl-6' : ''}`}>
            <span className="font-mono text-xs text-fg-muted">{clock(e.at)}</span>
            <span className={e.side === 'defender' ? 'text-emerald-200' : 'text-fg-primary'}>
              <span className="mr-2 text-xs uppercase text-fg-muted">{e.side === 'defender' ? 'us' : 'agent'}</span>
              {e.alert_id && e.kind === 'alert' ? (
                <Link href={`/alerts/${e.alert_id}`} className="hover:underline">
                  {e.title}
                </Link>
              ) : (
                e.title
              )}
              {e.stage ? <span className="ml-2 text-xs text-fg-muted">{e.stage}</span> : null}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}
