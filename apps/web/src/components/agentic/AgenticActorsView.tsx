'use client';

import { useState } from 'react';
import Link from 'next/link';
import useSWR from 'swr';
import {
  agenticApi,
  type AgenticActor,
  type AgenticBehaviour,
  type AgenticCoverageTechnique,
  type AgenticFrameworkCoverage,
  type AgenticMode,
  type AgenticPromotion,
  type DecoyCoverage,
  type EdgeRule,
} from '@/lib/api';
import { docs } from '@/lib/docs';
import { AgentExposurePanel } from './AgentExposurePanel';
import { AgentTimeline } from './AgentTimeline';
import { AgentVerdict } from './AgentVerdict';
import { AttackerViewPanel } from './AttackerViewPanel';
import { ContainmentPanel } from './ContainmentPanel';
import { ReadinessPanel } from './ReadinessPanel';
import { ExposedSecretsPanel } from './ExposedSecretsPanel';
import { ShadowApisPanel } from './ShadowApisPanel';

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

const WINDOWS: { hours: number; label: string }[] = [
  { hours: 24, label: 'Last 24 hours' },
  { hours: 168, label: 'Last 7 days' },
  { hours: 720, label: 'Last 30 days' },
];

const MODE_LABEL: Record<AgenticMode, string> = {
  agentic: 'AI agent',
  automated: 'Automated',
  unknown: 'Not classified',
};

const MODE_STYLE: Record<AgenticMode, string> = {
  agentic: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  automated: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  unknown: 'border-surface-border text-fg-muted',
};

function ModeBadge({ mode }: { mode: AgenticMode }) {
  return <span className={`rounded border px-1.5 py-0.5 text-[11px] ${MODE_STYLE[mode]}`}>{MODE_LABEL[mode]}</span>;
}

function who(actor: AgenticActor): string {
  if (actor.key_kind === 'fingerprint') {
    const n = actor.addresses.length;
    return `${n} address${n === 1 ? '' : 'es'} behind one ${actor.tls_kind || 'TLS'} fingerprint`;
  }
  return actor.addresses[0] ?? actor.actor_key.replace(/^ip:/, '');
}

function ActorAlerts({ actorKey, hours }: { actorKey: string; hours: number }) {
  const { data, error, isLoading } = useSWR(['agentic-alerts', actorKey, hours], () => agenticApi.alerts(actorKey, hours), {
    shouldRetryOnError: false,
  });
  if (isLoading) return <p className="text-sm text-fg-muted">Loading alerts…</p>;
  if (error || !data) {
    return (
      <p className="text-sm text-fg-muted">
        Alerts could not be loaded{error instanceof Error ? `: ${error.message}` : ''}.
      </p>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs text-fg-muted">
            <th className="py-1.5 pr-3 font-medium">Raised</th>
            <th className="py-1.5 pr-3 font-medium">Alert</th>
            <th className="py-1.5 pr-3 font-medium">Severity</th>
            <th className="py-1.5 pr-3 font-medium">Stage</th>
            <th className="py-1.5 font-medium">Story</th>
          </tr>
        </thead>
        <tbody>
          {data.alerts.map((a) => (
            <tr key={a.id} className="border-t border-surface-border text-fg-primary">
              <td className="py-2 pr-3 whitespace-nowrap">{when(a.created_at)}</td>
              <td className="py-2 pr-3">
                <Link href={`/alerts/${a.id}`} className="hover:underline">
                  {a.title}
                </Link>
              </td>
              <td className="py-2 pr-3">{a.severity}</td>
              <td className="py-2 pr-3">{a.chain_stage ?? '—'}</td>
              <td className="py-2">
                {a.chain_id ? (
                  <Link href="/campaigns" className="font-mono text-xs hover:underline">
                    {a.chain_id}
                  </Link>
                ) : (
                  '—'
                )}
                {a.machine_speed ? <span className="ml-2 text-xs text-red-200">machine speed</span> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function KnownInfrastructure({ actor }: { actor: AgenticActor }) {
  if (actor.known_infrastructure.length === 0) return null;
  return (
    <div>
      <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">Already in your intelligence</h3>
      <ul className="mt-1 space-y-1 text-sm text-fg-primary">
        {actor.known_infrastructure.map((k) => (
          <li key={`${k.type}:${k.value}`}>
            <span className="font-mono text-xs">{k.value}</span>
            <span className="text-fg-muted">
              {' '}
              · {k.source ?? 'unknown source'}
              {k.framework ? ` · ${k.framework}` : ''}
              {k.threat_actor ? ` · ${k.threat_actor}` : ''}
              {k.confidence !== null ? ` · confidence ${k.confidence}` : ''}
            </span>
            {k.agentic_framework ? (
              <span className="ml-2 rounded border border-red-500/40 bg-red-500/10 px-1.5 py-0.5 text-[11px] text-red-200">
                Agent framework
              </span>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function PromoteToIndicators({ actor, hours }: { actor: AgenticActor; hours: number }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AgenticPromotion | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  if (actor.mode === 'unknown' || actor.addresses.length === 0) return null;

  async function promote() {
    setBusy(true);
    setFailure(null);
    try {
      setResult(await agenticApi.promote(actor.actor_key, hours));
    } catch (e) {
      setFailure(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const added = result ? result.indicators.filter((i) => i.created).length : 0;
  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        onClick={promote}
        disabled={busy || result !== null}
        className="rounded border border-surface-border px-2.5 py-1 text-sm text-fg-primary disabled:opacity-60"
      >
        {busy ? 'Adding…' : 'Add addresses to indicators'}
      </button>
      {result ? (
        <span role="status" className="text-xs text-fg-muted">
          {added} added, {result.indicators.length - added} already known and re-tagged, at confidence {result.confidence}.
        </span>
      ) : (
        <span className="text-xs text-fg-muted">
          Records only the addresses this source attacked from, tagged agentic-offensive-framework, so they share over TAXII
          and match future traffic.
        </span>
      )}
      {failure ? (
        <span role="alert" className="text-xs text-red-300">
          Not added: {failure}
        </span>
      ) : null}
    </div>
  );
}

function BlockFingerprint({ actor }: { actor: AgenticActor }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EdgeRule | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  // Only a fingerprint-keyed agent: a fingerprint seen from people names a
  // browser build, and blocking it blocks everyone on that build.
  if (actor.mode !== 'agentic' || actor.key_kind !== 'fingerprint' || !actor.tls_fingerprint) return null;

  async function block() {
    setBusy(true);
    setFailure(null);
    try {
      setResult(
        await agenticApi.placeEdgeRule({
          kind: 'fingerprint',
          fingerprint: actor.tls_fingerprint,
          reason: `AI attack agent ${actor.actor_key}`,
          expires_minutes: 1440,
        }),
      );
    } catch (e) {
      setFailure(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const outcome: Record<EdgeRule['state'], string> = {
    active: 'Blocked at the edge for 24 hours.',
    held: 'Waiting for an analyst to approve the block.',
    previewed: 'Previewed only: this tenant does not let actions execute.',
    failed: 'Not blocked.',
    removing: 'Being removed.',
    removed: 'Removed.',
    removal_held: 'Removal waiting for an analyst.',
    removal_failed: 'Removal failed.',
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        onClick={block}
        disabled={busy || result !== null}
        className="rounded border border-surface-border px-2.5 py-1 text-sm text-fg-primary disabled:opacity-60"
      >
        {busy ? 'Blocking…' : `Block this client's ${actor.tls_kind.toUpperCase()} at the edge`}
      </button>
      {result ? (
        <span role="status" className="text-xs text-fg-muted">
          {outcome[result.state]} {result.state === 'failed' ? result.detail : ''}
        </span>
      ) : (
        <span className="text-xs text-fg-muted">
          The agent rotates addresses and keeps its client. Blocks fingerprint{' '}
          <span className="font-mono">{actor.tls_fingerprint}</span> on Cloudflare for 24 hours, after approval if the
          contract asks for one.
        </span>
      )}
      {failure ? (
        <span role="alert" className="text-xs text-red-300">
          Not blocked: {failure}
        </span>
      ) : null}
    </div>
  );
}

function ActorDetail({ actor, hours }: { actor: AgenticActor; hours: number }) {
  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">Why</h3>
        {actor.signals.length > 0 ? (
          <ul className="mt-1 space-y-1 text-sm text-fg-primary">
            {actor.signals.map((s) => (
              <li key={s.kind}>
                {s.label} <span className="text-fg-muted">· {s.detail} · weight {s.weight}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-sm text-fg-muted">No signal is present in the tracker&apos;s latest state for this source.</p>
        )}
        <p className="mt-1 text-xs text-fg-muted">
          Score {actor.score.toFixed(2)} against a threshold of {actor.threshold}. Only a source that adapts (a blocked
          payload retried in a new form, or bursts separated by model-length pauses) is called an AI agent; speed alone
          makes a source automated.
        </p>
      </div>

      {actor.mutation_examples.length > 0 ? (
        <div>
          <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">Blocked, then retried</h3>
          <ul className="mt-1 space-y-2">
            {actor.mutation_examples.map((m, i) => (
              <li key={i} className="rounded border border-surface-border p-2 font-mono text-xs text-fg-primary">
                <div>
                  <span className="text-fg-muted">blocked </span>
                  {m.blocked}
                </div>
                <div>
                  <span className="text-fg-muted">retried </span>
                  {m.retried_as}
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-4">
        <div>
          <dt className="text-xs text-fg-muted">Requests in window</dt>
          <dd className="text-fg-primary">{actor.requests_in_window}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Think cycles</dt>
          <dd className="text-fg-primary">{actor.think_cycles}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Distinct paths</dt>
          <dd className="text-fg-primary">{actor.distinct_paths}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Stories running at once</dt>
          <dd className="text-fg-primary">{actor.parallel_chains || '—'}</dd>
        </div>
      </dl>

      {actor.addresses.length > 0 ? (
        <p className="text-sm text-fg-primary">
          <span className="text-fg-muted">Addresses: </span>
          <span className="font-mono text-xs">{actor.addresses.join(', ')}</span>
        </p>
      ) : null}

      <KnownInfrastructure actor={actor} />
      <PromoteToIndicators actor={actor} hours={hours} />
      <BlockFingerprint actor={actor} />

      <AgentVerdict actorKey={actor.actor_key} hours={hours} />
      <AgentTimeline actorKey={actor.actor_key} hours={hours} />

      <ActorAlerts actorKey={actor.actor_key} hours={hours} />
    </div>
  );
}

function ActorRow({ actor, open, onToggle, hours }: { actor: AgenticActor; open: boolean; onToggle: () => void; hours: number }) {
  return (
    <li className="rounded-lg border border-surface-border bg-surface-card">
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex w-full flex-wrap items-center justify-between gap-2 px-4 py-3 text-left"
      >
        <span className="flex items-center gap-2">
          <ModeBadge mode={actor.mode} />
          <span className="text-sm text-fg-primary">{who(actor)}</span>
          {actor.machine_speed_stories > 0 ? (
            <span className="rounded border border-red-500/40 bg-red-500/10 px-1.5 py-0.5 text-[11px] text-red-200">
              Machine speed
            </span>
          ) : null}
          {actor.known_infrastructure.some((k) => k.agentic_framework) ? (
            <span className="rounded border border-red-500/40 bg-red-500/10 px-1.5 py-0.5 text-[11px] text-red-200">
              Known agent infrastructure
            </span>
          ) : null}
        </span>
        <span className="text-sm text-fg-primary">
          {actor.alerts} alert{actor.alerts === 1 ? '' : 's'} · {actor.stories} stor{actor.stories === 1 ? 'y' : 'ies'} ·
          highest {actor.highest_severity}
        </span>
        <span className="w-full text-xs text-fg-muted">
          {actor.host ? `${actor.host} · ` : ''}
          {when(actor.first_alert_at)} to {when(actor.last_alert_at)}
        </span>
      </button>
      {open ? (
        <div className="border-t border-surface-border px-4 py-4">
          <ActorDetail actor={actor} hours={hours} />
        </div>
      ) : null}
    </li>
  );
}

const STATUS_LABEL: Record<AgenticCoverageTechnique['status'], string> = {
  covered: 'Covered',
  indirect: 'Parent technique only',
  gap: 'Gap',
};

function FrameworkCoverage({ framework }: { framework: AgenticFrameworkCoverage }) {
  const [showAll, setShowAll] = useState(false);
  const weak = framework.techniques.filter((t) => t.status !== 'covered');
  const shown = showAll ? framework.techniques : weak;
  const { techniques, covered, indirect, gap } = framework.totals;
  return (
    <div className="rounded-lg border border-surface-border bg-surface-card p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-medium text-fg-primary">
          {framework.name} <span className="text-fg-muted">({framework.id})</span>
        </h3>
        <span className="text-sm text-fg-primary">
          {covered} of {techniques} techniques covered · {indirect} by parent only · {gap} gap{gap === 1 ? '' : 's'}
        </span>
      </div>
      <p className="mt-1 text-xs text-fg-muted">
        {framework.description} Techniques from{' '}
        <a href={framework.source} className="underline" target="_blank" rel="noreferrer">
          its ATT&amp;CK entry
        </a>
        , read {framework.retrieved}. Covered means a loaded rule or a fusion detection names the technique; it is not a
        claim that every use of it is caught.
      </p>
      <table className="mt-3 w-full text-left text-sm">
        <thead className="text-xs text-fg-muted">
          <tr>
            <th className="py-1 pr-3 font-normal">Technique</th>
            <th className="py-1 pr-3 font-normal">Status</th>
            <th className="py-1 font-normal">What names it</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((t) => (
            <tr key={t.id} className="border-t border-surface-border align-top">
              <td className="py-1 pr-3 text-fg-primary">
                <span className="font-mono text-xs">{t.id}</span> {t.name}
              </td>
              <td className="py-1 pr-3 text-fg-primary">{STATUS_LABEL[t.status]}</td>
              <td className="py-1 text-xs text-fg-muted">
                {t.status === 'gap'
                  ? 'Nothing loaded names it or its parent'
                  : t.status === 'indirect'
                    ? `Rules name ${t.related_techniques.join(', ')}`
                    : [
                        t.fusion_detections.length ? t.fusion_detections.join(', ') : null,
                        t.rules ? `${t.rules} rule${t.rules === 1 ? '' : 's'}` : null,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button type="button" onClick={() => setShowAll(!showAll)} className="mt-2 text-xs text-fg-muted underline">
        {showAll ? 'Show gaps only' : `Show all ${techniques} techniques`}
      </button>
    </div>
  );
}

function DecoysPanel({ data }: { data: DecoyCoverage }) {
  if (!data.deployed) {
    return (
      <p className="text-sm text-fg-muted">
        Decoys are not deployed: {data.note} {data.totals.important} important asset
        {data.totals.important === 1 ? '' : 's'} would have none beside them.
      </p>
    );
  }
  const uncovered = data.assets.filter((a) => !a.covered);
  return (
    <div className="space-y-3">
      <p className="text-sm text-fg-primary">
        {data.totals.covered} of {data.totals.important} important assets have a decoy beside them ·{' '}
        {data.totals.touched ?? 0} of {data.totals.decoys} decoys touched in {data.window_days} days ·{' '}
        {data.totals.fake_wins ?? 0} fake win{data.totals.fake_wins === 1 ? '' : 's'}
      </p>
      {uncovered.length > 0 ? (
        <div>
          <h3 className="text-xs font-medium uppercase tracking-wide text-fg-muted">No decoy beside</h3>
          <ul className="mt-1 flex flex-wrap gap-2 text-xs">
            {uncovered.map((a) => (
              <li key={a.host} className="rounded border border-surface-border px-2 py-0.5 font-mono text-fg-primary">
                {a.host}
                <span className="ml-1 text-fg-muted">
                  {[a.criticality, a.internet_facing ? 'internet-facing' : null].filter(Boolean).join(', ')}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-1 text-xs text-fg-muted">
            Plant one from <Link className="underline" href="/honeytokens">Honeytokens</Link>.
          </p>
        </div>
      ) : null}
      {data.decoys.length > 0 ? (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-fg-muted">
            <tr>
              <th className="py-1 pr-3 font-normal">Decoy</th>
              <th className="py-1 pr-3 font-normal">Touches</th>
              <th className="py-1 pr-3 font-normal">Sources</th>
              <th className="py-1 pr-3 font-normal">Fake wins</th>
              <th className="py-1 font-normal">Rotated</th>
            </tr>
          </thead>
          <tbody>
            {data.decoys.map((d) => (
              <tr key={d.id} className="border-t border-surface-border">
                <td className="py-1 pr-3 text-fg-primary">
                  {d.kind.replace('_', ' ')} <span className="font-mono text-xs text-fg-muted">{d.host}</span>
                  {d.on_important_asset ? null : <span className="ml-1 text-xs text-fg-muted">(not in inventory)</span>}
                </td>
                <td className="py-1 pr-3 text-fg-primary">{d.touches}</td>
                <td className="py-1 pr-3 text-fg-primary">{d.sources}</td>
                <td className="py-1 pr-3 text-fg-primary">{d.fake_wins}</td>
                <td className="py-1 text-xs text-fg-muted">{d.rotated_at ? `${when(d.rotated_at)} (${d.rotations})` : 'never'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="text-sm text-fg-muted">No decoys yet.</p>
      )}
    </div>
  );
}

function Decoys() {
  const { data, error } = useSWR('agentic-decoys', () => agenticApi.decoys(30), { shouldRetryOnError: false });
  return (
    <section aria-label="Decoys" className="space-y-2">
      <h2 className="text-sm font-medium text-fg-primary">Decoys</h2>
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          Decoy coverage could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : data ? (
        <DecoysPanel data={data} />
      ) : (
        <p className="text-sm text-fg-muted">Loading decoys…</p>
      )}
    </section>
  );
}

function Coverage() {
  const { data, error } = useSWR('agentic-coverage', () => agenticApi.coverage(), { shouldRetryOnError: false });
  if (error) {
    return (
      <p role="alert" className="text-sm text-red-300">
        Framework coverage could not be loaded: {error instanceof Error ? error.message : String(error)}
      </p>
    );
  }
  if (!data || data.frameworks.length === 0) return null;
  return (
    <section aria-label="Framework coverage" className="space-y-2">
      <h2 className="text-sm font-medium text-fg-primary">Coverage of agent frameworks</h2>
      {data.frameworks.map((f) => (
        <FrameworkCoverage key={f.id} framework={f} />
      ))}
    </section>
  );
}

function BehaviourCard({ behaviour }: { behaviour: AgenticBehaviour }) {
  return (
    <li className="rounded-lg border border-surface-border bg-surface-card p-4">
      <div className="flex items-baseline justify-between gap-2">
        <h3 className="text-sm font-medium text-fg-primary">{behaviour.label}</h3>
        <span className="text-lg font-semibold text-fg-primary">{behaviour.alerts}</span>
      </div>
      <p className="mt-1 text-xs text-fg-muted">{behaviour.meaning}</p>
      {behaviour.recent.length > 0 ? (
        <ul className="mt-2 space-y-1 text-sm">
          {behaviour.recent.slice(0, 3).map((a) => (
            <li key={a.id} className="truncate">
              <Link href={`/alerts/${a.id}`} className="text-fg-primary hover:underline">
                {a.title}
              </Link>
              <span className="text-xs text-fg-muted"> · {when(a.created_at)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-xs text-fg-muted">None in this window.</p>
      )}
    </li>
  );
}

function Behaviours({ hours }: { hours: number }) {
  const { data, error } = useSWR(['agentic-behaviours', hours], () => agenticApi.behaviours(hours), { shouldRetryOnError: false });
  if (error) {
    return (
      <p className="text-sm text-fg-muted">
        Behaviours could not be loaded{error instanceof Error ? `: ${error.message}` : ''}.
      </p>
    );
  }
  if (!data) return null;
  return (
    <section aria-label="After the front door" className="space-y-2">
      <h2 className="text-sm font-medium text-fg-primary">After the front door</h2>
      <p className="text-xs text-fg-muted">
        What agents are reported doing once they reach a host or an identity. These fill from Windows Sysmon, web proxy and
        DNS, and cloud and identity audit telemetry.
      </p>
      <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {data.behaviours.map((b) => (
          <BehaviourCard key={b.rule_id} behaviour={b} />
        ))}
      </ul>
    </section>
  );
}

function GettingStarted() {
  return (
    <div className="rounded-lg border border-surface-border bg-surface-card p-5 text-sm text-fg-primary">
      <h2 className="font-medium">No source has shown an AI attack agent&apos;s tempo in this window</h2>
      <p className="mt-2 text-fg-muted">
        This page watches web traffic for the loop an AI attack agent runs: bursts of requests separated by the seconds a
        model spends thinking, and blocked payloads that come back re-encoded moments later. It fills from WAF, CDN and
        web access-log telemetry.
      </p>
      <ol className="mt-3 list-decimal space-y-1 pl-5 text-fg-muted">
        <li>
          Connect a source of web request events, such as the Cloudflare WAF, Imperva or Zeek HTTP connectors, on the{' '}
          <Link href="/connectors" className="text-fg-primary hover:underline">
            Connectors
          </Link>{' '}
          page.
        </li>
        <li>
          Where the source can include a JA4 or JA3 TLS fingerprint, turn it on: an agent rotating proxies then stays one
          actor instead of many addresses.
        </li>
        <li>
          Read how sources are classified in the{' '}
          <a
            href={docs('detections/agentic-attacks')}
            className="text-fg-primary hover:underline"
            target="_blank"
            rel="noreferrer"
          >
            agentic attacks guide
          </a>
          .
        </li>
      </ol>
    </div>
  );
}

/**
 * Sources whose requests show the loop an AI attack agent runs, agentic first.
 * Everything here was measured by fusion's tempo tracker and stamped onto the
 * alerts; the page computes nothing of its own.
 */
export function AgenticActorsView() {
  const [hours, setHours] = useState(24);
  const [mode, setMode] = useState<AgenticMode | undefined>(undefined);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const { data, error, isLoading } = useSWR(['agentic-actors', hours, mode ?? 'all'], () => agenticApi.actors(hours, mode), {
    shouldRetryOnError: false,
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-fg-primary">AI Attack Agents</h1>
          <p className="mt-0.5 text-sm text-fg-muted">
            Sources whose requests show an AI attack agent&apos;s tempo, and every alert they caused.{' '}
            <Link href="/agentic/briefing" className="text-accent hover:underline">
              Executive briefing
            </Link>
            {' · '}
            <Link href="/agentic/lab" className="text-accent hover:underline">
              Training lab
            </Link>
          </p>
        </div>
        <div className="flex gap-2">
          <label className="text-xs text-fg-muted">
            <span className="sr-only">Window</span>
            <select
              aria-label="Window"
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
              className="rounded border border-surface-border bg-surface-card px-2 py-1 text-sm text-fg-primary"
            >
              {WINDOWS.map((w) => (
                <option key={w.hours} value={w.hours}>
                  {w.label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-fg-muted">
            <span className="sr-only">Classification</span>
            <select
              aria-label="Classification"
              value={mode ?? ''}
              onChange={(e) => setMode((e.target.value || undefined) as AgenticMode | undefined)}
              className="rounded border border-surface-border bg-surface-card px-2 py-1 text-sm text-fg-primary"
            >
              <option value="">All sources</option>
              <option value="agentic">AI agents</option>
              <option value="automated">Automated</option>
              <option value="unknown">Not classified</option>
            </select>
          </label>
        </div>
      </div>

      {isLoading ? <p className="text-sm text-fg-muted">Loading sources…</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          Sources could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}

      {data ? (
        <dl aria-label="Totals" className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            ['AI agents', data.totals.agentic],
            ['Automated', data.totals.automated],
            ['Machine-speed stories', data.totals.machine_speed_stories],
            ['Rotating addresses', data.totals.rotating_actors],
            ['Known agent infrastructure', data.totals.known_infrastructure],
          ].map(([label, value]) => (
            <div key={label} className="rounded-lg border border-surface-border bg-surface-card px-3 py-2">
              <dt className="text-xs text-fg-muted">{label}</dt>
              <dd className="text-lg font-semibold text-fg-primary">{value}</dd>
            </div>
          ))}
        </dl>
      ) : null}

      {data && data.actors.length === 0 ? <GettingStarted /> : null}

      <Behaviours hours={hours} />

      {data && data.actors.length > 0 ? (
        <ul className="space-y-3">
          {data.actors.map((a) => (
            <ActorRow
              key={a.actor_key}
              actor={a}
              hours={hours}
              open={openKey === a.actor_key}
              onToggle={() => setOpenKey(openKey === a.actor_key ? null : a.actor_key)}
            />
          ))}
        </ul>
      ) : null}

      <Decoys />

      <ReadinessPanel />

      <ContainmentPanel />

      <AgentExposurePanel />

      <AttackerViewPanel />

      <ShadowApisPanel />

      <ExposedSecretsPanel />

      <Coverage />
    </div>
  );
}
