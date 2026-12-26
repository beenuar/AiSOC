'use client';

/**
 * Investigation Rail (v1.5 W6 — SOC console parity).
 *
 * Structured triage panel rendered to the right of the `/alerts` grid
 * whenever an analyst selects a row. The rail consumes the envelope
 * served by `GET /api/v1/alerts/{id}` — which carries four sections
 * the analyst needs at first glance:
 *
 *   1. Narrative — deterministic, Markdown-light explanation of *why*
 *      fusion promoted this alert. Cached on the row at fusion time and
 *      lazily back-filled by the API for legacy alerts so we never
 *      surface a blank panel.
 *   2. Related entities — principal / network / workflow / tenant
 *      groupings. Entries with a `pivotPath` link straight into the
 *      AttackGraphView so analysts can hop from "10.0.0.7" to its
 *      neighbourhood in two clicks instead of switching pages.
 *   3. Mini-timeline — the six most recent case-timeline + audit-log
 *      events for this alert's case, surfaced inline so the analyst
 *      doesn't have to leave the queue just to see what happened last.
 *   4. Recommended actions — ResponderAgent's structured guidance,
 *      normalised server-side so legacy list-of-strings payloads and
 *      the modern `{priority, action, rationale, risk}` shape render
 *      uniformly.
 *
 * A single "Deep Explain" button at the top of the rail still opens the
 * existing {@link ExplainDrawer} for the rich LLM-driven walkthrough —
 * the rail itself is deterministic and cheap so we don't burn an LLM
 * call every time the analyst clicks a row.
 *
 * Author: Beenu Arora <beenu@cyble.com>
 */

import Link from 'next/link';
import { useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';
import { motion } from 'framer-motion';
import { format, formatDistanceToNow } from 'date-fns';
import { tabFade, useConsoleVariants } from '@/lib/motion';
import { MotionRail } from '@/components/motion/Motion';
import {
  alertsApi,
  type Alert,
  type BusinessContextRail,
  type ExpectedActivityRail,
  type MiniTimelineEvent,
  type RecommendedAction,
  type RelatedEntity,
} from '@/lib/api';
import { AttackStory } from './AttackStory';
import { ExplainDrawer } from './ExplainDrawer';
import { NarrativeMarkdown } from './NarrativeMarkdown';
import { Skeleton } from '@/components/ui/Skeleton';

// ─── Visual config ───────────────────────────────────────────────────────────

/**
 * Grouping config for {@link RelatedEntity.kind}.
 *
 * The order of these keys determines the render order inside the rail.
 * "principal" goes first because that's the entity an analyst usually
 * pivots on (who did it / who was hit). "tenant" is last because it's
 * the broadest-context grouping.
 */
const ENTITY_KIND_CONFIG: Record<
  RelatedEntity['kind'],
  { label: string; tone: string }
> = {
  principal: { label: 'Principals', tone: 'text-blue-300' },
  network: { label: 'Network', tone: 'text-cyan-300' },
  workflow: { label: 'Workflow', tone: 'text-purple-300' },
  tenant: { label: 'Tenant', tone: 'text-gray-300' },
};

/** Tone map for the priority chip on a recommended action. */
const PRIORITY_TONE: Record<RecommendedAction['priority'], string> = {
  critical: 'border-red-500/40 bg-red-500/10 text-red-300',
  high: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
  medium: 'border-yellow-500/40 bg-yellow-500/10 text-yellow-300',
  low: 'border-blue-500/40 bg-blue-500/10 text-blue-300',
  info: 'border-gray-500/40 bg-gray-500/10 text-gray-300',
};

// ─── Props ───────────────────────────────────────────────────────────────────

export interface InvestigationRailProps {
  /** Selected alert id. When `null` the rail renders an empty-state hint. */
  alertId: string | null;
  /** Called when the analyst dismisses the rail (close button). */
  onClose: () => void;
}

// ─── Main component ──────────────────────────────────────────────────────────

export function InvestigationRail({ alertId, onClose }: InvestigationRailProps) {
  const [view, setView] = useState<RailView>('story');
  // The drawer is mounted on demand and closed by default; we don't
  // burn the LLM call until the analyst explicitly asks for it.
  const [deepExplainOpen, setDeepExplainOpen] = useState(false);

  const { data: alert, error, isLoading } = useSWR(
    alertId ? (['alerts', alertId, 'rail'] as const) : null,
    () => alertsApi.get(alertId as string),
    {
      // The rail is supposed to feel like a *snapshot* — the analyst
      // explicitly opens it. We don't want noisy revalidates on tab
      // focus throwing off their reading flow.
      revalidateOnFocus: false,
      shouldRetryOnError: false,
    },
  );

  if (!alertId) {
    return <RailPlaceholder />;
  }

  if (isLoading || (!alert && !error)) {
    return <RailLoading onClose={onClose} />;
  }

  if (error || !alert) {
    return (
      <RailShell title="Investigation rail" onClose={onClose}>
        <div className="px-4 py-6 text-sm text-red-300">
          <p className="font-medium">Couldn&apos;t load the alert envelope.</p>
          <p className="mt-1 text-xs text-gray-500">
            The alert API didn&apos;t respond. Try selecting the alert again or
            open the full detail view.
          </p>
        </div>
      </RailShell>
    );
  }

  return (
    <>
      <RailShell title={alert.title} onClose={onClose}>
        <RailHeader alert={alert} onDeepExplain={() => setDeepExplainOpen(true)} />
        {/*
         * Story first, detail behind a toggle. An analyst holds "what
         * happened" in their head, not "what fields does this row have" —
         * and the fields are still one click away, which is the right
         * trade in the direction nobody was offering.
         */}
        <ViewToggle view={view} onChange={setView} />
        <RailPane paneKey={view}>
          {view === 'story' ? (
            <div className="p-4">
              <AttackStory alert={alert} showHeader={false} />
            </div>
          ) : (
            <>
              <AutomatedTriageSection alert={alert} />
              <SourceAddressClassSection alert={alert} />
              <BusinessContextSection ctx={alert.businessContext ?? null} />
              <ExpectedActivitySection ea={alert.expectedActivity ?? null} />
              <NarrativeSection narrative={alert.narrative ?? null} />
              <RelatedEntitiesSection entities={alert.relatedEntities ?? []} />
              <ResponseRunbooksSection alertId={alert.id} />
              <MiniTimelineSection events={alert.miniTimeline ?? []} />
              <RecommendedActionsSection actions={alert.recommendedActions ?? []} />
            </>
          )}
        </RailPane>
      </RailShell>
      {/*
       * Deep Explain is mounted only when requested — keeping it inside the
       * rail (rather than at AlertsView level) means the rail owns the
       * "deep" affordance and we don't end up with two ways to open the
       * same drawer from different places.
       */}
      {deepExplainOpen && (
        <ExplainDrawer
          open={true}
          alert={alert}
          onClose={() => setDeepExplainOpen(false)}
        />
      )}
    </>
  );
}

/** Which face of the rail is showing. */
type RailView = 'story' | 'details';

/** Crossfades the active rail pane with the shared tabFade variants. */
function RailPane({ paneKey, children }: { paneKey: RailView; children: React.ReactNode }) {
  const variants = useConsoleVariants(tabFade);
  return (
    <motion.div key={paneKey} variants={variants} initial="hidden" animate="visible">
      {children}
    </motion.div>
  );
}

function ViewToggle({
  view,
  onChange,
}: {
  view: RailView;
  onChange: (next: RailView) => void;
}) {
  const tabs: { id: RailView; label: string }[] = [
    { id: 'story', label: 'Story' },
    { id: 'details', label: 'Details' },
  ];
  return (
    <div
      className="flex gap-1 border-b border-gray-800/60 px-4 py-2"
      role="tablist"
      aria-label="Investigation view"
    >
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={view === tab.id}
          onClick={() => onChange(tab.id)}
          className={clsx(
            'rounded px-2.5 py-1 text-xs transition-colors',
            view === tab.id
              ? 'bg-gray-800 text-gray-100'
              : 'text-gray-500 hover:bg-gray-800/40 hover:text-gray-300',
          )}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}

// ─── Layout primitives ───────────────────────────────────────────────────────

function RailShell({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  return (
    // Command-glow Phase 1: the rail rides the shared spring entrance and
    // sits on glass (fill + blur + brand-tinted border from globals.css).
    <MotionRail
      className="surface-glass flex flex-col border border-gray-800/60 rounded-xl overflow-hidden h-full"
      aria-label="Investigation rail"
    >
      <div className="flex items-center justify-between px-4 py-3 border-b border-gray-800/60 bg-gray-900/40">
        <h2 className="text-sm font-semibold text-gray-100 truncate" title={title}>
          {title}
        </h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close investigation rail"
          className="text-xs text-gray-500 hover:text-gray-300 px-2 py-0.5 rounded hover:bg-gray-800/60 transition-colors"
        >
          Close
        </button>
      </div>
      <div className="flex-1 overflow-y-auto">{children}</div>
    </MotionRail>
  );
}

function RailPlaceholder() {
  return (
    <aside
      className="flex flex-col items-center justify-center bg-gray-900/30 border border-dashed border-gray-800/60 rounded-xl text-gray-500 text-sm h-full p-6 text-center"
      aria-label="Investigation rail (no alert selected)"
    >
      <p className="font-medium text-gray-400">Select an alert to investigate</p>
      <p className="mt-1 text-xs text-gray-600">
        Click a row in the queue on the left. The rail will show the fusion
        narrative, related entities, recent events, and recommended actions.
      </p>
    </aside>
  );
}

function RailLoading({ onClose }: { onClose: () => void }) {
  return (
    <RailShell title="Loading…" onClose={onClose}>
      <div className="p-4 space-y-4">
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-3 w-full" />
        <Skeleton className="h-3 w-5/6" />
        <Skeleton className="h-3 w-4/6" />
        <div className="pt-3 space-y-2">
          <Skeleton className="h-3 w-1/4" />
          <Skeleton className="h-3 w-3/4" />
          <Skeleton className="h-3 w-2/4" />
        </div>
      </div>
    </RailShell>
  );
}

// ─── Header (severity, status, deep explain) ─────────────────────────────────

function RailHeader({
  alert,
  onDeepExplain,
}: {
  alert: Alert;
  onDeepExplain: () => void;
}) {
  return (
    // Labelled as a region so the summary metadata is addressable on its
    // own. The source and severity also appear inside the story's evidence
    // list, which is correct in both places but ambiguous without a
    // landmark to distinguish them.
    <div
      className="px-4 py-3 border-b border-gray-800/60 bg-gray-900/40"
      role="region"
      aria-label="Alert summary"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-gray-500">
        <span className="capitalize text-gray-300">{alert.severity}</span>
        <span>·</span>
        <span className="capitalize">{alert.status.replace('_', ' ')}</span>
        <span>·</span>
        <span>{alert.source}</span>
        <span>·</span>
        <span suppressHydrationWarning>
          {formatDistanceToNow(new Date(alert.createdAt), { addSuffix: true })}
        </span>
        {typeof alert.riskScore === 'number' && (
          <>
            <span>·</span>
            <span className="font-mono text-gray-400">
              {/* `normalizeAlert` already resolves this to a 0-100 integer.
                  The rounding here used to be the only thing standing between
                  a raw 0.85 and the page, and it printed "risk 1". */}
              risk {alert.riskScore}
            </span>
          </>
        )}
      </div>
      <div className="mt-3 flex items-center gap-3">
        <button
          type="button"
          onClick={onDeepExplain}
          aria-label="Open AI deep explain drawer"
          title="Run the LLM deep-explain for this alert"
          className="text-xs font-medium px-2.5 py-1 rounded border border-violet-500/40 bg-violet-500/10 text-violet-300 hover:bg-violet-500/20 hover:border-violet-500/60 transition-colors"
        >
          ✦ Deep Explain
        </button>
        <Link
          href={`/alerts/${alert.id}`}
          className="text-xs text-blue-300 hover:text-blue-200 transition-colors"
        >
          Open full detail →
        </Link>
      </div>
    </div>
  );
}

// ─── Sections ────────────────────────────────────────────────────────────────

function SectionHeader({ title, count }: { title: string; count?: number }) {
  return (
    <h3 className="text-[11px] uppercase tracking-wider text-gray-500 mb-2 font-medium">
      {title}
      {typeof count === 'number' && (
        <span className="ml-1.5 text-gray-600">({count})</span>
      )}
    </h3>
  );
}

/**
 * What the auto-triage agent concluded, and how far to trust it.
 *
 * `services/agents` triages every fused alert and writes the verdict back to
 * the row. Nothing rendered it: `normalizeAlert` dropped `ai_score`,
 * `ai_summary` and `triage_groundedness` on the floor, so the product's
 * headline capability produced tokens, cost and a ledger entry that no
 * console surface showed.
 *
 * Three things are deliberate here.
 *
 * The rationale is rendered **verbatim**. The model's own text arrives
 * prefixed `LLM auto-triage verdict:`; the deterministic fallback reads as a
 * description of the signals it matched. Showing it unedited is what lets a
 * reader tell which path answered, and the bundled local model falls back
 * often enough that the distinction matters on a default install.
 *
 * Groundedness renders as **"not assessed"** when the column is null, never
 * as 0. The deterministic path does not score it, and 0 would read as a
 * verdict citing nothing real.
 *
 * An alert that has not been triaged yet says so, rather than rendering
 * nothing — absent and pending are different facts, and only one of them is
 * a reason to go and look at the agents service.
 */
function AutomatedTriageSection({ alert }: { alert: Alert }) {
  const verdict = alert.disposition ?? null;
  const rationale = (alert.aiSummary ?? '').trim();
  const hasRun = Boolean(verdict || rationale || typeof alert.aiScore === 'number');

  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Automated triage" />
      {!hasRun ? (
        <p className="text-xs text-gray-500">
          Not triaged yet. Every fused alert is queued for the triage agent; if this stays empty,
          check the agents service.
        </p>
      ) : (
        <div className="space-y-2">
          <div className="flex items-center gap-2 flex-wrap">
            {verdict && (
              <span className="text-xs px-2 py-0.5 rounded border border-gray-700 bg-gray-800/60 text-gray-200">
                {verdict.replace(/_/g, ' ')}
              </span>
            )}
            {typeof alert.aiScore === 'number' && (
              <span className="text-xs text-gray-400">
                confidence {Math.round(alert.aiScore * 100)}/100
              </span>
            )}
            <span className="text-xs text-gray-500">
              groundedness{' '}
              {typeof alert.triageGroundedness === 'number'
                ? `${Math.round(alert.triageGroundedness * 100)}%`
                : 'not assessed'}
            </span>
          </div>
          {rationale && (
            <p className="text-xs text-gray-300 leading-relaxed whitespace-pre-wrap">{rationale}</p>
          )}
          {alert.triageUngrounded && alert.triageUngrounded.length > 0 && (
            <p className="text-xs text-amber-400">
              Cited but not present in the evidence: {alert.triageUngrounded.join(', ')}
            </p>
          )}
        </div>
      )}
    </section>
  );
}

/**
 * What the pinned ingest dataset said about the source address.
 *
 * Rendered only when there is something to say. An alert whose address the
 * dataset has never seen gets no section at all, deliberately: three of the
 * five classes ship with no records because no redistributable source for
 * them exists, so "no class" is the ordinary answer and a chip reading "not
 * an anonymizer" would be a reassurance the data cannot support.
 *
 * The dataset version sits beside the class for the same reason it is a
 * column rather than an inference: the dataset is refreshed, an address
 * changes class over time, and an analyst reading an old alert has to be
 * able to tell a reclassification from a change in behaviour.
 */
function SourceAddressClassSection({ alert }: { alert: Alert }) {
  if (!alert.srcIpClass) return null;
  // A value outside the closed set renders as nothing rather than as an
  // unlabelled chip. `normalizeAlert` already drops unknown classes, so this
  // only fires for an envelope that reached the component another way, and
  // an unexplained class on a security surface is worse than silence.
  const cfg = IP_CLASS_CONFIG[alert.srcIpClass];
  if (!cfg) return null;
  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Source address" />
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={clsx(
            'inline-flex items-center rounded px-2 py-0.5 text-xs font-medium',
            cfg.tone,
          )}
        >
          {cfg.label}
        </span>
        {alert.srcIpClassDatasetVersion && (
          <span className="text-[11px] text-gray-500">
            dataset {alert.srcIpClassDatasetVersion}
          </span>
        )}
      </div>
      <p className="mt-1.5 text-xs text-gray-500">{cfg.detail}</p>
    </section>
  );
}

const IP_CLASS_CONFIG: Record<
  NonNullable<Alert['srcIpClass']>,
  { label: string; tone: string; detail: string }
> = {
  tor_exit: {
    label: 'Tor exit relay',
    tone: 'bg-rose-500/10 text-rose-300 ring-1 ring-rose-500/30',
    detail: 'The address is published as a Tor exit relay. The originating network is not observable.',
  },
  vpn: {
    label: 'VPN exit',
    tone: 'bg-amber-500/10 text-amber-300 ring-1 ring-amber-500/30',
    detail: 'The address is on a list of VPN exit nodes supplied by this tenant.',
  },
  public_proxy: {
    label: 'Public proxy',
    tone: 'bg-amber-500/10 text-amber-300 ring-1 ring-amber-500/30',
    detail: 'The address is on a list of open proxies supplied by this tenant.',
  },
  residential_proxy: {
    label: 'Residential proxy',
    tone: 'bg-orange-500/10 text-orange-300 ring-1 ring-orange-500/30',
    detail: 'The address is on a list of residential proxy exits supplied by this tenant.',
  },
  hosting_provider: {
    label: 'Hosting provider',
    tone: 'bg-sky-500/10 text-sky-300 ring-1 ring-sky-500/30',
    detail: 'The address belongs to a cloud or hosting range, not to a consumer network.',
  },
};

function NarrativeSection({ narrative }: { narrative: string | null }) {
  if (!narrative || !narrative.trim()) return null;
  // `build_narrative` emits a markdown-light dialect. Preserving newlines in a
  // `whitespace-pre-wrap` paragraph preserved the *markup* too, so the rail
  // showed analysts "**Medium** alert: … on **Finance & Legal #2**". The
  // renderer covers that dialect and escapes everything, which matters because
  // the narrative embeds attacker-influenceable entity names.
  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Narrative" />
      <NarrativeMarkdown source={narrative} />
    </section>
  );
}

function RelatedEntitiesSection({ entities }: { entities: RelatedEntity[] }) {
  if (entities.length === 0) return null;
  // Server already groups by kind in the canonical order, but defensively
  // re-group on the client so an out-of-order payload (older API) still
  // renders cleanly grouped.
  const grouped = entities.reduce<Record<RelatedEntity['kind'], RelatedEntity[]>>(
    (acc, e) => {
      (acc[e.kind] ||= []).push(e);
      return acc;
    },
    { principal: [], network: [], workflow: [], tenant: [] },
  );
  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Related entities" count={entities.length} />
      <div className="space-y-3">
        {(Object.keys(ENTITY_KIND_CONFIG) as Array<keyof typeof ENTITY_KIND_CONFIG>).map(
          (kind) => {
            const items = grouped[kind];
            if (!items || items.length === 0) return null;
            const cfg = ENTITY_KIND_CONFIG[kind];
            return (
              <div key={kind}>
                <p className={clsx('text-xs font-medium', cfg.tone)}>{cfg.label}</p>
                <ul className="mt-1.5 flex flex-wrap gap-1.5">
                  {items.map((e) => (
                    <EntityChip key={`${e.type}:${e.value}`} entity={e} />
                  ))}
                </ul>
              </div>
            );
          },
        )}
      </div>
    </section>
  );
}

function EntityChip({ entity }: { entity: RelatedEntity }) {
  const display = entity.label || entity.value;
  const inner = (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 text-xs px-2 py-0.5 rounded border border-gray-700/60 bg-gray-800/60 text-gray-200',
        entity.pivotPath &&
          'hover:bg-gray-700/60 hover:border-gray-600/60 cursor-pointer transition-colors',
      )}
      title={`${entity.type}: ${entity.value}`}
    >
      <span className="text-gray-500 font-mono text-[10px]">{entity.type}</span>
      <span className="font-mono">{display}</span>
    </span>
  );
  return (
    <li>
      {entity.pivotPath ? (
        <Link href={entity.pivotPath} className="inline-block">
          {inner}
        </Link>
      ) : (
        inner
      )}
    </li>
  );
}

/**
 * The tenant's own runbooks that match this alert (#2310).
 *
 * The matcher behind this has fed the triage prompt since it shipped; this is
 * the first surface that shows the analyst — the person who wrote the
 * runbooks — which ones apply, with the relevance score shown rather than
 * hidden and an honest empty state when nothing matches.
 */
function ResponseRunbooksSection({ alertId }: { alertId: string }) {
  const { data, error } = useSWR(
    ['alerts', alertId, 'runbooks'] as const,
    () => alertsApi.runbooks(alertId),
    { revalidateOnFocus: false, shouldRetryOnError: false },
  );

  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Response runbooks" count={data?.chunks.length} />
      {error ? (
        <p className="text-xs text-gray-500">
          The knowledge base didn&apos;t answer, so no runbook match is shown.
        </p>
      ) : !data ? (
        <p className="text-xs text-gray-600">Matching runbooks…</p>
      ) : data.chunks.length === 0 ? (
        <p className="text-xs text-gray-500">
          No runbook, playbook or SOP in the library matches this alert.
        </p>
      ) : (
        <>
          <ol className="space-y-2.5">
            {data.chunks.map((c) => (
              <li
                key={`${c.doc_id}:${c.chunk_index}`}
                className="rounded border border-gray-800/60 bg-gray-900/40 p-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs font-medium text-gray-200 truncate" title={c.title}>
                    {c.title}
                  </p>
                  <span className="shrink-0 text-[10px] font-mono text-gray-500 uppercase">
                    {c.doc_kind}
                    {c.score != null && ` · ${c.score.toFixed(2)}`}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-gray-400 whitespace-pre-wrap line-clamp-6">
                  {c.content}
                </p>
                <div className="mt-1.5 flex items-center justify-between gap-2">
                  <span className="text-[10px] text-gray-600">
                    chunk {c.chunk_index + 1}/{c.chunk_total}
                  </span>
                  {c.source_url && (
                    <a
                      href={c.source_url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[10px] text-blue-400 hover:text-blue-300"
                    >
                      open source document
                    </a>
                  )}
                </div>
              </li>
            ))}
          </ol>
          {data.query && (
            <p className="mt-2 text-[10px] text-gray-600">
              Matched on: <span className="font-mono">{data.query}</span>
            </p>
          )}
        </>
      )}
    </section>
  );
}

function MiniTimelineSection({ events }: { events: MiniTimelineEvent[] }) {
  const [brushedId, setBrushedId] = useState<string | null>(null);
  if (events.length === 0) return null;
  return (
    <section className="px-4 py-4 border-b border-gray-800/40">
      <SectionHeader title="Recent events" count={events.length} />
      <TimelineBrush events={events} brushedId={brushedId} onBrush={setBrushedId} />
      <ol className="space-y-2.5">
        {events.map((e) => (
          <TimelineRow key={e.id} event={e} brushed={brushedId === e.id} />
        ))}
      </ol>
    </section>
  );
}

/**
 * Timeline brush (UI program Phase 1): the six events plotted as dots on a
 * real time axis, so the analyst sees the *shape* of the activity (one
 * burst vs a slow drip) before reading a single row. Hovering or focusing
 * a dot highlights its row below — each dot is a button, so the brush is
 * keyboard-reachable. Renders only when at least two events carry valid,
 * distinct-parseable timestamps; a brush over unknowable time would be a
 * drawing, not a measurement.
 */
function TimelineBrush({
  events,
  brushedId,
  onBrush,
}: {
  events: MiniTimelineEvent[];
  brushedId: string | null;
  onBrush: (id: string | null) => void;
}) {
  const parsed = events
    .map((event) => ({ event, at: new Date(event.timestamp).getTime() }))
    .filter((entry) => Number.isFinite(entry.at));
  if (parsed.length < 2) return null;
  const min = Math.min(...parsed.map((entry) => entry.at));
  const max = Math.max(...parsed.map((entry) => entry.at));
  const span = max - min || 1;
  return (
    <div
      className="relative mb-3 h-6"
      role="group"
      aria-label="Event timeline — hover or focus a point to highlight its row"
    >
      <span aria-hidden="true" className="absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-gray-700/70" />
      {parsed.map(({ event, at }) => {
        let label: string;
        try {
          label = `${event.title} — ${format(new Date(event.timestamp), 'MMM d HH:mm')}`;
        } catch {
          label = event.title;
        }
        const active = brushedId === event.id;
        return (
          <button
            key={event.id}
            type="button"
            aria-label={label}
            onMouseEnter={() => onBrush(event.id)}
            onMouseLeave={() => onBrush(null)}
            onFocus={() => onBrush(event.id)}
            onBlur={() => onBrush(null)}
            className={clsx(
              'absolute top-1/2 h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border transition-all',
              active
                ? 'scale-125 border-blue-300 bg-blue-400 shadow-glow-brand-sm'
                : 'border-gray-600 bg-gray-700 hover:border-blue-400/70 hover:bg-blue-500/50',
            )}
            style={{ left: `${((at - min) / span) * 94 + 3}%` }}
          />
        );
      })}
    </div>
  );
}

function TimelineRow({ event, brushed = false }: { event: MiniTimelineEvent; brushed?: boolean }) {
  let ts: string;
  try {
    ts = format(new Date(event.timestamp), 'MMM d HH:mm');
  } catch {
    // Defensive: if the server hands back a malformed timestamp we still
    // render the row rather than crashing the rail.
    ts = event.timestamp;
  }
  return (
    <li
      className={clsx(
        'text-xs text-gray-300 border-l-2 pl-3 transition-colors',
        brushed ? 'border-blue-400 bg-blue-500/5 rounded-r' : 'border-gray-700/60',
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-gray-500 text-[10px]" suppressHydrationWarning>
          {ts}
        </span>
        <span className="px-1.5 py-0 text-[10px] font-mono rounded border border-gray-700/60 bg-gray-800/40 text-gray-400 uppercase">
          {event.source === 'case_timeline' ? 'case' : 'audit'}
        </span>
        <span className="text-[10px] uppercase text-gray-500 tracking-wide">
          {event.type}
        </span>
      </div>
      <p className="mt-0.5 text-gray-200">{event.title}</p>
      {event.description && (
        <p className="mt-0.5 text-gray-500 line-clamp-2">{event.description}</p>
      )}
      {event.actor && (
        <p className="mt-0.5 text-[10px] text-gray-600">by {event.actor}</p>
      )}
    </li>
  );
}

function BusinessContextSection({ ctx }: { ctx: BusinessContextRail | null }) {
  // Null means no tenant rule fired on this alert (or it predates the field).
  // Render nothing rather than an empty shell — absence here is honest
  // absence, not a measurement of zero.
  if (!ctx || ctx.matchedRuleIds.length === 0) return null;
  const mutated =
    ctx.severityBefore && ctx.severityAfter && ctx.severityBefore !== ctx.severityAfter;
  return (
    <section className="px-4 py-4 border-t border-gray-800/60">
      <SectionHeader title="Business context" count={ctx.matchedRuleIds.length} />
      <div className="border border-gray-800/60 bg-gray-900/40 rounded-lg p-2.5 space-y-1.5">
        <p className="text-xs text-gray-400">
          Tenant rules applied before triage:{' '}
          <span className="font-mono text-gray-200">{ctx.matchedRuleIds.join(', ')}</span>
        </p>
        {mutated && (
          <p className="text-xs text-gray-400">
            Severity{' '}
            <span className="font-mono text-gray-300">{ctx.severityBefore}</span>
            {' → '}
            <span className="font-mono text-amber-300">{ctx.severityAfter}</span>
          </p>
        )}
        {ctx.impactStatement && (
          <p className="text-sm text-gray-200">
            {ctx.impactStatement}
            {ctx.impactCitations.length > 0 && (
              <span className="ml-1 text-[10px] font-mono text-gray-500">
                [cites: {ctx.impactCitations.join(', ')}]
              </span>
            )}
          </p>
        )}
      </div>
    </section>
  );
}

/** What each recorded status means, in the analyst's words (#2558). */
const EXPECTED_ACTIVITY_STATUS: Record<string, string> = {
  match: 'Matches a recorded duty',
  target_out_of_scope: 'The actor has a duty, but not for this target',
  action_out_of_scope: 'The actor has a duty, but not for this action',
  expired: 'The only matching duty has expired',
  actor_is_target: 'Someone else changed the identity a duty belongs to',
  no_duty: 'No recorded duty for this actor',
  not_configured: 'No expected activity is recorded for this tenant',
  missing_fields: 'The event did not carry what is needed to check',
  lookup_failed: 'Triage could not read the recorded duties',
};

const EXPECTED_ACTIVITY_FACT: Record<string, string> = {
  source_in_expected_network: 'source is inside the duty\u2019s networks',
  source_outside_expected_network: 'source is outside the duty\u2019s networks',
  anonymising_network: 'source is an anonymising network',
  risky_source_reputation: 'source has a risky reputation',
  clean_source_reputation: 'source has a clean reputation',
};

function ExpectedActivitySection({ ea }: { ea: ExpectedActivityRail | null }) {
  // Null means triage has not recorded an assessment (or the alert predates
  // the feature). A tenant with nothing configured is recorded as
  // `not_configured`; that is not worth a panel on every alert.
  if (!ea || ea.status === 'not_configured') return null;
  const lowered = ea.effect === 'lower_review_priority';
  return (
    <section className="px-4 py-4 border-t border-gray-800/60" aria-label="Expected activity">
      <SectionHeader title="Expected activity" />
      <div className="border border-gray-800/60 bg-gray-900/40 rounded-lg p-2.5 space-y-1.5">
        <p className="text-sm text-gray-200">{EXPECTED_ACTIVITY_STATUS[ea.status] ?? ea.status}</p>
        {ea.duty && (
          <p className="text-xs text-gray-400">
            Duty <span className="font-mono text-gray-300">{ea.duty.id}</span> (version {ea.duty.version})
            {ea.duty.reason && <span className="text-gray-500">: {ea.duty.reason}</span>}
          </p>
        )}
        {(ea.observed.actor || ea.observed.action || ea.observed.target) && (
          <p className="text-xs text-gray-400">
            Observed{' '}
            <span className="font-mono text-gray-300">
              {[ea.observed.actor, ea.observed.action, ea.observed.target].map((v) => v ?? '?').join(' \u00b7 ')}
            </span>
          </p>
        )}
        {ea.supporting.length > 0 && (
          <ul className="text-xs text-emerald-300/90 space-y-0.5">
            {ea.supporting.map((f) => (
              <li key={`s-${f.fact}`}>
                Supports: {EXPECTED_ACTIVITY_FACT[f.fact] ?? f.fact}{' '}
                <span className="font-mono text-gray-500">({f.source})</span>
              </li>
            ))}
          </ul>
        )}
        {ea.contradicting.length > 0 && (
          <ul className="text-xs text-amber-300/90 space-y-0.5">
            {ea.contradicting.map((f) => (
              <li key={`c-${f.fact}`}>
                Contradicts: {EXPECTED_ACTIVITY_FACT[f.fact] ?? f.fact}{' '}
                <span className="font-mono text-gray-500">({f.source})</span>
              </li>
            ))}
          </ul>
        )}
        {ea.missing.length > 0 && (
          <p className="text-xs text-gray-500">
            Not in the event: <span className="font-mono">{ea.missing.join(', ')}</span>
          </p>
        )}
        <p className="text-[11px] text-gray-500">
          {lowered
            ? 'Corroborated and not contradicted: ranked lower in the review queue (\u00d70.8). Severity and status are unchanged, and it never closes an alert.'
            : 'Context only: review priority, severity and status are unchanged.'}
        </p>
      </div>
    </section>
  );
}

function RecommendedActionsSection({ actions }: { actions: RecommendedAction[] }) {
  if (actions.length === 0) return null;
  return (
    <section className="px-4 py-4">
      <SectionHeader title="Recommended actions" count={actions.length} />
      <ul className="space-y-2">
        {actions.map((a, idx) => (
          <li
            key={`${a.action}-${idx}`}
            className="border border-gray-800/60 bg-gray-900/40 rounded-lg p-2.5"
          >
            <div className="flex items-start gap-2">
              <span
                className={clsx(
                  'text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border shrink-0 mt-0.5',
                  PRIORITY_TONE[a.priority] ?? PRIORITY_TONE.medium,
                )}
              >
                {a.priority}
              </span>
              <p className="text-sm text-gray-200 flex-1">{a.action}</p>
            </div>
            {a.rationale && (
              <p className="mt-1 text-xs text-gray-500 ml-[3.25rem]">
                {a.rationale}
              </p>
            )}
            {a.risk && (
              <p className="mt-1 text-xs text-amber-400/80 ml-[3.25rem]">
                Risk: {a.risk}
              </p>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
