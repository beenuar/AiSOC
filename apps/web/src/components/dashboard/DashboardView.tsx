'use client';

/**
 * DashboardView
 * =============
 * Main SOC dashboard with live metrics, charts, and source activity.
 *
 * WS-F3: Drag-and-drop widget reordering.
 * Each major section (DashboardWelcome, Top Metrics, Charts row, Bottom row,
 * SOC Performance) is a draggable "widget". The user can grab the ⠿ handle in
 * the widget's header and drop it anywhere in the layout. Order is persisted to
 * localStorage so it survives page refreshes.
 *
 * Author: Beenu <beenu@cyble.com>
 */

import React, { Component, Suspense, type ErrorInfo, type ReactNode, useState, useEffect, useRef, useCallback } from 'react';
import useSWR from 'swr';
import { connectorsApi, metricsApi, type DashboardMetrics } from '@/lib/api';
import { useTimeWindow } from '@/components/layout/TimeWindowProvider';
import { TIME_WINDOW_LONG_LABEL, TIME_WINDOW_SHORT_LABEL } from '@/lib/timeWindow';
import { clsx } from 'clsx';
import dynamic from 'next/dynamic';
import Link from 'next/link';
import { format } from 'date-fns';
import { LiveFeedPanel } from './LiveFeedPanel';
import { SOCMetricsDashboard } from './SOCMetricsDashboard';
import { DashboardWelcome } from './DashboardWelcome';
import { FunnelKpiBar } from './FunnelKpiBar';
import { EfficiencyReport } from './EfficiencyReport';
import { PipelineHealth } from './PipelineHealth';
import { demoFallback } from '@/lib/demoFallback';
import { EmptyState } from '@/components/ui/EmptyState';
import { ErrorState } from '@/components/ui/ErrorState';
import { NumberTicker, Sparkline, TrendStrip } from '@/components/viz';
import { useLocale } from '@/components/i18n/LocaleProvider';

const RechartsArea = dynamic(
  () => import('recharts').then((m) => {
    const { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } = m;
    function RechartsAreaInner(props: { data: { time: string; count: number }[] }) {
      return (
        <ResponsiveContainer width="100%" height={180}>
          <AreaChart data={props.data}>
            <defs>
              <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.2} />
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
            <XAxis dataKey="time" tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} axisLine={false} interval={3} />
            <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} axisLine={false} />
            <Tooltip content={<CustomTooltip />} />
            <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="url(#alertGrad)" strokeWidth={2} name="Alerts" />
          </AreaChart>
        </ResponsiveContainer>
      );
    }
    return RechartsAreaInner;
  }),
  { ssr: false, loading: () => <div className="h-[180px] bg-gray-800/30 animate-pulse rounded" /> },
);

const RechartsPie = dynamic(
  () => import('recharts').then((m) => {
    const { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } = m;
    function RechartsPieInner(props: { data: { name: string; value: number; color: string }[] }) {
      return (
        <ResponsiveContainer width="100%" height={140}>
          <PieChart>
            <Pie data={props.data} cx="50%" cy="50%" innerRadius={40} outerRadius={65} dataKey="value" strokeWidth={0}>
              {props.data.map((entry, i) => (
                <Cell key={i} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip formatter={(value, name) => [value, name]} contentStyle={{ background: '#111827', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }} />
          </PieChart>
        </ResponsiveContainer>
      );
    }
    return RechartsPieInner;
  }),
  { ssr: false, loading: () => <div className="h-[140px] bg-gray-800/30 animate-pulse rounded" /> },
);

const RechartsBar = dynamic(
  () => import('recharts').then((m) => {
    const { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } = m;
    function RechartsBarInner(props: { data: { tactic: string; count: number }[] }) {
      return (
        <ResponsiveContainer width="100%" height={180}>
          <BarChart data={props.data} layout="vertical">
            <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" horizontal={false} />
            <XAxis type="number" tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} axisLine={false} />
            <YAxis type="category" dataKey="tactic" tick={{ fill: '#9ca3af', fontSize: 10 }} tickLine={false} axisLine={false} width={100} />
            <Tooltip content={<CustomTooltip />} />
            <Bar dataKey="count" fill="#8b5cf6" radius={[0, 4, 4, 0]} name="Alerts" />
          </BarChart>
        </ResponsiveContainer>
      );
    }
    return RechartsBarInner;
  }),
  { ssr: false, loading: () => <div className="h-[180px] bg-gray-800/30 animate-pulse rounded" /> },
);

class DashboardErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean }> {
  state = { hasError: false };
  static getDerivedStateFromError() { return { hasError: true }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error('[DashboardView] render error:', error, info); }
  render() {
    if (this.state.hasError) {
      return (
        <div className="p-6 text-center text-gray-400">
          <p className="text-sm">Dashboard encountered an error. Please refresh.</p>
          <button onClick={() => this.setState({ hasError: false })} className="mt-2 text-xs text-blue-400 underline">Retry</button>
        </div>
      );
    }
    return this.props.children;
  }
}

// ─── Mock Data ────────────────────────────────────────────────────────────────

const MOCK_METRICS: DashboardMetrics = {
  alerts: {
    total: 1247,
    new: 89,
    critical: 12,
    high: 43,
    medium: 156,
    low: 289,
    resolvedToday: 67,
    // Hours, matching the API field. This read `42`, which looked like a
    // plausible number of minutes next to the tile's old `m` suffix.
    mttr: 4.2,
    mttr_sample_count: 34,
  },
  cases: {
    open: 23,
    inProgress: 15,
    resolvedThisWeek: 34,
  },
  sources: [
    { name: 'CrowdStrike EDR', count: 412, status: 'active' },
    { name: 'Microsoft Sentinel', count: 287, status: 'active' },
    { name: 'AWS CloudTrail', count: 198, status: 'active' },
    { name: 'Okta Identity', count: 163, status: 'active' },
    { name: 'Google Workspace', count: 107, status: 'active' },
    { name: 'GitHub Audit', count: 84, status: 'active' },
  ],
  topMitre: [
    { tactic: 'Execution', count: 89 },
    { tactic: 'Defense Evasion', count: 67 },
    { tactic: 'Command & Control', count: 54 },
    { tactic: 'Credential Access', count: 43 },
    { tactic: 'Lateral Movement', count: 38 },
    { tactic: 'Exfiltration', count: 21 },
  ],
  // Deterministic timestamps — no Date.now()/Math.random() to avoid SSR hydration mismatches.
  alertsTrend: Array.from({ length: 24 }, (_, i) => ({
    timestamp: new Date(new Date('2026-05-06T12:00:00Z').getTime() - (23 - i) * 3600000).toISOString(),
    count: ((i * 37 + 13) % 80) + 20,
    severity: 'all',
  })),
  threatsBySource: [
    { source: 'CrowdStrike EDR', count: 412 },
    { source: 'Microsoft Sentinel', count: 287 },
    { source: 'AWS CloudTrail', count: 198 },
    { source: 'Okta Identity', count: 163 },
    { source: 'Google Workspace', count: 107 },
    { source: 'GitHub Audit', count: 84 },
  ],
};

// ─── Metric Card ──────────────────────────────────────────────────────────────

interface MetricCardProps {
  label: string;
  value: string | number;
  sub?: string;
  color?: 'red' | 'orange' | 'yellow' | 'green' | 'blue' | 'purple' | 'gray';
  trend?: { value: number; label: string };
  /**
   * When set the whole card becomes a link. Every count on this dashboard is
   * an aggregate of rows the analyst can open; a number that cannot be
   * clicked to its own result set makes the analyst re-derive the query by
   * hand — and the tiles and the queue then measure different things.
   */
  href?: string;
  /**
   * Bento hero treatment (UI program Phase 1): larger numeral, Command-glow
   * beam sweep across the top edge, glow border. Exactly one tile per grid.
   */
  hero?: boolean;
  /**
   * Real series for the tile's area sparkline — only passed where the API
   * actually returns one (the alerts trend). No series, no sparkline;
   * nothing on this dashboard draws a shape the backend didn't measure.
   */
  sparkline?: number[];
}

const COLOR_MAP = {
  red: 'text-red-400',
  orange: 'text-orange-400',
  yellow: 'text-yellow-400',
  green: 'text-green-400',
  blue: 'text-blue-400',
  purple: 'text-purple-400',
  gray: 'text-gray-400',
};

/**
 * Command-glow hover accent per tile color. Static class strings on
 * purpose — Tailwind only ships classes it can see at build time.
 */
const GLOW_MAP: Record<NonNullable<MetricCardProps['color']>, string> = {
  red: 'hover:shadow-glow-critical-sm',
  orange: 'hover:shadow-glow-high-sm',
  yellow: 'hover:shadow-glow-medium-sm',
  green: 'hover:shadow-glow-info-sm',
  blue: 'hover:shadow-glow-brand-sm',
  purple: 'hover:shadow-glow-brand-sm',
  gray: '',
};

export function MetricCard({ label, value, sub, color = 'blue', trend, href, hero, sparkline }: MetricCardProps) {
  const cardClass = clsx(
    'relative overflow-hidden bg-gray-900/60 border border-gray-800/60 rounded-xl p-5',
    'transition-shadow duration-200',
    GLOW_MAP[color],
    hero && 'border-blue-500/25 shadow-glow-brand-sm flex flex-col justify-between',
  );
  const numeric = typeof value === 'number' && Number.isFinite(value);
  const inner = (
    <>
      {/* Hero beam sweep — decorative sliver crossing the top edge. CSS
          keyframe (reduced-motion kills it); aria-hidden because it carries
          no information the numeral doesn't. */}
      {hero && (
        <span aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-0 h-px overflow-visible">
          <span className="animate-beam-sweep absolute top-0 h-px w-1/4 bg-gradient-to-r from-transparent via-blue-400/80 to-transparent" />
        </span>
      )}
      <div>
        <p className="text-xs text-gray-500 font-medium uppercase tracking-wider mb-2">{label}</p>
        <p className={clsx('font-bold', COLOR_MAP[color], hero ? 'text-5xl' : 'text-3xl')}>
          {numeric ? <NumberTicker value={value} /> : value}
        </p>
        {sub && <p className="text-xs text-gray-500 mt-1">{sub}</p>}
      </div>
      {sparkline && sparkline.length >= 2 && (
        <div className={clsx('mt-3', COLOR_MAP[color])}>
          <Sparkline
            points={sparkline}
            fill
            width={hero ? 320 : 120}
            height={hero ? 56 : 28}
            className="w-full"
            ariaLabel={`${label} trend over the selected window`}
          />
        </div>
      )}
      {trend && (
        <div className={clsx(
          'flex items-center gap-1 mt-3 text-xs',
          trend.value >= 0 ? 'text-red-400' : 'text-green-400'
        )}>
          <span>{trend.value >= 0 ? '+' : '-'}{Math.abs(trend.value)}%</span>
          <span className="text-gray-600">{trend.label}</span>
        </div>
      )}
    </>
  );
  if (href) {
    return (
      <Link href={href} className={clsx(cardClass, 'block hover:border-gray-500/70 transition-colors')}>
        {inner}
      </Link>
    );
  }
  return <div className={cardClass}>{inner}</div>;
}

// ─── Honest data-absent panel ─────────────────────────────────────────────────

/**
 * What a panel shows when it has no numbers to show.
 *
 * Two distinct situations, deliberately rendered differently, because
 * conflating them is how "the estate is quiet" and "the API is down" became
 * indistinguishable on this dashboard:
 *
 *   - `error` set   → the request failed. Say so, name the failure, offer a
 *                     retry that actually re-issues the request.
 *   - `error` unset → the request succeeded and the tenant genuinely has no
 *                     data for this panel. Say *that*, and point at the thing
 *                     that would produce some.
 */
/**
 * Three states, not two.
 *
 * This had an error branch and an empty branch, and the error branch runs
 * first — which reads as complete right up until you notice that the empty
 * branch is also what renders *before* the request lands. On first paint,
 * with no data and no error yet, `/dashboard` asserted "No alerts in the last
 * 24 hours": a measured claim about a window nothing had looked at, made
 * milliseconds before the failing request came back.
 *
 * `pending` is the missing third state. It covers the request still being in
 * flight and the request having answered without the figures this panel needs
 * — both are "not measured", and neither is a report of zero.
 */
function PanelUnavailable({
  error,
  pending,
  onRetry,
  emptyTitle,
  emptyDescription,
  action,
}: {
  error?: unknown;
  /** The answer is not in. Never claim a measurement. */
  pending?: boolean;
  onRetry?: () => void;
  emptyTitle: string;
  emptyDescription: string;
  action?: ReactNode;
}) {
  const { t } = useLocale();
  if (error) {
    return (
      <ErrorState
        title={t('dashboard.panelFailed')}
        description={t('dashboard.panelFailedHint')}
        error={error}
        onRetry={onRetry}
        className="px-4 py-6"
      />
    );
  }
  if (pending) {
    return (
      <EmptyState
        title={t('dashboard.panelPending')}
        description={t('dashboard.panelPendingHint')}
        className="px-4 py-6"
      />
    );
  }
  return (
    <EmptyState
      title={emptyTitle}
      description={emptyDescription}
      action={action}
      className="px-4 py-6"
    />
  );
}

// ─── Chart tooltip ────────────────────────────────────────────────────────────

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-xs">
      <p className="text-gray-400 mb-1">{label}</p>
      {payload.map((p: any, i: number) => (
        <p key={i} style={{ color: p.color }} className="font-medium">
          {p.name}: {p.value}
        </p>
      ))}
    </div>
  );
}

// ─── Drag-and-Drop Widget Layout (WS-F3) ──────────────────────────────────────

const WIDGET_ORDER_KEY = 'aisoc:dashboard:widget-order';

type WidgetId =
  | 'welcome'
  | 'funnel-kpis'
  | 'efficiency-and-pipeline'
  | 'top-metrics'
  | 'charts-row'
  | 'bottom-row'
  | 'soc-performance';

const DEFAULT_WIDGET_ORDER: WidgetId[] = [
  'welcome',
  'funnel-kpis',
  'efficiency-and-pipeline',
  'top-metrics',
  'charts-row',
  'bottom-row',
  'soc-performance',
];

function loadWidgetOrder(): WidgetId[] {
  if (typeof window === 'undefined') return DEFAULT_WIDGET_ORDER;
  try {
    const raw = localStorage.getItem(WIDGET_ORDER_KEY);
    if (!raw) return DEFAULT_WIDGET_ORDER;
    const parsed = JSON.parse(raw) as WidgetId[];
    // Guard against stale storage with missing or extra IDs
    if (
      Array.isArray(parsed) &&
      parsed.length === DEFAULT_WIDGET_ORDER.length &&
      DEFAULT_WIDGET_ORDER.every((id) => parsed.includes(id))
    ) {
      return parsed;
    }
  } catch {}
  return DEFAULT_WIDGET_ORDER;
}

/** Drag state kept in a ref so re-renders stay minimal during the drag gesture. */
interface DragState {
  dragId: WidgetId | null;
  overId: WidgetId | null;
}

interface DraggableWidgetProps {
  id: WidgetId;
  dragState: DragState;
  onDragStart: (id: WidgetId) => void;
  onDragOver: (id: WidgetId) => void;
  onDrop: (id: WidgetId) => void;
  onDragEnd: () => void;
  children: ReactNode;
}

/**
 * Thin drag-and-drop shell around each dashboard section.
 * The ⠿ handle (aria-label "Drag to reorder") is the only interactive target;
 * clicking anywhere else in the widget works normally.
 */
function DraggableWidget({ id, dragState, onDragStart, onDragOver, onDrop, onDragEnd, children }: DraggableWidgetProps) {
  const widgetRef = useRef<HTMLDivElement>(null);
  const isDragging = dragState.dragId === id;
  const isOver = dragState.overId === id && dragState.dragId !== id;

  return (
    <div
      ref={widgetRef}
      onDragOver={(e) => {
        if (!dragState.dragId) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        onDragOver(id);
      }}
      onDrop={(e) => {
        if (!dragState.dragId) return;
        e.preventDefault();
        onDrop(id);
      }}
      className={clsx(
        'relative group transition-opacity',
        isDragging && 'opacity-40',
        isOver && 'ring-2 ring-blue-500/60 ring-offset-2 ring-offset-gray-950 rounded-xl',
      )}
      aria-label={`Dashboard widget: ${id}`}
    >
      {/* Drag handle — visible on hover */}
      <button
        type="button"
        draggable
        aria-label="Drag to reorder"
        title="Drag to reorder"
        className={clsx(
          'absolute top-2 right-2 z-10 cursor-grab active:cursor-grabbing',
          'px-1.5 py-0.5 rounded text-gray-600 hover:text-gray-400',
          'opacity-0 group-hover:opacity-100 transition-opacity',
          'select-none text-base leading-none',
        )}
        onDragStart={(e) => {
          e.dataTransfer.effectAllowed = 'move';
          e.dataTransfer.setData('application/x-aisoc-dashboard-widget', id);
          if (widgetRef.current) {
            const bounds = widgetRef.current.getBoundingClientRect();
            e.dataTransfer.setDragImage(widgetRef.current, e.clientX - bounds.left, e.clientY - bounds.top);
          }
          onDragStart(id);
        }}
        onDragEnd={onDragEnd}
        tabIndex={-1}
      >
        ⠿
      </button>
      {children}
    </div>
  );
}

/** Persist + manage the ordered list of widget IDs. */
function useDashboardLayout() {
  const [order, setOrder] = useState<WidgetId[]>(DEFAULT_WIDGET_ORDER);
  const dragState = useRef<DragState>({ dragId: null, overId: null });
  // Trigger a render when drag state changes so highlights update
  const [, forceRender] = useState(0);

  // Hydrate from localStorage on mount (client-only)
  useEffect(() => { setOrder(loadWidgetOrder()); }, []);

  const handleDragStart = useCallback((id: WidgetId) => {
    dragState.current = { dragId: id, overId: null };
    forceRender((n) => n + 1);
  }, []);

  const handleDragOver = useCallback((id: WidgetId) => {
    if (dragState.current.overId !== id) {
      dragState.current = { ...dragState.current, overId: id };
      forceRender((n) => n + 1);
    }
  }, []);

  const handleDragEnd = useCallback(() => {
    dragState.current = { dragId: null, overId: null };
    forceRender((n) => n + 1);
  }, []);

  const handleDrop = useCallback((targetId: WidgetId) => {
    const { dragId } = dragState.current;
    handleDragEnd();

    if (!dragId || dragId === targetId) return;

    setOrder((prev) => {
      const next = [...prev];
      const from = next.indexOf(dragId);
      const to = next.indexOf(targetId);
      if (from === -1 || to === -1) return prev;
      next.splice(from, 1);
      next.splice(to, 0, dragId);
      try { localStorage.setItem(WIDGET_ORDER_KEY, JSON.stringify(next)); } catch {}
      return next;
    });
  }, [handleDragEnd]);

  return { order, dragState: dragState.current, handleDragStart, handleDragOver, handleDrop, handleDragEnd };
}

/**
 * How many of a tenant's sources are actually connected.
 *
 * This counted `status === 'active'` alone. `active` is a connector *health*
 * value the poller writes, and the two cases it gets wrong both show up as a
 * tile reading 0 above a panel listing real sources: a webhook or batch-ingest
 * source has no poller and so no health, and a connector whose last poll
 * errored can still be receiving events.
 *
 * Delivering counts, healthy counts, and a dead integration that has sent
 * nothing does not — otherwise the tile silently becomes a count of
 * configured integrations, which answers a different question.
 */
export function countConnectedSources(
  sources: DashboardMetrics['sources'],
): number {
  return sources.filter((s) => s.status === 'active' || s.count > 0).length;
}

/**
 * Name the sources the count above counted.
 *
 * `sources` is "what produced alerts in this window", not "what the tenant
 * configured" — a tenant with no connectors at all can still have five, via
 * the ingest webhook. So the caption lists the real names rather than a
 * fixed taxonomy that happened to have five entries too.
 */
export function describeConnectedSources(
  sources: DashboardMetrics['sources'],
  words: { none: string; more: (count: number) => string } = {
    none: 'no source has produced an alert yet',
    more: (count) => `+${count} more`,
  },
): string {
  const named = sources
    .filter((s) => s.status === 'active' || s.count > 0)
    .map((s) => s.name)
    .filter(Boolean);
  if (named.length === 0) return words.none;
  if (named.length <= 3) return named.join(', ');
  return `${named.slice(0, 3).join(', ')} ${words.more(named.length - 3)}`;
}

// ─── Main Dashboard ───────────────────────────────────────────────────────────

export function DashboardView() {
  const { t } = useLocale();
  // The global selector in the header. Every fetch below binds to it, so
  // changing the window actually changes what is shown -- it used to drive
  // nothing at all.
  const { window: timeWindow } = useTimeWindow();

  const {
    data: rawMetrics,
    error: metricsError,
    isLoading: metricsLoading,
    mutate: mutateMetrics,
  } = useSWR(
    // The window is part of the key, which is the whole fix: it was the
    // constant string 'dashboard-metrics', so SWR served one cache entry for
    // every window and the selector could not have refetched even if it had
    // asked. A key that does not name its inputs is a cache that cannot
    // distinguish them.
    ['dashboard-metrics', timeWindow],
    () => metricsApi.getDashboard(timeWindow),
    {
      fallbackData: demoFallback(MOCK_METRICS),
      refreshInterval: 60000,
      revalidateOnMount: true,
      revalidateOnFocus: false,
      shouldRetryOnError: true,
      errorRetryCount: 3,
      errorRetryInterval: 4000,
    }
  );

  const retryMetrics = useCallback(() => {
    void mutateMetrics();
  }, [mutateMetrics]);

  // The connector inventory, from the same endpoint the /connectors page
  // lists. The "Total Connectors" tile used to be countConnectedSources —
  // sources that produced an alert inside the metrics window — so it read
  // one number next to a connectors page showing another, and both were
  // correct for different questions. Configured inventory is what a tile
  // labelled "Total Connectors" promises.
  const { data: connectorInventory } = useSWR(
    'dashboard-connector-inventory',
    () => connectorsApi.list(),
    { refreshInterval: 120000, revalidateOnFocus: false },
  );

  const metricsErrorMessage =
    metricsError instanceof Error
      ? metricsError.message
      : metricsError
        ? String(metricsError)
        : null;

  // `MOCK_METRICS` reaches this component through exactly one door: the
  // `demoFallback` above, which returns `undefined` outside the hosted demo.
  //
  // It used to reach it through a second door as well — a per-section merge
  // that substituted the mock whenever the API omitted a section, plus a
  // blanket `: MOCK_METRICS` when the call failed. That published a fabricated
  // connector inventory ("CrowdStrike EDR · 412 events"), a fabricated MITRE
  // tactic ranking, and a fabricated 24h volume curve as tenant state on any
  // self-hosted install whose API was reachable but whose lake was empty.
  // Sections the API does not populate now render an honest empty state.
  const apiData = rawMetrics as Partial<DashboardMetrics> | undefined;
  const metrics: DashboardMetrics | null =
    apiData && typeof apiData.alerts?.total === 'number'
      ? {
          alerts: apiData.alerts,
          cases: apiData.cases ?? { open: 0, inProgress: 0, resolvedThisWeek: 0 },
          sources: apiData.sources ?? [],
          topMitre: apiData.topMitre ?? [],
          alertsTrend: apiData.alertsTrend ?? [],
          threatsBySource: apiData.threatsBySource ?? [],
        }
      : null;

  /**
   * Whether these panels have anything measured to report.
   *
   * Both halves matter. `metricsLoading` is the request still being in flight,
   * which is the first-paint case. `!metrics` also covers the request having
   * answered with a payload that carries no alert totals — equally unmeasured,
   * and equally not a zero. A panel reached through either branch must not
   * describe a result.
   */
  const metricsPending = metricsLoading || (!metrics && !metricsError);

  const sources = metrics?.sources ?? [];
  const topMitre = metrics?.topMitre ?? [];
  const activeSourceCount = countConnectedSources(sources);

  const periodLabel = TIME_WINDOW_SHORT_LABEL[timeWindow] ?? '';
  const trendTimeFmt =
    (timeWindow) === '7d' || (timeWindow) === '30d'
      ? 'MMM d'
      : 'HH:mm';
  // The API returns one row per timestamp and severity, but both charts
  // show the total per bucket. Group by timestamp before formatting labels.
  const trendByBucket = new Map<string, number>();
  for (const { timestamp, count } of metrics?.alertsTrend ?? []) {
    trendByBucket.set(timestamp, (trendByBucket.get(timestamp) ?? 0) + count);
  }
  const trendData = Array.from(trendByBucket, ([timestamp, count]) => ({
    time: format(new Date(timestamp), trendTimeFmt),
    count,
  }));

  const SEVERITY_CHART_DATA = metrics
    ? [
        { name: t('severity.critical'), value: metrics.alerts.critical, color: '#ef4444' },
        { name: t('severity.high'), value: metrics.alerts.high, color: '#f97316' },
        { name: t('severity.medium'), value: metrics.alerts.medium, color: '#eab308' },
        { name: t('severity.low'), value: metrics.alerts.low, color: '#3b82f6' },
        { name: t('severity.info'), value: metrics.alerts.info ?? 0, color: '#64748b' },
      ]
    : [];

  // WS-F3: drag-and-drop widget reordering
  const { order, dragState, handleDragStart, handleDragOver, handleDrop, handleDragEnd } = useDashboardLayout();

  /** Map each widget ID to its rendered section. */
  const widgetContent: Record<WidgetId, ReactNode> = {
    welcome: <Suspense fallback={null}><DashboardWelcome /></Suspense>,

    // PR-3 / W1: Six-tile funnel KPI strip (events → correlations → alerts +
    // signal/noise, MTTD, analyst queue) backed by /api/v1/metrics/funnel.
    'funnel-kpis': <FunnelKpiBar period={timeWindow} />,

    // PR-3 / W1+W9: Efficiency ratios (correlation efficiency, alert yield,
    // MITRE coverage) alongside per-stage pipeline health.
    'efficiency-and-pipeline': (
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <EfficiencyReport period={timeWindow} />
        <PipelineHealth />
      </div>
    ),

    'top-metrics': (
      <div>
        {/* Section header */}
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-xl font-semibold text-gray-100">{t('dashboard.title')}</h2>
            <p className="text-sm text-gray-500 mt-0.5">
              {t('dashboard.subtitle', { count: metrics ? activeSourceCount : '—' })}
            </p>
          </div>
        </div>
        {metrics ? (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 xl:grid-cols-6">
            {/* Bento layout (UI program Phase 1): the hero tile holds the
                queue-defining number at 2×2 with the real alert-volume
                sparkline (the same series the volume chart plots); the four
                summary tiles rail alongside; the severity strip closes the
                grid at full remaining width. */}
            {/* No `trend` props here. The three that used to sit on these cards
                were literals (+12% / -3% / -8%), not deltas the API returns —
                /metrics/dashboard has no period-over-period comparison. The
                funnel strip above does publish real deltas. */}
            <div className="col-span-2 row-span-2">
              <MetricCard
                label={t('dashboard.activeAlerts')}
                value={metrics.alerts.active ?? metrics.alerts.total}
                sub={t('dashboard.activeAlertsSub', { count: metrics.alerts.total, period: periodLabel })}
                color="blue"
                href="/alerts?unresolved_only=true"
                hero
                sparkline={trendData.map((d) => d.count)}
              />
            </div>
            <MetricCard
              label={t('dashboard.criticalActive')}
              value={metrics.alerts.criticalActive ?? metrics.alerts.critical}
              sub={t('dashboard.resolvedSub', { count: metrics.alerts.resolved ?? 0 })}
              color={metrics.alerts.criticalActive ? 'red' : 'gray'}
              href="/alerts?unresolved_only=true&severity=critical"
            />
            <MetricCard
              label={t('dashboard.openCases')}
              value={metrics.cases.open}
              sub={t('dashboard.openCasesSub', {
                inProgress: metrics.cases.inProgress,
                opened: metrics.cases.openedThisWeek ?? 0,
                closed: metrics.cases.closedThisWeek ?? 0,
              })}
              color="orange"
              href="/cases"
            />
            {/* `mttr` is hours and this rendered it with an `m` suffix, so a
                1.5-hour MTTR would have read "1.5m". It only ever showed
                "0m" because the figure was averaged over a column nothing
                writes during case work — and 0 with no closures is not a
                measurement, so the tile now says so. */}
            <MetricCard
              label={t('dashboard.mttr')}
              value={
                metrics.alerts.mttr_sample_count === 0
                  ? '—'
                  : `${metrics.alerts.mttr.toFixed(1)}h`
              }
              sub={
                metrics.alerts.mttr_sample_count === 0
                  ? t('dashboard.mttrNotMeasured')
                  : t('dashboard.mttrSub')
              }
              color="green"
            />
            <MetricCard
              label={t('dashboard.totalConnectors')}
              value={connectorInventory?.total ?? demoFallback(sources.length) ?? '—'}
              // The caption used to be the literal "EDR, SIEM, Cloud, IAM,
              // SaaS" beside a live count, so the card read "5 — EDR, SIEM,
              // Cloud, IAM, SaaS" on a tenant whose five sources were
              // CloudTrail, CrowdStrike, Kubernetes Audit, Okta and an NDR,
              // with zero connectors configured. A dynamic number paired
              // with a fixed caption describes a different set from the one
              // it counted.
              sub={describeConnectedSources(sources, {
                none: t('dashboard.noSourceYet'),
                more: (count) => t('dashboard.moreSources', { count }),
              })}
              color="purple"
              href="/connectors"
            />
            {/* Severity trend strip — the same aggregate the pie below
                plots, in scannable one-line form. Real counts only; an
                all-zero window says so in words (TrendStrip's contract). */}
            <div className="col-span-2 sm:col-span-4 rounded-xl border border-gray-800/60 bg-gray-900/60 p-4">
              <p className="mb-2 text-xs font-medium uppercase tracking-wider text-gray-500">
                {t('dashboard.severityDistribution', { period: periodLabel })}
              </p>
              <TrendStrip
                ariaLabel="Alert severity distribution"
                emptyMessage={t('dashboard.noAlertsInPeriod', { period: periodLabel })}
                segments={[
                  { key: 'critical', label: t('severity.critical'), value: metrics.alerts.critical, colorClass: 'bg-severity-critical' },
                  { key: 'high', label: t('severity.high'), value: metrics.alerts.high, colorClass: 'bg-severity-high' },
                  { key: 'medium', label: t('severity.medium'), value: metrics.alerts.medium, colorClass: 'bg-severity-medium' },
                  { key: 'low', label: t('severity.low'), value: metrics.alerts.low, colorClass: 'bg-severity-low' },
                  { key: 'info', label: t('severity.info'), value: metrics.alerts.info ?? 0, colorClass: 'bg-gray-500' },
                ]}
              />
            </div>
          </div>
        ) : (
          <PanelUnavailable
            error={metricsError}
            pending={metricsPending}
            onRetry={retryMetrics}
            emptyTitle={t('dashboard.noMetrics')}
            emptyDescription={t('dashboard.noMetricsHint')}
          />
        )}
      </div>
    ),

    'charts-row': (
      <div className="grid grid-cols-3 gap-4">
        <div className="col-span-2 bg-gray-900/60 border border-gray-800/60 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-medium text-gray-300">{t('dashboard.alertVolume', { period: periodLabel })}</h3>
            <span className="text-xs text-gray-500">{t('dashboard.lastPeriod', { period: periodLabel })}</span>
          </div>
          {trendData.length > 0 ? (
            <RechartsArea data={trendData} />
          ) : (
            <PanelUnavailable
              error={metricsError}
              pending={metricsPending}
              onRetry={retryMetrics}
              emptyTitle={t('dashboard.noAlertsInPeriod', {
                period: TIME_WINDOW_LONG_LABEL[timeWindow].replace(/^Last /, ''),
              })}
              emptyDescription={t('dashboard.volumeHint')}
            />
          )}
        </div>
        <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-5">
          <h3 className="text-sm font-medium text-gray-300 mb-4">{t('dashboard.severityBreakdown')}</h3>
          {metrics ? (
            <>
              <RechartsPie data={SEVERITY_CHART_DATA} />
              <div className="space-y-1.5 mt-2">
                {SEVERITY_CHART_DATA.map((d) => (
                  <div key={d.name} className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-full" style={{ background: d.color }} />
                      <span className="text-gray-400">{d.name}</span>
                    </div>
                    <span className="text-gray-300 font-medium">{d.value}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <PanelUnavailable
              error={metricsError}
              pending={metricsPending}
              onRetry={retryMetrics}
              emptyTitle={t('dashboard.noSeverity')}
              emptyDescription={t('dashboard.noSeverityHint')}
            />
          )}
        </div>
      </div>
    ),

    'bottom-row': (
      <div className="grid grid-cols-3 gap-4">
        <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-5">
          <h3 className="text-sm font-medium text-gray-300 mb-4">{t('dashboard.topTactics')}</h3>
          {topMitre.length > 0 ? (
            <RechartsBar data={topMitre} />
          ) : (
            <PanelUnavailable
              error={metricsError}
              pending={metricsPending}
              onRetry={retryMetrics}
              // This panel ranks *tactics*, and said "technique" — the unit
              // the SOC Performance coverage row measures. Two panels using
              // each other's vocabulary is why they read as contradicting.
              //
              // The old description also promised tactics would appear "once
              // detections start firing", which is not true: the detection
              // engine writes `mitre_techniques` and never `mitre_tactics`,
              // so a tenant whose rules fire all day still sees this empty.
              emptyTitle={t('dashboard.noTactics')}
              emptyDescription={t('dashboard.noTacticsHint')}
            />
          )}
        </div>
        <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-5">
          <h3 className="text-sm font-medium text-gray-300 mb-4">{t('dashboard.connectedSources')}</h3>
          {sources.length === 0 ? (
            <PanelUnavailable
              error={metricsError}
              pending={metricsPending}
              onRetry={retryMetrics}
              emptyTitle={t('dashboard.noSources')}
              emptyDescription={t('dashboard.noSourcesHint')}
              action={
                <Link
                  href="/connectors"
                  className="text-xs text-blue-400 underline underline-offset-2 hover:text-blue-300"
                >
                  {t('dashboard.goToConnectors')}
                </Link>
              }
            />
          ) : (
          <div className="space-y-3">
            {sources.map((src) => {
              const maxCount = Math.max(...sources.map(s => s.count), 1);
              const pct = Math.round((src.count / maxCount) * 100);
              return (
                <div key={src.name}>
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-2">
                      <span className={clsx(
                        'w-1.5 h-1.5 rounded-full',
                        src.status === 'active' ? 'bg-green-500' : 'bg-gray-500'
                      )} />
                      <span className="text-xs text-gray-300">{src.name}</span>
                    </div>
                    <span className="text-xs text-gray-500">{src.count}</span>
                  </div>
                  <div className="h-1 bg-gray-800 rounded-full">
                    <div className="h-1 bg-blue-500/60 rounded-full" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
          )}
        </div>
        <LiveFeedPanel />
      </div>
    ),

    'soc-performance': (
      <div className="pt-2">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h2 className="text-base font-semibold text-gray-100">{t('dashboard.socPerformance')}</h2>
            <p className="text-xs text-gray-500 mt-0.5">{t('dashboard.socPerformanceHint')}</p>
          </div>
        </div>
        <SOCMetricsDashboard period={timeWindow} />
      </div>
    ),
  };

  return (
    <DashboardErrorBoundary>
      <div className="space-y-5">
        {metricsErrorMessage && (
          <div className="rounded-xl border border-red-900/60 bg-red-950/40 px-4 py-3 text-sm text-red-200">
            <p className="font-semibold">{t('dashboard.metricsUnavailable')}</p>
            <p className="mt-1 text-xs text-red-300/80">
              {metricsErrorMessage}
            </p>
            <p className="mt-1 text-xs text-red-300/60">{t('dashboard.metricsUnavailableHint')}</p>
          </div>
        )}
        {order.map((id) => (
          <DraggableWidget
            key={id}
            id={id}
            dragState={dragState}
            onDragStart={handleDragStart}
            onDragOver={handleDragOver}
            onDrop={handleDrop}
            onDragEnd={handleDragEnd}
          >
            {widgetContent[id]}
          </DraggableWidget>
        ))}
      </div>
    </DashboardErrorBoundary>
  );
}
