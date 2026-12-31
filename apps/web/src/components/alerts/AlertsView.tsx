'use client';

import { useState, useCallback, useContext, useEffect, useMemo, useRef, type KeyboardEvent } from 'react';
import useSWR, { useSWRConfig } from 'swr';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
// Read the router as an *optional* context rather than useRouter(): the
// jsdom suites mount this view under NavigationTestProvider, which supplies
// the search-params context but no app router, and useRouter() throws an
// invariant there. Same shared-runtime module family the test provider
// itself imports; absent a router we fall back to a full navigation, which
// is what a real browser does anyway.
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { motion } from 'framer-motion';
import { useVirtualizer } from '@tanstack/react-virtual';
import { BulkTriageBar, type BulkPendingState } from './BulkTriageBar';
import { alertsApi, apiErrorDetail, ApiError, queueApi, type Alert, type AlertFacets, type AlertFilters, type ConfidenceLabel } from '@/lib/api';
import { clsx } from 'clsx';
import { formatDistanceToNow } from 'date-fns';
import { rowEnter, severityPulse, useConsoleVariants } from '@/lib/motion';
import { MotionList, useListEntranceSettled } from '@/components/motion/Motion';
import { ALERTS_VIEW_MODE_EVENT } from '@/components/layout/CommandPalette';
import { EntityRiskQueue } from './EntityRiskQueue';
import { EntityAlertFilter } from './EntityAlertFilter';
import { InvestigationRail } from './InvestigationRail';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';
import { ErrorState } from '@/components/ui/ErrorState';
import { SavedViewsBar } from '@/components/saved-views/SavedViewsBar';
import { useLocale } from '@/components/i18n/LocaleProvider';
import { QuickCreateModal } from '@/components/shared/QuickCreateModal';
import toast from 'react-hot-toast';
import { demoFallback } from '@/lib/demoFallback';
import { mergeAlertFiltersFromUrl, readAlertDrilldown } from '@/lib/alertDrilldown';

// Wave 1 of the AiSOC v6 capability roadmap. The "entities" tab renders the
// rolled-up Risk-Based Alerting queue — alerts contribute time-decayed risk
// points to the entities they touch, and the queue surfaces those entities
// (not the raw alerts) to the analyst. The "alerts" tab keeps the legacy
// alert-centric grid for tenants that prefer it or have RBA disabled.
//
// v1.5 W6 — The alerts tab is now a two-pane layout: the dense grid on the
// left, an Investigation Rail on the right. Selecting a row populates the
// rail with the deterministic narrative + related entities + recent events +
// recommended actions envelope from `GET /alerts/{id}`. The legacy
// `ExplainDrawer` is no longer mounted from this view directly; it has been
// demoted to a "Deep Explain" button inside the rail itself, so analysts
// only burn an LLM call when they explicitly ask for it.
type ViewMode = 'entities' | 'alerts';

// ─── Config ───────────────────────────────────────────────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', dot: 'bg-red-500', text: 'text-red-400', bg: 'bg-red-500/10 border-red-500/20' },
  high: { label: 'High', dot: 'bg-orange-500', text: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20' },
  medium: { label: 'Medium', dot: 'bg-yellow-500', text: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20' },
  low: { label: 'Low', dot: 'bg-blue-500', text: 'text-blue-400', bg: 'bg-blue-500/10 border-blue-500/20' },
  info: { label: 'Info', dot: 'bg-gray-500', text: 'text-gray-400', bg: 'bg-gray-500/10 border-gray-500/20' },
};

const STATUS_CONFIG = {
  new: { label: 'New', color: 'text-purple-400 bg-purple-500/10 border-purple-500/20' },
  triaged: { label: 'Triaged', color: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20' },
  investigating: { label: 'Investigating', color: 'text-blue-400 bg-blue-500/10 border-blue-500/20' },
  resolved: { label: 'Resolved', color: 'text-green-400 bg-green-500/10 border-green-500/20' },
  false_positive: { label: 'False Positive', color: 'text-gray-400 bg-gray-500/10 border-gray-500/20' },
};

// ─── Mock Data ────────────────────────────────────────────────────────────────

// Deterministic mock data — no Date.now() or Math.random() to avoid SSR hydration mismatches.
const MOCK_BASE_TS = '2026-05-06T12:00:00Z';
const MOCK_ALERTS: Alert[] = Array.from({ length: 25 }, (_, i): Alert => {
  const sev = (['critical', 'high', 'high', 'medium', 'medium', 'medium', 'low', 'info'] as const)[i % 8];
  const src = ['CrowdStrike', 'Splunk', 'AWS Security Hub', 'Okta', 'Microsoft Sentinel'][i % 5];
  const status = (['new', 'investigating', 'new', 'resolved', 'false_positive'] as const)[i % 5];
  const conf = (['high', 'high', 'medium', 'medium', 'medium', 'low'] as const)[i % 6];
  const confScore = conf === 'high' ? 0.78 + (i % 5) * 0.03 : conf === 'medium' ? 0.45 + (i % 5) * 0.03 : 0.18 + (i % 5) * 0.03;
  const base = new Date(MOCK_BASE_TS).getTime();
  return {
    id: `ALT-${String(1000 + i).padStart(4, '0')}`,
    title: [
      'Suspicious PowerShell Execution via Encoded Command',
      'Lateral Movement via WMI Remote Execution',
      'Credential Dumping Detected: LSASS Access',
      'New Admin Account Created Outside Business Hours',
      'DNS Tunneling Activity Detected',
      'Brute Force Attack: 50+ Failed Logins in 5 Minutes',
      'Malicious File Download: Known Malware Signature',
      'Privilege Escalation: Sudo Command Without Password',
      'Ransomware Behavior: Mass File Encryption Attempt',
      'Command and Control Beacon Traffic Detected',
    ][i % 10],
    description: 'Automated detection based on behavioral analytics and threat intelligence correlation.',
    severity: sev,
    status,
    source: src,
    createdAt: new Date(base - i * 1800000).toISOString(),
    updatedAt: new Date(base - i * 900000).toISOString(),
    tenantId: 'default',
    assignee: i % 3 === 0 ? 'analyst@example.com' : undefined,
    tags: i % 2 === 0 ? ['mitre:T1059', 'endpoint'] : ['network'],
    iocs: [],
    mitreAttack: i % 3 === 0 ? [{ tactic: 'Execution', technique: 'PowerShell', techniqueId: 'T1059.001' }] : [],
    riskScore: ((i * 37 + 13) % 100),
    confidenceLabel: conf,
    // Canonical 0-100 scale, matching what `normalizeAlert` emits for a real
    // alert. Sample data on a different scale than the real payload is how the
    // `2100%` render passed review.
    confidenceScore: Math.round(confScore * 100),
  };
});
const MOCK_CONNECTOR_TYPES = [...new Set(MOCK_ALERTS.map((alert) => alert.source))].sort();

/**
 * The aggregate the API would return for a set of alerts.
 *
 * Only reachable through `demoFallback`, where `MOCK_ALERTS` is the entire
 * result set rather than a page of one — so this is the same question the
 * server answers, not the page-derived count the stat strip used to show.
 */
function demoFacets(rows: Alert[]): AlertFacets {
  const bySeverity: Record<string, number> = {};
  const byStatus: Record<string, number> = {};
  for (const row of rows) {
    bySeverity[row.severity] = (bySeverity[row.severity] ?? 0) + 1;
    byStatus[row.status] = (byStatus[row.status] ?? 0) + 1;
  }
  // Mirrors `app/services/alert_status.py`: anything not explicitly finished
  // is still someone's problem.
  const RESOLVED = new Set(['resolved', 'closed']);
  return {
    bySeverity,
    byStatus,
    unresolved: rows.filter((r) => !RESOLVED.has(r.status)).length,
  };
}

// Wave 1 — Detection confidence chip rendered inline in the alert grid so an
// analyst can spot low-confidence alerts at a glance without clicking through.
// Click-through still goes to AlertDetailView for the full evidence chain.
const CONFIDENCE_ROW_CONFIG: Record<ConfidenceLabel, { label: string; cls: string }> = {
  high: { label: 'HIGH', cls: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20' },
  medium: { label: 'MED', cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
  low: { label: 'LOW', cls: 'text-gray-400 bg-gray-500/10 border-gray-500/20' },
};

function ConfidencePill({ label }: { label: ConfidenceLabel }) {
  const cfg = CONFIDENCE_ROW_CONFIG[label];
  return (
    <span
      className={clsx('text-[10px] font-mono font-medium px-1.5 py-0.5 rounded border shrink-0', cfg.cls)}
      title={`Detection confidence: ${cfg.label}`}
    >
      {cfg.label}
    </span>
  );
}

// ─── Sub-components ───────────────────────────────────────────────────────────

/**
 * The translated name of a severity tier, or `null` for a value the ladder
 * does not have.
 *
 * Spelled out as a switch over literal keys rather than
 * ``t(`severity.${severity}`)``. The template form would work and
 * `check_i18n_keys.py` would credit the whole surface for it, but
 * `severity` arrives from the API typed as `string`, so an unexpected value
 * would render the key `severity.sev1` on screen as a label. Enumerating
 * the five tiers means an unknown one falls back to the English config
 * instead, which is the behaviour the ladder already had.
 */
function severityLabel(severity: string, t: (key: string) => string): string | null {
  switch (severity) {
    case 'critical':
      return t('severity.critical');
    case 'high':
      return t('severity.high');
    case 'medium':
      return t('severity.medium');
    case 'low':
      return t('severity.low');
    case 'info':
      return t('severity.info');
    default:
      return null;
  }
}

/**
 * Command-glow severity dot (UI program Phase 1). Static glow always; a
 * one-shot pulse (framer scale/opacity beat + CSS arrival ring) only when
 * the row is new to this queue since the last refresh or its severity
 * changed — tracked by the grid, so an untouched row never strobes.
 * Reduced motion: the framer pulse collapses to an opacity blink via
 * useConsoleVariants and the CSS ring is killed in globals.css.
 */
const SEVERITY_DOT_GLOW: Record<string, string> = {
  critical: 'shadow-glow-critical-sm',
  high: 'shadow-glow-high-sm',
  medium: 'shadow-glow-medium-sm',
  low: 'shadow-glow-low-sm',
  info: '',
};

function SeverityDot({ severity, pulse = false }: { severity: string; pulse?: boolean }) {
  const cfg = SEVERITY_CONFIG[severity as keyof typeof SEVERITY_CONFIG] || SEVERITY_CONFIG.info;
  const variants = useConsoleVariants(severityPulse);
  return (
    <span className="relative inline-flex shrink-0">
      {pulse && (
        <span
          aria-hidden="true"
          className={clsx(
            'animate-severity-arrival absolute inline-flex h-full w-full rounded-full',
            cfg.dot,
          )}
        />
      )}
      <motion.span
        variants={variants}
        initial="idle"
        animate={pulse ? 'pulse' : 'idle'}
        className={clsx(
          'relative h-2 w-2 rounded-full',
          cfg.dot,
          SEVERITY_DOT_GLOW[severity] ?? '',
        )}
      />
    </span>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const { t } = useLocale();
  const cfg = SEVERITY_CONFIG[severity as keyof typeof SEVERITY_CONFIG] || SEVERITY_CONFIG.info;
  return (
    <span className={clsx('text-xs px-2 py-0.5 rounded border', cfg.text, cfg.bg)}>
      {severityLabel(severity, t) ?? cfg.label}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const cfg = STATUS_CONFIG[status as keyof typeof STATUS_CONFIG];
  // The operations disposition breakdown includes worker/vendor statuses not
  // represented by the quick-filter buttons. Never label these as "New":
  // the actual server status is what the operator clicked to inspect.
  const label = cfg?.label ?? status.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
  return (
    <span className={clsx(
      'text-xs px-2 py-0.5 rounded border',
      cfg?.color ?? 'text-gray-300 bg-gray-500/10 border-gray-600/20',
    )}>
      {label}
    </span>
  );
}

function FiltersBar({
  filters,
  onChange,
  onEntityDraftEdit,
  entityFormRevision,
  total,
}: {
  filters: AlertFilters;
  onChange: (f: AlertFilters) => void;
  onEntityDraftEdit: () => void;
  entityFormRevision: number;
  total: number;
}) {
  const severities = ['all', 'critical', 'high', 'medium', 'low', 'info'] as const;
  const statuses = ['all', 'new', 'investigating', 'triaged', 'resolved', 'false_positive'] as const;
  const { data, error, isLoading } = useSWR(
    'alert-connector-types',
    alertsApi.connectorTypes,
    { fallbackData: demoFallback(MOCK_CONNECTOR_TYPES) },
  );
  const connectorTypes = Array.isArray(data) ? data : [];
  const selectedConnector = filters.connectorType;

  return (
    <div className="flex items-center gap-3 flex-wrap py-3 px-4 bg-gray-900/40 border border-gray-800/60 rounded-xl">
      <div className="flex items-center gap-1">
        {severities.map((s) => (
          <button
            key={s}
            onClick={() => onChange({ ...filters, severity: s === 'all' ? undefined : s, page: 1 })}
            className={clsx(
              'text-xs px-2.5 py-1 rounded-lg transition-colors',
              (s === 'all' && !filters.severity) || filters.severity === s
                ? 'bg-blue-600 text-white'
                : 'text-gray-500 hover:text-gray-300 hover:bg-gray-800/60'
            )}
          >
            {s === 'all' ? 'All severities' : SEVERITY_CONFIG[s].label}
          </button>
        ))}
      </div>
      <div className="w-px h-4 bg-gray-700" />
      <div className="flex items-center gap-1">
        {statuses.map((s) => (
          <button
            key={s}
            onClick={() => onChange({ ...filters, status: s === 'all' ? undefined : s, page: 1 })}
            className={clsx(
              'text-xs px-2.5 py-1 rounded-lg transition-colors',
              (s === 'all' && !filters.status) || filters.status === s
                ? 'bg-gray-700 text-gray-200'
                : 'text-gray-500 hover:text-gray-300 hover:bg-gray-800/60'
            )}
          >
            {s === 'all' ? 'All statuses' : STATUS_CONFIG[s].label}
          </button>
        ))}
      </div>
      <label className="inline-flex items-center gap-2 text-xs text-gray-400">
        Connector
        <select
          value={selectedConnector ?? ''}
          onChange={(event) => onChange({ ...filters, connectorType: event.target.value || undefined, page: 1 })}
          disabled={!selectedConnector && connectorTypes.length === 0}
          className="max-w-52 rounded-lg border border-gray-700 bg-gray-950 px-3 py-1.5 text-sm text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50"
        >
          <option value="">All connectors</option>
          {selectedConnector && !connectorTypes.includes(selectedConnector) && (
            <option value={selectedConnector}>{selectedConnector}</option>
          )}
          {connectorTypes.map((connector) => <option key={connector} value={connector}>{connector}</option>)}
        </select>
      </label>
      {connectorTypes.length === 0 && (
        <span className="text-xs text-gray-500" role="status">
          {isLoading ? 'Loading connectors…' : error ? 'Could not load connectors.' : 'No connectors on alerts yet.'}
        </span>
      )}
      {filters.unresolvedOnly && (
        <button
          type="button"
          aria-label="Remove unresolved-only filter"
          onClick={() => onChange({ ...filters, unresolvedOnly: undefined, page: 1 })}
          className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-1 text-xs text-blue-300 hover:bg-blue-500/20 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400"
        >
          Unresolved only ×
        </button>
      )}
      {filters.createdWithinHours && (
        <button
          type="button"
          aria-label="Remove created-within-hours filter"
          onClick={() => onChange({ ...filters, createdWithinHours: undefined, page: 1 })}
          className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-1 text-xs text-blue-300 hover:bg-blue-500/20 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400"
        >
          Created in last {filters.createdWithinHours}h ×
        </button>
      )}
      {filters.status && !statuses.includes(filters.status as typeof statuses[number]) && (
        <button
          type="button"
          aria-label="Remove status filter"
          onClick={() => onChange({ ...filters, status: undefined, page: 1 })}
          className="rounded border border-gray-600/60 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400"
        >
          Status: {filters.status.replace(/_/g, ' ')} ×
        </button>
      )}
      <span className="ml-auto text-xs text-gray-600">{total} total</span>
      <EntityAlertFilter
        key={JSON.stringify([filters.entityType, filters.entityValue, entityFormRevision])}
        filters={filters}
        onChange={onChange}
        onDraftEdit={onEntityDraftEdit}
      />
    </div>
  );
}

// v1.5 W6 — AlertRow is now a *selection* affordance. Plain click selects the
// row (which populates the Investigation Rail to the right); modifier-clicks
// or middle-clicks still navigate to the full detail page so we don't break
// "open in new tab" muscle memory. The row gets a left-border highlight
// when selected so the analyst can see at a glance which alert the rail is
// describing.
//
// UI program Phase 1: the row is a motion(Link) — first mount cascades with
// the shared rowEnter stagger (once per list, via MotionList), and the
// severity dot pulses when the grid marked this row as newly arrived or
// severity-changed since the previous refresh.
const MotionAlertLink = motion.create(Link);

export function AlertRow({
  alert,
  index,
  selected,
  onSelect,
  checked,
  onToggleChecked,
  justChanged,
}: {
  alert: Alert;
  index: number;
  selected: boolean;
  onSelect: (id: string) => void;
  checked: boolean;
  onToggleChecked: (id: string) => void;
  justChanged: boolean;
}) {
  const { t } = useLocale();
  const variants = useConsoleVariants(rowEnter);
  const settled = useListEntranceSettled();
  return (
    <MotionAlertLink
      href={`/alerts/${alert.id}`}
      variants={variants}
      custom={index}
      initial={settled ? false : 'hidden'}
      animate="visible"
      onClick={(e) => {
        // Modifier or middle-click → keep the native Link behaviour so
        // analysts can open the alert in a new tab/window. Only a plain
        // left-click is hijacked for in-pane selection.
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button === 1) return;
        e.preventDefault();
        onSelect(alert.id);
      }}
      aria-current={selected ? 'true' : undefined}
      className={clsx(
        'flex items-center gap-4 px-4 py-3 transition-colors border-b border-gray-800/40 last:border-0 border-l-2',
        selected
          ? 'border-l-blue-500 bg-blue-500/5 hover:bg-blue-500/10'
          : 'border-l-transparent hover:bg-gray-800/20',
      )}
    >
      {/*
        Depth 9.3. The row is a Link, so the checkbox has to stop the event
        before it reaches it — otherwise ticking a box navigates to the
        alert, which is the single most irritating way to break a bulk
        selection.
      */}
      <input
        type="checkbox"
        checked={checked}
        aria-label={`Select ${alert.title}`}
        onClick={(e) => e.stopPropagation()}
        onChange={(e) => {
          e.stopPropagation();
          onToggleChecked(alert.id);
        }}
        className="accent-blue-500 shrink-0"
      />

      <SeverityDot severity={alert.severity} pulse={justChanged} />

      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <p className="text-sm text-gray-200 truncate hover:text-white">{alert.title}</p>
          {alert.mitreAttack && alert.mitreAttack.length > 0 && (
            <span className="text-xs bg-orange-500/10 text-orange-400 border border-orange-500/20 px-1.5 py-0.5 rounded shrink-0">
              {alert.mitreAttack[0].techniqueId}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 mt-0.5">
          <span className="text-xs text-gray-600">{alert.source}</span>
          {alert.assignee && (
            <>
              <span className="text-gray-700">·</span>
              {/* The row shows a bare email with nothing saying what it
                  is. Labelling it for assistive tech costs no pixels. */}
              <span className="text-xs text-gray-600" title={t('alerts.assignee')}>
                {alert.assignee}
              </span>
            </>
          )}
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {alert.confidenceLabel && <ConfidencePill label={alert.confidenceLabel} />}
        <SeverityBadge severity={alert.severity} />
        <StatusBadge status={alert.status} />
        <span className="text-xs text-gray-600 w-24 text-right" suppressHydrationWarning>
          {formatDistanceToNow(new Date(alert.createdAt), { addSuffix: true })}
        </span>
      </div>
    </MotionAlertLink>
  );
}

// ─── Main View ────────────────────────────────────────────────────────────────

export function AlertsView({
  initialFilters,
  initialViewMode = 'entities',
}: {
  initialFilters?: Partial<AlertFilters>;
  initialViewMode?: ViewMode;
} = {}) {
  // `sort: 'priority'` because the API defaults to reverse-chronological for
  // its SDK clients, and in a console that is the wrong default: a noisy
  // low-severity source emitting faster than an analyst pages pushes a
  // critical off page one and keeps it there.
  const searchParams = useSearchParams();
  const searchKey = searchParams?.toString() ?? '';
  const drilldown = useMemo(() => {
    if (searchKey === '') return undefined;
    return readAlertDrilldown(new URLSearchParams(searchKey));
  }, [searchKey]);
  const [creatingAlert, setCreatingAlert] = useState(false);
  // A pending write outlives both the selected rows and a tab switch.
  const bulkPending = useState(false);
  const { mutate } = useSWRConfig();
  const [localFilters, setFilters] = useState<AlertFilters>({
    page: 1,
    pageSize: 25,
    sort: 'priority',
    ...initialFilters,
  });
  // History can restore cached server props after filters are cleared. The
  // live query string owns drilldown filters, page, page size, search, and
  // disposition. Sort and saved-view fields that are not in the query stay local.
  const filters: AlertFilters = useMemo(
    () => mergeAlertFiltersFromUrl(localFilters, drilldown),
    [drilldown, localFilters],
  );
  // Default to the entity-centric queue — that's the whole point of Wave 1's
  // RBA work. Analysts can flip back to the raw alert grid for legacy
  // workflows or when triaging a specific alert ID.
  const [viewChoice, setViewChoice] = useState<{ searchKey: string; mode: ViewMode }>();
  // A same-route entity link changes the URL without remounting this view.
  // A tab choice applies until navigation changes the query string.
  const viewMode = viewChoice?.searchKey === searchKey
    ? viewChoice.mode
    : drilldown?.viewMode ?? initialViewMode;
  // Native history writes update the address immediately, but the App
  // Router's useSearchParams snapshot can lag behind this filter state.
  // Once a filter is applied locally, a late saved default must not win.
  const [filtersChangedLocally, setFiltersChangedLocally] = useState(false);
  const autoApplyDefault = !filtersChangedLocally && (drilldown?.viewMode ?? initialViewMode) !== 'alerts';
  const { t } = useLocale();

  // Palette-driven tab flips (UI program Phase 1): the command palette's
  // "On this page" group dispatches this event; it has exactly the same
  // effect as clicking the Entities/Alerts tab.
  useEffect(() => {
    function onPaletteViewMode(event: Event) {
      const mode = (event as CustomEvent<{ mode?: ViewMode }>).detail?.mode;
      if (mode === 'entities' || mode === 'alerts') {
        setViewChoice({ searchKey, mode });
      }
    }
    window.addEventListener(ALERTS_VIEW_MODE_EVENT, onPaletteViewMode);
    return () => window.removeEventListener(ALERTS_VIEW_MODE_EVENT, onPaletteViewMode);
  }, [searchKey]);

  const demoAlerts = demoFallback(MOCK_ALERTS)?.filter(
    (alert) => !filters.connectorType || alert.source === filters.connectorType,
  );
  const { data, error, isLoading } = useSWR(
    ['alerts', filters],
    () => alertsApi.list(filters),
    {
      fallbackData: filters.entityValue || !demoAlerts ? undefined : {
        alerts: demoAlerts,
        total: demoAlerts.length,
        page: 1,
        pageSize: 25,
        // In the hosted demo the mock set *is* the whole result set — there
        // is no server behind it — so counting it here is the same aggregate
        // the API computes, not a page-derived figure.
        facets: demoFacets(demoAlerts),
      },
      refreshInterval: 30000,
    }
  );

  const handleFilterChange = useCallback((newFilters: AlertFilters) => {
    setFiltersChangedLocally(true);
    setFilters(newFilters);

    const url = new URL(window.location.href);
    const params = {
      view: 'alerts',
      page: newFilters.page && newFilters.page > 1 ? newFilters.page : undefined,
      pageSize:
        newFilters.pageSize && newFilters.pageSize !== 25 ? newFilters.pageSize : undefined,
      severity: newFilters.severity || undefined,
      status: newFilters.status || undefined,
      connector_type: newFilters.connectorType || undefined,
      disposition: newFilters.disposition || undefined,
      search: newFilters.search || undefined,
      entity_type: newFilters.entityType || undefined,
      entity_value: newFilters.entityValue || undefined,
      unresolved_only: newFilters.unresolvedOnly ? 'true' : undefined,
      created_within_hours: newFilters.createdWithinHours?.toString(),
    };
    for (const [name, value] of Object.entries(params)) {
      if (value === undefined) url.searchParams.delete(name);
      else url.searchParams.set(name, String(value));
    }
    // The reader also accepts the API spelling `page_size`. Left in place, it
    // would bring back the old size on the next read, since an omitted
    // `pageSize` (the default 25) falls through to it.
    url.searchParams.delete('page_size');

    // Keep a reload on the same queue, including when its final chip is
    // removed. Native history preserves local sort/pagination and unrelated
    // query parameters without a server navigation remounting this view.
    window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
  }, []);

  const alerts = data?.alerts || [];
  const total = data?.total || 0;

  // These used to be `alerts.filter(...)` over `data.alerts`, which is one
  // page of `pageSize` rows, rendered beside a server-side `total` in the
  // hundreds — so the tiles were capped at 25 and moved when the analyst
  // paged. `facets` is the same aggregate the server computes for `total`.
  const facets = data?.facets;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-gray-100">{t('alerts.title')}</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            {viewMode === 'entities'
              ? 'Risk-Based Alerting · entity-centric triage queue'
              : 'Real-time security event monitoring and triage'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div
            role="tablist"
            aria-label="View mode"
            className="inline-flex items-center bg-gray-900/60 border border-gray-800/60 rounded-lg p-0.5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'entities'}
              onClick={() => setViewChoice({ searchKey, mode: 'entities' })}
              className={clsx(
                'text-xs px-3 py-1.5 rounded-md transition-colors',
                viewMode === 'entities'
                  ? 'bg-blue-600 text-white'
                  : 'text-gray-400 hover:text-gray-200',
              )}
            >
              Entities
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'alerts'}
              onClick={() => setViewChoice({ searchKey, mode: 'alerts' })}
              className={clsx(
                'text-xs px-3 py-1.5 rounded-md transition-colors',
                viewMode === 'alerts'
                  ? 'bg-gray-700 text-gray-100'
                  : 'text-gray-400 hover:text-gray-200',
              )}
            >
              Alerts
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCreatingAlert(true)}
              className="bg-blue-600 hover:bg-blue-500 text-white text-sm px-4 py-2 rounded-lg"
            >
              + Create Alert
            </button>
            <QuickCreateModal
              open={creatingAlert}
              heading="Raise an alert"
              submitLabel="Create alert"
              allowInfo
              descriptionPlaceholder="Who reported it, what they saw, and when"
              onClose={() => setCreatingAlert(false)}
              onSubmit={async ({ title, description, severity }) => {
                await alertsApi.createManual({ title, description, severity });
                toast.success("Alert created");
                setCreatingAlert(false);
                void mutate((key) => Array.isArray(key) && key[0] === "alerts");
              }}
            />
          </div>
        </div>
      </div>

      {viewMode === 'entities' ? (
        <EntityRiskQueue onViewAlerts={() => setViewChoice({ searchKey, mode: 'alerts' })} />
      ) : (
        <AlertsTable
          bulkPending={bulkPending}
          alerts={alerts}
          total={total}
          facets={facets}
          filters={filters}
          autoApplyDefault={autoApplyDefault}
          isLoading={isLoading}
          error={error}
          onFilterChange={handleFilterChange}
        />
      )}
    </div>
  );
}

// ─── Legacy alert-centric grid (extracted for the view-mode toggle) ──────────

function AlertsTable({
  bulkPending,
  alerts,
  total,
  facets,
  filters,
  autoApplyDefault,
  isLoading,
  error,
  onFilterChange,
}: {
  bulkPending: BulkPendingState;
  alerts: Alert[];
  total: number;
  facets?: AlertFacets;
  filters: AlertFilters;
  autoApplyDefault: boolean;
  isLoading: boolean;
  error: unknown;
  onFilterChange: (f: AlertFilters) => void;
}) {
  // v1.5 W6 — Selection lives at the AlertsTable level (not AlertsView)
  // because the rail is only rendered inside the "alerts" view mode.
  // Switching to the entities tab unmounts this state cleanly, which is
  // what we want — the rail is alert-scoped, not entity-scoped.
  // Scope the selection to the current filters and page. Ignore changes to
  // property order when restoring the same flat filter object from history.
  const filterScope = useMemo(() => JSON.stringify(filters, Object.keys(filters).sort()), [filters]);
  // SWR can retain a page on a failed refresh. Never select rows the grid
  // has replaced with a loading or error state.
  const visibleAlerts = isLoading || error ? [] : alerts;
  const visibleIds = new Set(visibleAlerts.map((alert) => alert.id));
  const [selected, setSelected] = useState<{ scope: string; id: string | null }>({ scope: filterScope, id: null });
  const selectedAlertId = selected.scope === filterScope && selected.id !== null && visibleIds.has(selected.id)
    ? selected.id : null;
  if (selected.scope !== filterScope || selected.id !== selectedAlertId) {
    setSelected({ scope: filterScope, id: selectedAlertId });
  }
  const setSelectedAlertId = (id: string | null) => setSelected({ scope: filterScope, id });
  // Depth 9.3 — bulk selection, separate from the rail's single selection.
  // A Set rather than an array so toggling is O(1) and the "select all on
  // this page" header checkbox does not have to scan.
  const [checked, setChecked] = useState<{ scope: string; ids: Set<string> }>({ scope: filterScope, ids: new Set() });
  // Clear the stored selection as well as hiding it, so removing the filter
  // cannot revive actions on alerts selected under the previous filter.
  const checkedIds = checked.scope === filterScope
    ? new Set([...checked.ids].filter((id) => visibleIds.has(id)))
    : new Set<string>();
  if (checked.scope !== filterScope || checkedIds.size !== checked.ids.size) {
    setChecked({ scope: filterScope, ids: checkedIds });
  }
  const setCheckedIds = (ids: Set<string>) => setChecked({ scope: filterScope, ids });
  // Preserve the highlight after a default writes its own URL. Until it has
  // actually loaded, applied filters or an entity draft must take precedence.
  const [defaultLoaded, setDefaultLoaded] = useState(false);
  const [entityDraftEdited, setEntityDraftEdited] = useState(false);
  const [entityFormRevision, setEntityFormRevision] = useState(0);
  const { mutate } = useSWRConfig();

  const toggleChecked = useCallback((id: string) => {
    setChecked((previous) => {
      const next = new Set(previous.scope === filterScope ? previous.ids : []);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return { scope: filterScope, ids: next };
    });
  }, [filterScope]);

  return (
    <div className="space-y-4">
      {/* Stats strip (full width) */}
      <div className="grid grid-cols-4 gap-3" role="group" aria-label="Alert counts">
        {[
          { label: 'Total', value: total, color: 'text-gray-200' },
          // A key the server omitted from the map means it counted and found
          // none, so `?? 0` is a real zero. No facets at all means nobody
          // counted, and the em-dash says so rather than publishing the
          // page-derived figure that was the original defect.
          { label: 'Critical', value: facets ? (facets.bySeverity.critical ?? 0) : '—', color: 'text-red-400' },
          { label: 'High', value: facets ? (facets.bySeverity.high ?? 0) : '—', color: 'text-orange-400' },
          { label: 'Unresolved', value: facets ? facets.unresolved : '—', color: 'text-purple-400' },
        ].map((stat) => (
          <div key={stat.label} className="bg-gray-900/60 border border-gray-800/60 rounded-xl px-4 py-3">
            <p className="text-xs text-gray-500">{stat.label}</p>
            <p className={clsx('text-2xl font-bold mt-1', stat.color)}>{stat.value}</p>
          </div>
        ))}
      </div>

      {/*
        WS-F3 — saved views. The bar reads/writes filters straight through
        ``onFilterChange`` so we don't need a parallel state path. We reset
        ``page`` to 1 when applying a preset because saved pagination would
        be confusing — analysts expect to start from the top.
      */}
      <SavedViewsBar<AlertFilters>
        viewType="alerts"
        filters={filters}
        autoApplyDefault={defaultLoaded || (autoApplyDefault && !entityDraftEdited)}
        onDefaultLoaded={() => setDefaultLoaded(true)}
        onApply={(applied) => {
          // Preset selection replaces an unsaved draft even if the applied
          // entity pair happens to be unchanged. A late automatic default
          // cannot enter this path once the analyst starts editing.
          setEntityFormRevision((revision) => revision + 1);
          onFilterChange({
            ...applied,
            page: 1,
            pageSize: filters.pageSize ?? 25,
          });
        }}
      />

      <FiltersBar
        filters={filters}
        onChange={onFilterChange}
        onEntityDraftEdit={() => setEntityDraftEdited(true)}
        entityFormRevision={entityFormRevision}
        total={total}
      />

      <BulkTriageBar
        // The draft change, preflight and result belong to this batch only.
        key={JSON.stringify([...checkedIds])}
        pendingState={bulkPending}
        selectedIds={[...checkedIds]}
        // A late reply from a previous batch must not clear the new one.
        onClearSelection={() => setChecked((current) => current === checked
          ? { scope: filterScope, ids: new Set() } : current)}
        // Revalidate rather than patching rows locally: the server decided
        // what changed and an optimistic update would show a state it may
        // not have written.
        onApplied={() => void mutate((key) => Array.isArray(key) && key[0] === 'alerts')}
      />

      {/*
        v1.5 W6 — two-pane layout. On wide screens the queue takes the left
        seven cols and the Investigation Rail takes the right five; on narrow
        screens they stack so the rail sits beneath the queue rather than
        squeezing the columns into illegibility. The rail is `sticky` so it
        stays in view while the analyst scrolls the queue.
      */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 space-y-4">
          <AlertsTableGrid
            alerts={visibleAlerts}
            isLoading={isLoading}
            error={error}
            filters={filters}
            selectedAlertId={selectedAlertId}
            onSelect={setSelectedAlertId}
            onFilterChange={onFilterChange}
            checkedIds={checkedIds}
            onToggleChecked={toggleChecked}
            onSetChecked={setCheckedIds}
          />
          <AlertsPagination
            alerts={alerts}
            total={total}
            filters={filters}
            onFilterChange={onFilterChange}
          />
        </div>
        <div className="xl:col-span-5">
          <div className="xl:sticky xl:top-4 xl:max-h-[calc(100vh-7rem)] xl:overflow-hidden xl:flex xl:flex-col">
            <InvestigationRail
              alertId={selectedAlertId}
              onClose={() => setSelectedAlertId(null)}
            />
          </div>
        </div>
      </div>
    </div>
  );
}

// ─── Queue grid (split out from AlertsTable so the two-pane shell stays lean) ─

/**
 * Rows below this count render plainly; above it the queue virtualizes.
 * The 25/50 page sizes (and every jsdom test) take the plain path — the
 * win virtualization buys is the 100/200-row pages, where mounting two
 * hundred two-line rows is measurable jank on triage hardware.
 */
const VIRTUALIZE_AT = 60;

/** Estimated two-line row height; the virtualizer re-measures real rows. */
const QUEUE_ROW_ESTIMATE_PX = 64;

function AlertsTableGrid({
  alerts,
  isLoading,
  error,
  filters,
  selectedAlertId,
  onSelect,
  onFilterChange,
  checkedIds,
  onToggleChecked,
  onSetChecked,
}: {
  alerts: Alert[];
  isLoading: boolean;
  error: unknown;
  filters: AlertFilters;
  selectedAlertId: string | null;
  onSelect: (id: string | null) => void;
  onFilterChange: (f: AlertFilters) => void;
  checkedIds: Set<string>;
  onToggleChecked: (id: string) => void;
  onSetChecked: (next: Set<string>) => void;
}) {
  const { t } = useLocale();
  const appRouter = useContext(AppRouterContext);
  const { mutate } = useSWRConfig();
  const [triageResult, setTriageResult] = useState('');
  const triageBusy = useRef(false);
  const pageIds = alerts.map((a) => a.id);
  const allOnPageChecked = pageIds.length > 0 && pageIds.every((id) => checkedIds.has(id));

  // ── Arrival / severity-change tracking (UI program Phase 1) ──────────────
  // The dot pulses only for rows that are new to the queue since the last
  // refresh, or whose severity moved. First load pulses nothing — a page of
  // forty simultaneous pulses is noise, not signal.
  const previousSeverityRef = useRef<Map<string, string> | null>(null);
  const changedIds = useMemo(() => {
    const previous = previousSeverityRef.current;
    const next = new Map(alerts.map((alert) => [alert.id, alert.severity]));
    const changed = new Set<string>();
    if (previous) {
      for (const alert of alerts) {
        const was = previous.get(alert.id);
        if (was === undefined || was !== alert.severity) changed.add(alert.id);
      }
    }
    previousSeverityRef.current = next;
    return changed;
  }, [alerts]);

  // ── Virtualization (UI program Phase 1) ──────────────────────────────────
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const virtualize = alerts.length >= VIRTUALIZE_AT;
  const virtualizer = useVirtualizer({
    count: alerts.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => QUEUE_ROW_ESTIMATE_PX,
    overscan: 10,
    enabled: virtualize,
    initialRect: { width: 1200, height: 640 },
  });

  // ── Keyboard triage ──────────────────────────────────────────────────────
  // A claims the selected alert for me, E escalates it one severity level,
  // C resolves it and moves to the next. Each is a real write; the result
  // line reports what the server said, and a refusal (someone else claimed
  // it first) is shown as the refusal, not a success.
  const triage = useCallback(
    async (action: 'claim' | 'escalate' | 'resolve', alert: Alert, next: Alert | undefined) => {
      if (triageBusy.current) return;
      triageBusy.current = true;
      try {
        if (action === 'claim') {
          await queueApi.claim(alert.id);
          setTriageResult(`Assigned ${alert.title} to you`);
        } else if (action === 'escalate') {
          const updated = await alertsApi.escalate(alert.id);
          setTriageResult(`Escalated ${alert.title}${updated.severity ? ` to ${updated.severity}` : ''}`);
        } else {
          await alertsApi.update(alert.id, { status: 'resolved' });
          setTriageResult(`Resolved ${alert.title}`);
          onSelect(next ? next.id : null);
        }
        void mutate((key) => Array.isArray(key) && key[0] === 'alerts');
      } catch (err) {
        const detail = err instanceof ApiError ? apiErrorDetail(err.body) : null;
        setTriageResult(detail ?? (err instanceof Error ? err.message : 'The change was not saved'));
      } finally {
        triageBusy.current = false;
      }
    },
    [mutate, onSelect],
  );

  // ── Keyboard navigation (UI program Phase 1) ─────────────────────────────
  // J/K (or arrows) walk the queue and the Investigation Rail follows the
  // selection; Enter opens the selected alert's full detail; Escape clears
  // the selection (closing the rail). Native behaviour inside links,
  // buttons and the checkboxes is left alone.
  const onQueueKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      const target = event.target as Element | null;
      const inInteractive = Boolean(target?.closest('input, button'));
      if (inInteractive) return;
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const selectedIndex = selectedAlertId ? alerts.findIndex((alert) => alert.id === selectedAlertId) : -1;
      const triageKey = { a: 'claim', e: 'escalate', c: 'resolve' } as const;
      const action = triageKey[event.key.toLowerCase() as keyof typeof triageKey];
      if (action) {
        if (selectedIndex === -1) return;
        event.preventDefault();
        void triage(action, alerts[selectedIndex], alerts[selectedIndex + 1]);
        return;
      }
      const move = (delta: number) => {
        if (alerts.length === 0) return;
        const currentIndex = selectedAlertId
          ? alerts.findIndex((alert) => alert.id === selectedAlertId)
          : -1;
        const nextIndex =
          currentIndex === -1
            ? delta > 0
              ? 0
              : alerts.length - 1
            : Math.min(Math.max(currentIndex + delta, 0), alerts.length - 1);
        onSelect(alerts[nextIndex].id);
        if (virtualize) virtualizer.scrollToIndex(nextIndex, { align: 'auto' });
      };
      switch (event.key) {
        case 'j':
        case 'J':
        case 'ArrowDown':
          event.preventDefault();
          move(1);
          break;
        case 'k':
        case 'K':
        case 'ArrowUp':
          event.preventDefault();
          move(-1);
          break;
        case 'Enter':
          if (target?.closest('a')) return; // native link activation wins
          if (selectedAlertId) {
            event.preventDefault();
            const href = `/alerts/${selectedAlertId}`;
            if (appRouter) appRouter.push(href);
            // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- only reachable with no app router mounted (jsdom), where a full navigation is the correct semantic.
            else window.location.assign(href);
          }
          break;
        case 'Escape':
          if (selectedAlertId) {
            event.preventDefault();
            onSelect(null);
          }
          break;
        default:
          break;
      }
    },
    [alerts, appRouter, onSelect, selectedAlertId, triage, virtualize, virtualizer],
  );

  return (
    <div
      className="bg-gray-900/60 border border-gray-800/60 rounded-xl overflow-hidden focus-visible:ring-2 focus-visible:ring-blue-500/60 outline-none"
      role="group"
      aria-label="Alert queue. Press J or K to move the selection, Enter to open the selected alert, A to assign it to you, E to escalate it, C to resolve it, Escape to close the rail."
      tabIndex={0}
      onKeyDown={onQueueKeyDown}
    >
      <p role="status" aria-label="Triage result" aria-live="polite" className={triageResult ? 'px-4 py-1.5 text-xs text-gray-300 border-b border-gray-800/60' : 'sr-only'}>
        {triageResult}
      </p>
      <div className="flex items-center gap-4 px-4 py-2 border-b border-gray-800/60 bg-gray-900/80">
        {/*
          Selects this page only, never "everything matching the filter".
          A control that silently selects rows the analyst cannot see is the
          shape that turns a bulk action into an incident.
        */}
        <input
          type="checkbox"
          aria-label="Select all alerts on this page"
          checked={allOnPageChecked}
          disabled={pageIds.length === 0}
          onChange={(e) => {
            const next = new Set(checkedIds);
            if (e.target.checked) pageIds.forEach((id) => next.add(id));
            else pageIds.forEach((id) => next.delete(id));
            onSetChecked(next);
          }}
          className="accent-blue-500"
        />
        <span className="text-xs text-gray-500 flex-1">ALERT</span>
        {/* `uppercase` keeps the column heading looking like a column
            heading now that the text comes from the catalogue in sentence
            case — and it is what makes the Arabic render correctly too,
            since a hardcoded ALL-CAPS English string could not. */}
        <span className="text-xs uppercase text-gray-500 w-20">{t('alerts.severity')}</span>
        <span className="text-xs uppercase text-gray-500 w-24">{t('alerts.status')}</span>
        <span className="text-xs text-gray-500 w-24 text-end">TIME</span>
      </div>

      {isLoading ? (
        <div className="flex items-center justify-center h-32">
          <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
          {/* A bare spinning div announces nothing. */}
          <span className="sr-only">{t('common.loading')}</span>
        </div>
      ) : error ? (
        <div className="p-4">
          {/*
            The catalogue's wording, which is deliberately sharper than what
            stood here: "we could not read the queue" and "the queue is
            empty" are different facts about a SOC and only one of them
            means there is nothing to do.
          */}
          <ErrorState
            title={t('alerts.loadFailed')}
            description={t('alerts.loadFailedHint')}
            error={error}
          />
        </div>
      ) : alerts.length === 0 ? (
        <div className="p-4">
          {/*
            WS-F5 — distinguish "no data at all" from "filtered out". The
            filter-aware copy is the difference between an analyst thinking
            "the system is broken" and "I should clear my filters".
          */}
          {filters.severity || filters.status || filters.connectorType || filters.unresolvedOnly || filters.createdWithinHours || filters.entityValue ? (
            <EmptyState
              icon={EmptyStateIcons.search}
              title="No alerts match these filters"
              description={filters.connectorType
                ? 'Try another connector or clear the filters to widen the search.'
                : filters.entityValue
                  ? 'Try another entity value or clear the filters to widen the search.'
                  : 'Try clearing the severity, status, unresolved-only, or creation-time filters to widen the search.'}
              action={
                <button
                  onClick={() => onFilterChange({ page: 1, pageSize: filters.pageSize ?? 25, sort: filters.sort })}
                  className="text-xs px-3 py-1.5 rounded-md border border-blue-500/40 bg-blue-500/10 text-blue-300 hover:bg-blue-500/20 transition-colors"
                >
                  Clear filters
                </button>
              }
            />
          ) : (
            <EmptyState
              icon={EmptyStateIcons.alert}
              title={t('alerts.empty')}
              description={t('alerts.emptyHint')}
            />
          )}
        </div>
      ) : virtualize ? (
        /* 100/200-row pages: a bounded scroll viewport with only the
           visible window mounted. Entrances skip (MotionList's settled
           contract) so scrolling never strobes. */
        <MotionList>
          <div
            ref={scrollRef}
            className="max-h-[640px] overflow-auto"
            data-testid="alerts-virtual-viewport"
          >
            <div className="relative w-full" style={{ height: virtualizer.getTotalSize() }}>
              {virtualizer.getVirtualItems().map((item) => {
                const alert = alerts[item.index];
                return (
                  <div
                    key={alert.id}
                    data-index={item.index}
                    ref={virtualizer.measureElement}
                    className="absolute left-0 top-0 w-full"
                    style={{ transform: `translateY(${item.start}px)` }}
                  >
                    <AlertRow
                      alert={alert}
                      index={item.index}
                      selected={selectedAlertId === alert.id}
                      onSelect={onSelect}
                      checked={checkedIds.has(alert.id)}
                      onToggleChecked={onToggleChecked}
                      justChanged={changedIds.has(alert.id)}
                    />
                  </div>
                );
              })}
            </div>
          </div>
        </MotionList>
      ) : (
        <MotionList>
          {alerts.map((alert, index) => (
            <AlertRow
              key={alert.id}
              alert={alert}
              index={index}
              selected={selectedAlertId === alert.id}
              onSelect={onSelect}
              checked={checkedIds.has(alert.id)}
              onToggleChecked={onToggleChecked}
              justChanged={changedIds.has(alert.id)}
            />
          ))}
        </MotionList>
      )}
    </div>
  );
}

function AlertsPagination({
  alerts,
  total,
  filters,
  onFilterChange,
}: {
  alerts: Alert[];
  total: number;
  filters: AlertFilters;
  onFilterChange: (f: AlertFilters) => void;
}) {
  const { t } = useLocale();
  // One key for the plural and one for the singular, chosen here. The
  // catalogue is a lookup, not an ICU plural engine — two keys covers the
  // two forms English and Arabic both need for this sentence, and a
  // language with more of them is the point at which a plural library
  // earns its place rather than a reason to add one now.
  const count = total === 1 ? t('alerts.countOne') : t('alerts.count', { count: total });
  return (
    <div className="flex items-center justify-between text-xs text-gray-500">
      <span>Showing {alerts.length} of {count}</span>
      <div className="flex items-center gap-1">
        <select
          aria-label="Page size"
          value={filters.pageSize || 25}
          onChange={(e) => onFilterChange({ ...filters, pageSize: Number(e.target.value), page: 1 })}
          className="bg-gray-800 text-gray-200 rounded px-1.5 py-1 border border-gray-700"
        >
          {[25, 50, 100, 200].map((n) => (
            <option key={n} value={n}>{n}/page</option>
          ))}
        </select>
        <button
          onClick={() => onFilterChange({ ...filters, page: Math.max(1, (filters.page || 1) - 1) })}
          disabled={(filters.page || 1) <= 1}
          className="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          Prev
        </button>
        <span className="px-2">Page {filters.page || 1}</span>
        <button
          onClick={() => onFilterChange({ ...filters, page: (filters.page || 1) + 1 })}
          disabled={alerts.length < (filters.pageSize || 25)}
          className="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          Next
        </button>
      </div>
    </div>
  );
}
