'use client';

/**
 * Attack Graph + MITRE ATT&CK heatmap.
 *
 * Two stacked panels:
 *   1. Force-directed graph of hosts, users, IPs, processes, alerts and
 *      ATT&CK techniques, rendered with cytoscape.js + fcose layout.
 *   2. A live MITRE ATT&CK coverage heatmap (tactic columns x technique rows)
 *      with intensity shaded by detection count.
 *
 * Both panels are driven by `graphApi` and gracefully fall back to a small
 * deterministic demo graph if the backend hasn't been seeded yet.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import useSWR from 'swr';
import cytoscape, {
  type Core,
  type ElementDefinition,
  type NodeSingular,
} from 'cytoscape';
import fcose from 'cytoscape-fcose';
import { clsx } from 'clsx';
import {
  graphApi,
  type AttackGraph,
  type GraphNode,
  type GraphNodeKind,
  type MitreCoverage,
} from '@/lib/api';
import { Skeleton } from '@/components/ui/Skeleton';
import { ErrorState } from '@/components/ui/ErrorState';
import { CapabilityUnavailable, isCapabilityAbsent } from '@/components/ui/CapabilityUnavailable';
import { EmptyState } from '@/components/ui/EmptyState';
import { canUseDemoData } from '@/lib/demoFallback';

// Register fcose once on the client.
if (typeof window !== 'undefined') {
  try {
    cytoscape.use(fcose as unknown as cytoscape.Ext);
  } catch {
    /* already registered (HMR) */
  }
}

// ─── Demo fallback graph ──────────────────────────────────────────────────────

const DEMO_GRAPH: AttackGraph = {
  generatedAt: '2026-05-06T12:00:00Z',
  nodes: [
    { id: 'host:WIN-FIN-DB01', label: 'WIN-FIN-DB01', kind: 'host', riskScore: 92 },
    { id: 'host:WIN-PROD-WEB02', label: 'WIN-PROD-WEB02', kind: 'host', riskScore: 71 },
    { id: 'user:alice@example.com', label: 'alice@example.com', kind: 'user', riskScore: 78 },
    { id: 'user:svc-backup', label: 'svc-backup', kind: 'user', riskScore: 60 },
    { id: 'ip:185.220.101.7', label: '185.220.101.7', kind: 'ip', riskScore: 95 },
    { id: 'ip:10.0.4.12', label: '10.0.4.12', kind: 'ip', riskScore: 30 },
    { id: 'process:powershell.exe', label: 'powershell.exe', kind: 'process', riskScore: 80 },
    { id: 'process:lsass.exe', label: 'lsass.exe', kind: 'process', riskScore: 70 },
    { id: 'tech:T1059.001', label: 'T1059.001 PowerShell', kind: 'technique', riskScore: 88 },
    { id: 'tech:T1003.001', label: 'T1003.001 LSASS Memory', kind: 'technique', riskScore: 92 },
    { id: 'tech:T1071.001', label: 'T1071.001 Web C2', kind: 'technique', riskScore: 76 },
    { id: 'alert:A-1029', label: 'Alert A-1029', kind: 'alert', severity: 'critical' },
    { id: 'alert:A-1030', label: 'Alert A-1030', kind: 'alert', severity: 'high' },
  ],
  edges: [
    { id: 'e1', source: 'user:alice@example.com', target: 'host:WIN-FIN-DB01', label: 'logged_on' },
    { id: 'e2', source: 'host:WIN-FIN-DB01', target: 'process:powershell.exe', label: 'spawned' },
    { id: 'e3', source: 'process:powershell.exe', target: 'tech:T1059.001', label: 'matched' },
    { id: 'e4', source: 'host:WIN-FIN-DB01', target: 'process:lsass.exe', label: 'accessed' },
    { id: 'e5', source: 'process:lsass.exe', target: 'tech:T1003.001', label: 'matched' },
    { id: 'e6', source: 'host:WIN-FIN-DB01', target: 'ip:185.220.101.7', label: 'beacon_to' },
    { id: 'e7', source: 'ip:185.220.101.7', target: 'tech:T1071.001', label: 'matched' },
    { id: 'e8', source: 'tech:T1003.001', target: 'alert:A-1029', label: 'triggered' },
    { id: 'e9', source: 'tech:T1071.001', target: 'alert:A-1030', label: 'triggered' },
    { id: 'e10', source: 'host:WIN-PROD-WEB02', target: 'user:svc-backup', label: 'auth' },
    { id: 'e11', source: 'host:WIN-PROD-WEB02', target: 'ip:10.0.4.12', label: 'connected' },
  ],
};

const KIND_COLORS: Record<GraphNodeKind, string> = {
  host: '#60a5fa',
  user: '#a78bfa',
  ip: '#f59e0b',
  domain: '#fbbf24',
  hash: '#94a3b8',
  process: '#34d399',
  technique: '#f87171',
  tactic: '#fb7185',
  alert: '#ef4444',
  asset: '#22d3ee',
};

const KIND_SHAPES: Record<GraphNodeKind, string> = {
  host: 'round-rectangle',
  user: 'ellipse',
  ip: 'diamond',
  domain: 'diamond',
  hash: 'hexagon',
  process: 'tag',
  technique: 'star',
  tactic: 'star',
  alert: 'octagon',
  asset: 'round-rectangle',
};

// ─── Traversal depth ──────────────────────────────────────────────────────────

/** Matches the `depth` default on `GET /api/v1/graph`. */
const DEFAULT_DEPTH = 3;

/** `GET /api/v1/graph` declares `Query(ge=1, le=6)`; offering 7 would 422. */
const DEPTH_CHOICES = [1, 2, 3, 4, 5, 6] as const;

// ─── Truncation notice ────────────────────────────────────────────────────────

interface TruncationNoticeProps {
  nodeCount: number;
  edgeCount: number;
  nodeLimit?: number;
  edgeLimit?: number;
  depth: number;
  onNarrow: (depth: number) => void;
}

/**
 * Say that the graph is partial, say what bounded it, and offer a way out.
 *
 * `GET /api/v1/graph` bounds itself and flags `truncated`, and for a while
 * nothing rendered the flag. That left the two halves of the same defect on
 * either side of one request: the API stopped presenting a partial graph as
 * complete, and the canvas carried on doing exactly that. On an attack graph
 * the cost is specific rather than cosmetic — a missing edge is a lateral
 * path the analyst concludes does not exist, and nothing on screen
 * distinguishes "these are your attack paths" from "these are four hundred
 * of your attack paths".
 *
 * Three things, because two of them are not enough:
 *
 * 1. that it is truncated, in words rather than an icon;
 * 2. the ceiling that produced it, taken from the response so the number
 *    shown is the number applied;
 * 3. a control that actually narrows the query. Telling someone their answer
 *    is incomplete and leaving them no move makes the notice something to
 *    learn to ignore.
 *
 * Deliberately not a heading. The page is `h1` "Attack Graph", the panels
 * below it are `h2`, and `EmptyState`/`ErrorState` already contribute the
 * `h3`s inside them. A heading here would sit between an `h2` and those, and
 * the axe-core WCAG AA gate checks heading order. `role="status"` with an
 * `aria-label` puts it in the accessibility tree without inventing one —
 * `EmptyState` is also a `status`, so the label is what tells the two apart
 * for a screen reader arriving at either.
 */
function TruncationNotice({
  nodeCount,
  edgeCount,
  nodeLimit,
  edgeLimit,
  depth,
  onNarrow,
}: TruncationNoticeProps) {
  // Which ceiling the returned counts actually reach.
  //
  // Not always answerable, and it would be easy to assume otherwise. The
  // service flags `truncated` on the counts its traversal bounded, then the
  // endpoint drops nodes it could not identify and edges whose endpoints went
  // with them — so a truncated response can arrive holding fewer than either
  // limit. Naming a ceiling the counts do not reach would point the analyst
  // at the wrong knob; refusing to name one at all when the response says
  // what bounded it would throw away the number they need.
  const reached = [
    nodeCount >= (nodeLimit ?? Infinity) ? `${nodeLimit}-node` : null,
    edgeCount >= (edgeLimit ?? Infinity) ? `${edgeLimit}-edge` : null,
  ].filter((entry): entry is string => entry !== null);

  const declared = [
    nodeLimit !== undefined ? `${nodeLimit} nodes` : null,
    edgeLimit !== undefined ? `${edgeLimit} edges` : null,
  ].filter((entry): entry is string => entry !== null);

  const ceiling =
    reached.length > 0
      ? `the ${reached.join(' and ')} ceiling`
      : declared.length > 0
        ? `this view's ceiling of ${declared.join(' and ')}`
        : 'a ceiling this response did not report';

  return (
    <div
      role="status"
      aria-label="Truncated graph"
      className="flex flex-col gap-3 border-b border-amber-500/30 bg-amber-500/10 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
    >
      <p className="text-xs leading-relaxed text-amber-200">
        <span className="font-semibold">This graph is incomplete.</span>{' '}
        Showing {nodeCount.toLocaleString()} nodes and{' '}
        {edgeCount.toLocaleString()} edges at depth {depth}, cut at {ceiling}.
        Paths beyond it were dropped, so an absent connection here is not
        evidence that none exists.
      </p>
      <label className="flex shrink-0 items-center gap-2 text-xs text-amber-200/90">
        <span>Narrow to depth</span>
        <select
          value={depth}
          onChange={(event) => onNarrow(Number(event.target.value))}
          className="rounded border border-amber-500/40 bg-slate-900/80 px-2 py-1 text-xs text-amber-100 focus:outline-none focus:ring-1 focus:ring-amber-400"
        >
          {DEPTH_CHOICES.map((choice) => (
            <option key={choice} value={choice}>
              {choice}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}

// ─── Cytoscape canvas ─────────────────────────────────────────────────────────

interface GraphCanvasProps {
  graph: AttackGraph;
  onSelect?: (node: GraphNode | null) => void;
}

/** Risk at or above this marks a node as hot enough to glow. */
const GLOW_RISK_FLOOR = 85;

/**
 * The edges on the graph's critical path: every edge whose two endpoints
 * are both high-risk (≥ 80), plus every edge that touches a critical
 * alert. Derived from the response's own risk scores — nothing is
 * invented; a tenant with no hot path gets no glow.
 */
export function criticalPathEdgeIds(graph: AttackGraph): Set<string> {
  const risk = new Map(graph.nodes.map((n) => [n.id, n.riskScore ?? 0]));
  const criticalAlerts = new Set(
    graph.nodes.filter((n) => n.kind === 'alert' && n.severity === 'critical').map((n) => n.id),
  );
  const ids = new Set<string>();
  for (const edge of graph.edges) {
    const bothHot = (risk.get(edge.source) ?? 0) >= 80 && (risk.get(edge.target) ?? 0) >= 80;
    const touchesCritical = criticalAlerts.has(edge.source) || criticalAlerts.has(edge.target);
    if (bothHot || touchesCritical) ids.add(edge.id);
  }
  return ids;
}

function buildElements(graph: AttackGraph): ElementDefinition[] {
  const critical = criticalPathEdgeIds(graph);
  return [
    ...graph.nodes.map((n) => ({
      data: {
        id: n.id,
        label: n.label,
        kind: n.kind,
        color: KIND_COLORS[n.kind] ?? '#94a3b8',
        shape: KIND_SHAPES[n.kind] ?? 'ellipse',
        size: 24 + Math.min(36, (n.riskScore ?? 30) / 2),
      },
      classes: (n.riskScore ?? 0) >= GLOW_RISK_FLOOR || (n.kind === 'alert' && n.severity === 'critical') ? 'hot' : '',
    })),
    ...graph.edges.map((e) => ({
      data: {
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
      },
      classes: critical.has(e.id) ? 'critical-path' : '',
    })),
  ];
}

/** fcose options shared by the initial layout and refresh transitions. */
function fcoseLayout(animate: boolean, randomize: boolean): cytoscape.LayoutOptions {
  return {
    name: 'fcose',
    animate,
    animationDuration: 600,
    randomize,
    nodeRepulsion: 8000,
    idealEdgeLength: 90,
    gravity: 0.25,
  } as unknown as cytoscape.LayoutOptions;
}

function GraphCanvas({ graph, onSelect }: GraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const graphRef = useRef(graph);
  graphRef.current = graph;

  // The showpiece animates; the preference not to is absolute. Read once
  // per mount — flipping the OS setting mid-session re-reads on remount.
  const reducedMotion =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Mount once: instance, styles, handlers. Data refreshes do NOT pass
  // through here — the 30-second poll used to destroy and recreate the
  // whole canvas, which threw away the analyst's pan/zoom and restarted
  // the simulation from random positions every tick.
  useEffect(() => {
    if (!containerRef.current) return;

    const cy = cytoscape({
      container: containerRef.current,
      elements: buildElements(graphRef.current),
      wheelSensitivity: 0.25,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            shape: 'data(shape)' as cytoscape.Css.NodeShape,
            label: 'data(label)',
            color: '#e2e8f0',
            'font-size': 10,
            'font-family':
              'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto',
            'text-valign': 'bottom',
            'text-margin-y': 4,
            'text-outline-color': '#0b1220',
            'text-outline-width': 2,
            width: 'data(size)',
            height: 'data(size)',
            'border-color': '#0f172a',
            'border-width': 2,
          },
        },
        {
          // Command-glow: high-risk nodes carry an underlay halo in their
          // own kind color — cytoscape's underlay is the canvas version of
          // the DOM glow tokens.
          selector: 'node.hot',
          style: {
            'underlay-color': 'data(color)',
            'underlay-opacity': 0.22,
            'underlay-padding': 8,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': '#fbbf24',
            'border-width': 3,
          },
        },
        {
          // Focus treatment: everything outside the tapped node's
          // neighborhood recedes so the path under investigation reads.
          selector: '.dimmed',
          style: {
            opacity: 0.25,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#475569',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': 8,
            color: '#94a3b8',
            'text-rotation': 'autorotate',
            'text-background-color': '#0b1220',
            'text-background-opacity': 0.8,
            'text-background-padding': '2px',
          },
        },
        {
          // The critical path glows severity-red and reads at a glance.
          selector: 'edge.critical-path',
          style: {
            width: 2.5,
            'line-color': '#ef4444',
            'target-arrow-color': '#ef4444',
            'underlay-color': '#ef4444',
            'underlay-opacity': 0.18,
            'underlay-padding': 4,
          },
        },
        {
          selector: 'edge:selected',
          style: {
            'line-color': '#fbbf24',
            'target-arrow-color': '#fbbf24',
            width: 2.5,
          },
        },
      ],
      layout: fcoseLayout(!reducedMotion, true),
    });

    cy.on('tap', 'node', (evt) => {
      const node = evt.target as NodeSingular;
      const original = graphRef.current.nodes.find((n) => n.id === node.id());
      onSelect?.(original ?? null);
      // Focus animation: dim everything outside the closed neighborhood
      // and glide the viewport to it. Under reduced motion the dim still
      // applies (it is a static emphasis) but the camera jumps.
      const neighborhood = node.closedNeighborhood();
      cy.elements().removeClass('dimmed');
      cy.elements().difference(neighborhood).addClass('dimmed');
      cy.stop();
      cy.animate(
        { fit: { eles: neighborhood, padding: 80 } },
        { duration: reducedMotion ? 0 : 350, easing: 'ease-out' },
      );
    });

    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        onSelect?.(null);
        cy.elements().removeClass('dimmed');
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- mount-once by design; data updates flow through the effect below.
  }, [onSelect, reducedMotion]);

  // Refresh transitions: diff the elements in place and let fcose glide
  // the topology to its new shape (randomize=false keeps continuity), so
  // a 30-second poll reads as the graph *evolving* rather than resetting.
  const mountedOnceRef = useRef(false);
  useEffect(() => {
    if (!mountedOnceRef.current) {
      // Mount already laid these elements out; a second pass here would
      // double-run the simulation on first paint.
      mountedOnceRef.current = true;
      return;
    }
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().remove();
      cy.add(buildElements(graph));
    });
    cy.layout(fcoseLayout(!reducedMotion, false)).run();
  }, [graph, reducedMotion]);

  return <div ref={containerRef} className="h-full w-full" />;
}

// ─── MITRE heatmap ────────────────────────────────────────────────────────────

const FALLBACK_TACTICS = [
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Exfiltration',
  'Command and Control',
  'Impact',
];

function buildDemoCoverage(): MitreCoverage {
  const cells = FALLBACK_TACTICS.flatMap((tactic, ti) =>
    Array.from({ length: 6 }, (_, ri) => {
      const detections = ((ti * 7 + ri * 3 + 5) % 9);
      return {
        techniqueId: `T${1000 + ti * 10 + ri}`,
        techniqueName: `Technique ${ti + 1}.${ri + 1}`,
        tactic,
        detections,
        alerts: detections * (1 + ((ti + ri) % 4)),
        intensity: Math.min(1, detections / 8),
      };
    }),
  );
  return {
    tactics: FALLBACK_TACTICS,
    cells,
    generatedAt: '2026-05-06T12:00:00Z',
  };
}

function MitreHeatmap({ coverage }: { coverage: MitreCoverage }) {
  const grouped = useMemo(() => {
    const map = new Map<string, MitreCoverage['cells']>();
    for (const tactic of coverage.tactics) map.set(tactic, []);
    for (const cell of coverage.cells) {
      const list = map.get(cell.tactic) ?? [];
      list.push(cell);
      map.set(cell.tactic, list);
    }
    // Sort each column by intensity descending so the hot stuff bubbles up.
    for (const [k, v] of map)
      map.set(
        k,
        v.sort((a, b) => b.intensity - a.intensity),
      );
    return map;
  }, [coverage]);

  return (
    <div className="overflow-x-auto">
      <div
        className="grid gap-3 min-w-[1000px]"
        style={{
          gridTemplateColumns: `repeat(${coverage.tactics.length}, minmax(0, 1fr))`,
        }}
      >
        {coverage.tactics.map((tactic) => (
          <div key={tactic} className="flex flex-col gap-1">
            <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1 truncate">
              {tactic}
            </div>
            {(grouped.get(tactic) ?? []).map((cell) => {
              const a = 0.18 + cell.intensity * 0.72;
              return (
                <div
                  key={cell.techniqueId}
                  title={`${cell.techniqueId} ${cell.techniqueName} — ${cell.detections} detections / ${cell.alerts} alerts`}
                  className={clsx(
                    'rounded px-2 py-1.5 text-[10px] font-medium border border-white/5 hover:border-white/30 transition-colors cursor-default',
                    cell.detections === 0
                      ? 'text-slate-500'
                      : 'text-white',
                  )}
                  style={{
                    backgroundColor:
                      cell.detections === 0
                        ? 'rgba(148,163,184,0.05)'
                        : `rgba(239,68,68,${a})`,
                  }}
                >
                  <div className="truncate">{cell.techniqueId}</div>
                  <div className="truncate text-[9px] opacity-70">
                    {cell.techniqueName}
                  </div>
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Main view ────────────────────────────────────────────────────────────────

/**
 * Match `?entity=` against a loaded node.
 *
 * Accepts both the `host:WIN-DC01` form the Investigation Rail and federated
 * search emit, and a bare `WIN-DC01`, because `HuntView`'s existing pivot
 * sends the bare value. The type half is used as a hint rather than a
 * requirement: an operator who pastes `ip:10.0.0.7` should still land on the
 * node if the graph happens to label it differently.
 */
export function findNodeForEntityParam(
  nodes: readonly GraphNode[],
  entity: string | null,
): GraphNode | null {
  if (!entity) return null;
  const raw = entity.trim();
  if (raw === '') return null;

  const sep = raw.indexOf(':');
  const value = (sep > 0 ? raw.slice(sep + 1) : raw).trim().toLowerCase();
  if (value === '') return null;

  return (
    nodes.find((n) => n.id.toLowerCase() === value) ??
    nodes.find((n) => n.label.toLowerCase() === value) ??
    null
  );
}

export function AttackGraphView() {
  const searchParams = useSearchParams();
  const entityParam = searchParams?.get('entity') ?? null;

  /**
   * Selection is derived from `?entity=` until the analyst picks for
   * themselves, then their choice wins.
   *
   * The wrapper object is what distinguishes "has not chosen yet" (`null`)
   * from "explicitly dismissed the panel" (`{ node: null }`); collapsing
   * those would make the deep-linked node reappear every time the 30-second
   * graph refresh landed.
   *
   * Deriving rather than syncing in an effect also keeps the deep link
   * working when the parameter is present on first render but the nodes
   * arrive with the fetch, which is the normal case.
   */
  const [override, setOverride] = useState<{ node: GraphNode | null } | null>(null);

  /**
   * Traversal depth, and the one thing an analyst can do about a truncated
   * graph from here.
   *
   * It is part of the SWR key rather than an argument closed over by the
   * fetcher, because a key that does not change is a fetch that does not
   * happen: the control would move the number, re-render, and show the same
   * cached graph. Narrowing that silently does nothing is worse than no
   * control at all — it tells the analyst they have seen a smaller, complete
   * picture when they are still looking at the truncated one.
   */
  const [depth, setDepth] = useState(DEFAULT_DEPTH);

  const graphState = useSWR<AttackGraph>(
    ['attack-graph', depth],
    async () => {
      try {
        return await graphApi.getOverview({ depth });
      } catch (err) {
        // "So the UI is always alive" meant a fabricated attack graph — named
        // hosts, users and edges — rendered as the tenant's real estate
        // whenever the graph backend was down. Re-throw so SWR surfaces the
        // error; only the hosted demo substitutes sample topology.
        if (canUseDemoData()) return DEMO_GRAPH;
        throw err;
      }
    },
    { revalidateOnFocus: false, refreshInterval: 30_000 },
  );

  /** Any failure, so the "auto-refreshes every 30s" line is not promised
   *  while nothing is in fact being refreshed. */
  const graphUnavailable = Boolean(graphState.error);

  const mitreState = useSWR<MitreCoverage>(
    'mitre-coverage',
    async () => {
      try {
        return await graphApi.getMitreCoverage();
      } catch (err) {
        // Fabricated coverage is the worst kind to invent: it tells a customer
        // which techniques they can detect.
        if (canUseDemoData()) return buildDemoCoverage();
        throw err;
      }
    },
    { revalidateOnFocus: false, refreshInterval: 60_000 },
  );

  const graph = graphState.data;
  const mitre = mitreState.data;

  const entityMatch = useMemo(
    () => findNodeForEntityParam(graph?.nodes ?? [], entityParam),
    [graph?.nodes, entityParam],
  );
  const selected = override ? override.node : entityMatch;
  const setSelected = (node: GraphNode | null) => setOverride({ node });

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-2">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-semibold text-white">Attack Graph</h1>
            <p className="text-sm text-slate-400">
              Live identity, asset, and ATT&amp;CK relationships across your
              telemetry.
            </p>
          </div>
          <div className="text-xs text-slate-500" suppressHydrationWarning>
            {graph
              ? `Generated ${new Date(graph.generatedAt).toLocaleTimeString()}`
              : ''}
          </div>
        </div>
      </header>

      {/* Graph panel */}
      <section className="rounded-xl bg-slate-900/60 border border-white/5 overflow-hidden">
        {/*
          Above the canvas, and only when the response says so. The three
          existing states are deliberately untouched: an empty tenant still
          reads as empty, an unreachable backend still names the endpoint and
          the status, and neither of those is a truncation — a graph that
          could not be loaded has no size to report.
        */}
        {graph?.truncated ? (
          <TruncationNotice
            nodeCount={graph.nodes.length}
            edgeCount={graph.edges.length}
            nodeLimit={graph.nodeLimit}
            edgeLimit={graph.edgeLimit}
            depth={depth}
            onNarrow={setDepth}
          />
        ) : null}
        <div className="grid lg:grid-cols-[1fr_320px]">
          <div className="relative h-[560px] bg-[#0a1120]">
            {graphState.isLoading ? (
              <div className="p-6 space-y-3">
                <Skeleton className="h-4 w-40" />
                <Skeleton className="h-[480px] w-full rounded-lg" />
              </div>
            ) : isCapabilityAbsent(graphState.error) ? (
              // Neo4j is a `full`-profile service. A CORE deployment gets a
              // 503 here, and the generic error offered "Try again" — the
              // one action guaranteed not to work — over a condition that
              // is a deployment choice rather than a fault.
              <div className="p-6">
                <CapabilityUnavailable
                  capability="The entity graph"
                  service="Neo4j"
                  detail={graphState.error}
                />
              </div>
            ) : graphState.error ? (
              <div className="p-6">
                <ErrorState
                  title="Couldn't load graph"
                  error={graphState.error}
                  onRetry={() => graphState.mutate()}
                />
              </div>
            ) : graph && graph.nodes.length > 0 ? (
              <GraphCanvas graph={graph} onSelect={setSelected} />
            ) : (
              <div className="p-6">
                <EmptyState
                  title="No graph yet"
                  description="Start ingesting events with `pnpm demo:produce` to populate the attack graph."
                />
              </div>
            )}

            {/* Legend */}
            <div className="absolute bottom-3 left-3 flex flex-wrap gap-2 text-[10px] uppercase tracking-wider text-slate-300 bg-slate-900/80 backdrop-blur-sm rounded-lg p-2 border border-white/10">
              {(
                [
                  'host',
                  'user',
                  'ip',
                  'process',
                  'technique',
                  'alert',
                ] as GraphNodeKind[]
              ).map((kind) => (
                <span
                  key={kind}
                  className="inline-flex items-center gap-1.5"
                >
                  <span
                    className="inline-block h-2.5 w-2.5 rounded-full"
                    style={{ backgroundColor: KIND_COLORS[kind] }}
                  />
                  {kind}
                </span>
              ))}
            </div>
          </div>

          {/* Side panel */}
          <aside className="border-l border-white/5 bg-slate-900/80 p-4 text-sm">
            <h2 className="text-xs uppercase tracking-wider text-slate-400 mb-3">
              {selected ? 'Selected entity' : 'How to read this'}
            </h2>
            {selected ? (
              <div className="space-y-3">
                <div>
                  <div className="text-xs text-slate-500">{selected.kind}</div>
                  <div className="text-base font-medium text-white truncate">
                    {selected.label}
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded bg-slate-800/60 px-2 py-1.5">
                    <div className="text-slate-500">Risk</div>
                    <div className="text-white font-medium">
                      {selected.riskScore ?? '—'}
                    </div>
                  </div>
                  <div className="rounded bg-slate-800/60 px-2 py-1.5">
                    <div className="text-slate-500">Severity</div>
                    <div className="text-white font-medium">
                      {selected.severity ?? '—'}
                    </div>
                  </div>
                </div>
                <button
                  className="w-full text-xs px-3 py-2 rounded bg-blue-500/20 text-blue-300 hover:bg-blue-500/30 border border-blue-500/30"
                  onClick={() => setSelected(null)}
                >
                  Clear selection
                </button>
              </div>
            ) : (
              <ul className="space-y-2 text-xs text-slate-400 leading-relaxed">
                <li>
                  <span className="text-white font-medium">Click</span> any node
                  to inspect its risk score and attributes.
                </li>
                <li>
                  Edges show how identities, assets, processes and ATT&amp;CK
                  techniques relate.
                </li>
                {/* Only while it can. Promising a 30-second refresh on a
                    deployment with no Neo4j is a promise the page cannot
                    keep, and it sat directly under the failure notice. */}
                {graphUnavailable ? (
                  <li>
                    Live refresh is paused: the graph service is not answering,
                    so nothing on this panel is being updated.
                  </li>
                ) : (
                  <li>
                    The graph auto-refreshes every 30s as new events arrive
                    through the ingest service.
                  </li>
                )}
              </ul>
            )}
          </aside>
        </div>
      </section>

      {/* MITRE heatmap */}
      <section className="rounded-xl bg-slate-900/60 border border-white/5 p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-lg font-semibold text-white">
              MITRE ATT&amp;CK Coverage
            </h2>
            <p className="text-xs text-slate-400">
              Detection density across tactics. Brighter cells mean more
              detections firing on that technique.
            </p>
          </div>
          <div className="text-xs text-slate-500" suppressHydrationWarning>
            {mitre
              ? `Updated ${new Date(mitre.generatedAt).toLocaleTimeString()}`
              : ''}
          </div>
        </div>

        {mitreState.isLoading ? (
          <Skeleton className="h-64 w-full rounded-lg" />
        ) : isCapabilityAbsent(mitreState.error) ? (
          <CapabilityUnavailable
            capability="ATT&CK coverage from the graph"
            service="Neo4j"
            detail={mitreState.error}
          />
        ) : mitreState.error ? (
          <ErrorState
            title="Couldn't load MITRE coverage"
            error={mitreState.error}
            onRetry={() => mitreState.mutate()}
          />
        ) : mitre && mitre.cells.length > 0 ? (
          <MitreHeatmap coverage={mitre} />
        ) : (
          <EmptyState
            title="No coverage data"
            description="Once detections start firing, this heatmap lights up by tactic."
          />
        )}
      </section>
    </div>
  );
}
