/**
 * Critical-path derivation for the attack graph (UI program Phase 1).
 *
 * The glow is a *measurement* surface: an edge glows because the response's
 * own risk scores put both endpoints at 80+, or because it touches a
 * critical alert — and a tenant with neither gets no glow at all.
 */

import { describe, expect, it } from 'vitest';
import type { AttackGraph } from '@/lib/api';
import { criticalPathEdgeIds } from './AttackGraphView';

const GRAPH: AttackGraph = {
  generatedAt: '2026-12-01T00:00:00Z',
  nodes: [
    { id: 'host:hot', label: 'hot-host', kind: 'host', riskScore: 92 },
    { id: 'ip:hot', label: 'hot-ip', kind: 'ip', riskScore: 88 },
    { id: 'user:cool', label: 'cool-user', kind: 'user', riskScore: 12 },
    { id: 'alert:crit', label: 'Critical alert', kind: 'alert', severity: 'critical' },
    { id: 'alert:low', label: 'Low alert', kind: 'alert', severity: 'low' },
  ],
  edges: [
    { id: 'both-hot', source: 'host:hot', target: 'ip:hot', label: 'beacon' },
    { id: 'one-cool', source: 'host:hot', target: 'user:cool', label: 'auth' },
    { id: 'to-critical', source: 'user:cool', target: 'alert:crit', label: 'triggered' },
    { id: 'to-low', source: 'user:cool', target: 'alert:low', label: 'triggered' },
  ],
};

describe('criticalPathEdgeIds', () => {
  it('marks edges whose endpoints are both high-risk', () => {
    expect(criticalPathEdgeIds(GRAPH).has('both-hot')).toBe(true);
  });

  it('marks edges that touch a critical alert, even off a cool node', () => {
    expect(criticalPathEdgeIds(GRAPH).has('to-critical')).toBe(true);
  });

  it('leaves ordinary edges alone', () => {
    const ids = criticalPathEdgeIds(GRAPH);
    expect(ids.has('one-cool')).toBe(false);
    expect(ids.has('to-low')).toBe(false);
  });

  it('glows nothing on a quiet graph', () => {
    const quiet: AttackGraph = {
      generatedAt: GRAPH.generatedAt,
      nodes: GRAPH.nodes.map((n) => ({ ...n, riskScore: 10, severity: 'low' })),
      edges: GRAPH.edges,
    };
    expect(criticalPathEdgeIds(quiet).size).toBe(0);
  });
});
