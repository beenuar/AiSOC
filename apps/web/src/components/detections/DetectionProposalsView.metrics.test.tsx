/**
 * Depth 3.7's console half: the proposals queue shows the loop's own
 * numbers and the ranked reasons to start.
 *
 * Honesty contract pinned here:
 *   1. A metric whose denominator is empty renders "not measured" with the
 *      backend's reason — never 0.0% (which reads as "all rejected").
 *   2. Measured values render with their denominators beside them.
 *   3. Gap → proposal always renders as not measured (no gap-first-seen
 *      exists to measure from) — a tile, not an omission.
 *   4. The gaps panel renders ranked rows from coverage-gaps, and its
 *      empty state uses the backend's own note (an empty list must not
 *      read as "fully covered").
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

import { DetectionProposalsView } from './DetectionProposalsView';

/** Fresh SWR cache per render — without it the first test's resolved keys
 * are served to every later render and the fetcher mocks never fire. */
function mount() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <DetectionProposalsView />
    </SWRConfig>,
  );
}

const listMock = vi.hoisted(() => vi.fn());
const metricsMock = vi.hoisted(() => vi.fn());
const gapsMock = vi.hoisted(() => vi.fn());

vi.mock('@/lib/api', () => ({
  __esModule: true,
  detectionProposalsApi: {
    list: listMock,
    metrics: metricsMock,
    coverageGaps: gapsMock,
  },
}));

const NOT_MEASURED_METRICS = {
  proposals_total: 0,
  by_status: {},
  acceptance: { accepted: 0, rejected: 0, decided: 0, rate: null, not_measured: 'no proposal has been decided yet' },
  decision_latency_hours: { decided: 0, median: null, p90: null, not_measured: 'no decided proposal carries both timestamps' },
  backtest_noise: { proposals_with_backtest: 0, median_hit_rate: null, max_hit_rate: null, not_measured: 'no proposal has run a backtest' },
  gap_to_proposal: { not_measured: 'not measured: coverage gaps are computed live and no gap-first-seen is recorded anywhere.' },
};

const MEASURED_METRICS = {
  proposals_total: 6,
  by_status: { approved: 2, rejected: 1, proposed: 3 },
  acceptance: { accepted: 2, rejected: 1, decided: 3, rate: 0.6667 },
  decision_latency_hours: { decided: 3, median: 4.0, p90: 12.0 },
  backtest_noise: { proposals_with_backtest: 2, median_hit_rate: 0.205, max_hit_rate: 0.4 },
  gap_to_proposal: { not_measured: 'not measured: no gap-first-seen is recorded anywhere.' },
};

beforeEach(() => {
  listMock.mockReset().mockResolvedValue([]);
  metricsMock.mockReset();
  gapsMock.mockReset().mockResolvedValue({
    connected_connectors: ['okta'],
    gaps: [
      {
        kind: 'uncovered_family',
        connector_id: 'okta',
        product: 'okta',
        family: 'api-behaviour',
        executable_rules: 67,
        rank: 21,
        reason: "No rule in the 'api-behaviour' family declares product 'okta', which okta emits.",
      },
    ],
    total_gaps: 1,
    note: 'Gaps are ranked only for connectors this tenant has enabled.',
  });
});

describe('ProposalMetricsStrip', () => {
  it('renders not-measured with the reason when nothing has been decided', async () => {
    metricsMock.mockResolvedValue(NOT_MEASURED_METRICS);
    mount();

    const strip = await screen.findByTestId('proposal-metrics');
    expect(strip.textContent).toContain('not measured');
    expect(strip.textContent).toContain('no proposal has been decided yet');
    expect(strip.textContent).toContain('no proposal has run a backtest');
    // Never a fabricated zero.
    expect(strip.textContent).not.toContain('0.0%');
  });

  it('renders measured figures with their denominators', async () => {
    metricsMock.mockResolvedValue(MEASURED_METRICS);
    mount();

    const strip = await screen.findByTestId('proposal-metrics');
    expect(strip.textContent).toContain('66.7%');
    expect(strip.textContent).toContain('2 accepted / 3 decided');
    expect(strip.textContent).toContain('4h median');
    expect(strip.textContent).toContain('p90 12h over 3 decided');
    expect(strip.textContent).toContain('2 backtested');
    // The unmeasurable one still renders as a labelled tile.
    expect(strip.textContent).toContain('Gap → proposal');
    expect(strip.textContent).toContain('no gap-first-seen');
  });
});

describe('CoverageGapsPanel', () => {
  it('renders ranked gap rows with the editor link', async () => {
    metricsMock.mockResolvedValue(NOT_MEASURED_METRICS);
    mount();

    const panel = await screen.findByTestId('coverage-gaps');
    expect(panel.textContent).toContain('api-behaviour');
    expect(panel.textContent).toContain("declares product 'okta'");
    expect(screen.getByRole('link', { name: 'Open rule editor' })).toBeTruthy();
  });

  it('uses the backend note as the empty state, never "fully covered"', async () => {
    metricsMock.mockResolvedValue(NOT_MEASURED_METRICS);
    gapsMock.mockResolvedValue({
      connected_connectors: [],
      gaps: [],
      total_gaps: 0,
      note: 'Gaps are ranked only for connectors this tenant has enabled. An empty list means nothing is connected.',
    });
    mount();

    const panel = await screen.findByTestId('coverage-gaps');
    expect(panel.textContent).toContain('nothing is connected');
  });
});
