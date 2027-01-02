/**
 * FunnelKpiBar / EfficiencyReport / PipelineHealth — rendering smoke tests.
 *
 * The three components are the v1.5 SOC console parity widgets (PR-3). They
 * are thin presentation layers over `GET /api/v1/metrics/funnel` and
 * `GET /api/v1/health/pipeline`, but they encode a handful of behaviors the
 * analyst experience depends on:
 *
 *   1. FunnelKpiBar — colors deltas by direction *and* by metric semantics:
 *      positive Δ on MTTD / Analyst Queue is bad (red), positive Δ on Events
 *      / Alerts is good (green). We pin both directions.
 *   2. EfficiencyReport — clamps the bar fill to 0..1 and renders the MITRE
 *      coverage as "covered/total · pct%".
 *   3. PipelineHealth — surfaces the per-stage status dot (`green | yellow |
 *      red | unknown`) and the worst-status badge at the top.
 *
 * SWR is mocked at the module boundary so each test can control the loading /
 * error / data states without touching the real fetcher.
 *
 * Author: Beenu Arora <beenu@cyble.com>
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';

const swrData = vi.hoisted(() => new Map<string, unknown>());
const swrErrors = vi.hoisted(() => new Map<string, unknown>());
const swrLoading = vi.hoisted(() => new Set<string>());

vi.mock('swr', () => ({
  __esModule: true,
  default: (key: unknown) => {
    const k = typeof key === 'string' ? key : JSON.stringify(key);
    if (swrLoading.has(k)) {
      return { data: undefined, error: undefined, isLoading: true };
    }
    return {
      data: swrData.get(k),
      error: swrErrors.get(k),
      isLoading: false,
    };
  },
}));

vi.mock('@/lib/api', () => ({
  __esModule: true,
  metricsApi: {
    getFunnel: vi.fn(),
    getPipelineHealth: vi.fn(),
  },
}));

// Import the components *after* the mocks so the module-level useSWR is
// bound to our stub.
import { FunnelKpiBar } from './FunnelKpiBar';
import { EfficiencyReport } from './EfficiencyReport';
import { PipelineHealth } from './PipelineHealth';

const FUNNEL_KEY = 'funnel-metrics:24h';
const PIPELINE_KEY = 'pipeline-health';

const SAMPLE_FUNNEL = {
  period: '24h' as const,
  events_of_interest: 1_234,
  correlation_instances: 87,
  alerts_generated: 42,
  signal_to_noise: 0.83,
  mttd_seconds: 480,
  analyst_queue_depth: 9,
  correlation_efficiency: 0.48,
  alert_yield: 0.034,
  mitre_coverage: { covered: 42, total: 201, ratio: 0.209 },
  // Percentages, which is what `_pct_delta` returns: it multiplies by 100 and
  // rounds before the value leaves the API. These used to be `0.12`-shaped
  // fractions the backend has never emitted, and the component multiplied by
  // 100 a second time -- so fixture and defect agreed, the pair passed, and
  // the dashboard rendered `-9375%`.
  deltas: {
    events_of_interest: 12.0,
    correlation_instances: 5.0,
    alerts_generated: -8.0,
    signal_to_noise: 2.0,
    mttd_seconds: -15.0,
    analyst_queue_depth: 20.0,
  },
  generated_at: '2026-05-13T10:00:00Z',
};

/**
 * Shaped like what `services/api/app/api/v1/endpoints/health.py` actually
 * emits, which the previous fixture was not: it gave `ingest` a p95 of 120
 * and `correlate` a p95 of 600, and both are hardcoded `0.0` in the endpoint
 * because neither is instrumented. Grading the component against numbers the
 * backend cannot produce is why `< 1 ms` and `0%` under a "Live" header
 * passed every test here.
 *
 * `unmeasured` is the endpoint's own declaration of which cells are
 * placeholders.
 */
const SAMPLE_PIPELINE = {
  overall_status: 'yellow' as const,
  stages: [
    { stage: 'ingest' as const, backlog: 0, p95_latency_ms: 0, error_rate: 0, status: 'green' as const, unmeasured: ['p95_latency_ms'] },
    { stage: 'normalize' as const, backlog: 5, p95_latency_ms: 200, error_rate: 0, status: 'green' as const, unmeasured: ['backlog', 'error_rate'] },
    { stage: 'fuse' as const, backlog: 42, p95_latency_ms: 1_800, error_rate: 0.03, status: 'yellow' as const },
    { stage: 'correlate' as const, backlog: 12, p95_latency_ms: 0, error_rate: 0, status: 'green' as const, unmeasured: ['p95_latency_ms', 'error_rate'] },
    { stage: 'alert' as const, backlog: 3, p95_latency_ms: 300, error_rate: 0, status: 'green' as const, unmeasured: ['error_rate'] },
  ],
  generated_at: '2026-05-13T10:00:00Z',
};

describe('FunnelKpiBar', () => {
  beforeEach(() => {
    swrData.clear();
    swrErrors.clear();
    swrLoading.clear();
  });

  it('renders "no baseline" when the API reports a null delta', () => {
    // Previous window empty -> API returns null (not a dressed-up 0.0, and
    // never the double-scaled -9375% of the old fraction*100 rendering bug).
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      deltas: { ...SAMPLE_FUNNEL.deltas, events_of_interest: null },
    });
    render(<FunnelKpiBar period="24h" />);
    expect(screen.getByText('no baseline')).toBeInTheDocument();
  });

  it('says a count that fell to zero went quiet, not that it dropped 100%', () => {
    // A reviewer's VM had been off the day before; the tile read "-100%" in
    // red, which looks like an alarm. Zero today after a non-empty yesterday is
    // "none in the last 24h", and it is not good or bad on its own.
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      events_of_interest: 0,
      deltas: { ...SAMPLE_FUNNEL.deltas, events_of_interest: -100 },
    });
    render(<FunnelKpiBar period="24h" />);
    const quiet = screen.getByText('none in the last 24h');
    expect(quiet).toBeInTheDocument();
    expect(quiet.className).not.toMatch(/red/);
    expect(screen.queryByText('−100%')).not.toBeInTheDocument();
  });

  it('keeps a lower-is-better tile falling to zero as a green -100%', () => {
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      analyst_queue_depth: 0,
      deltas: { ...SAMPLE_FUNNEL.deltas, analyst_queue_depth: -100 },
    });
    render(<FunnelKpiBar period="24h" />);
    expect(screen.getByText('−100%').className).toMatch(/green/);
  });

  it('renders six tiles with formatted values and signed deltas', () => {
    swrData.set(FUNNEL_KEY, SAMPLE_FUNNEL);
    render(<FunnelKpiBar period="24h" />);

    expect(screen.getByText(/Operations Funnel/i)).toBeInTheDocument();
    // 1.2k for 1234 (k abbreviation), 87 raw, 42 raw, 83% S/N, 8m MTTD, 9 queue.
    expect(screen.getByText('1.2k')).toBeInTheDocument();
    expect(screen.getByText('87')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText('83%')).toBeInTheDocument();
    expect(screen.getByText('8m')).toBeInTheDocument();
    expect(screen.getByText('9')).toBeInTheDocument();

    // Positive Δ on EOI / alerts means up; negative on alerts is shown with a minus.
    expect(screen.getByText('+12%')).toBeInTheDocument();
    expect(screen.getByText('−8%')).toBeInTheDocument();
  });

  it('renders a large real delta at its true magnitude', () => {
    // The reproduction, with the numbers the defect was found on: a tenant
    // whose events-of-interest fell from 160 to 10 gets `_pct_delta` =
    // -93.75, which rendered as `−9375%`. Four significant figures of
    // nonsense on the first tile of the dashboard.
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      deltas: { ...SAMPLE_FUNNEL.deltas, events_of_interest: -93.75 },
    });
    render(<FunnelKpiBar period="24h" />);

    expect(screen.getByText('−94%')).toBeInTheDocument();
    expect(screen.queryByText('−9375%')).not.toBeInTheDocument();
  });

  it('does not rescale a small delta that happens to look like a fraction', () => {
    // Scale comes from the contract, never the magnitude. A real +1% delta
    // and a fraction of 1.0 are the same number, so any renderer deciding
    // "this is small, it must be a fraction" is right until it is not.
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      deltas: { ...SAMPLE_FUNNEL.deltas, events_of_interest: 1.0 },
    });
    render(<FunnelKpiBar period="24h" />);

    expect(screen.getByText('+1%')).toBeInTheDocument();
    expect(screen.queryByText('+100%')).not.toBeInTheDocument();
  });

  it('renders a ratio over an empty denominator as not measured, not 0%', () => {
    // The live reproduction: nine alerts, every one abstained on, nobody
    // acknowledged anything. The strip published "Signal / Noise 0%" and
    // "MTTD 0s" on the same screen as a SOC card reading "MTTD — not
    // measured · no closures in 7d".
    //
    // Asserted on first paint with data present, not on an error branch:
    // the error branch runs before the tiles do, so a check there cannot
    // see what a populated response renders.
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      signal_to_noise: 0.0,
      signal_to_noise_sample_count: 0,
      mttd_seconds: 0.0,
      mttd_sample_count: 0,
    });
    render(<FunnelKpiBar period="24h" />);

    expect(screen.queryByText('0%')).not.toBeInTheDocument();
    expect(screen.queryByText('0s')).not.toBeInTheDocument();
    expect(screen.getByText(/no decided verdicts/)).toBeInTheDocument();
    expect(screen.getByText(/no acknowledged alerts/)).toBeInTheDocument();
  });

  it('still renders a measured figure when the denominator is real', () => {
    // The positive control. A tile that said "not measured" whatever
    // arrived would pass the test above and publish nothing.
    swrData.set(FUNNEL_KEY, {
      ...SAMPLE_FUNNEL,
      signal_to_noise_sample_count: 12,
      mttd_sample_count: 7,
    });
    render(<FunnelKpiBar period="24h" />);

    expect(screen.getByText('83%')).toBeInTheDocument();
    expect(screen.getByText('8m')).toBeInTheDocument();
    expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
  });

  it('leaves the tile alone when the server sends no denominator at all', () => {
    // An older API sends neither count. Blanking every tile on an upgrade
    // path would be a worse failure than the one being fixed.
    swrData.set(FUNNEL_KEY, SAMPLE_FUNNEL);
    render(<FunnelKpiBar period="24h" />);

    expect(screen.getByText('83%')).toBeInTheDocument();
    expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
  });

  it('shows skeleton tiles while loading', () => {
    swrLoading.add(FUNNEL_KEY);
    render(<FunnelKpiBar period="24h" />);
    expect(screen.getByText(/Operations Funnel/i)).toBeInTheDocument();
    // Six labels still render even in the skeleton state.
    expect(screen.getByText('Events of Interest')).toBeInTheDocument();
    expect(screen.getByText('MTTD')).toBeInTheDocument();
  });

  it('renders a graceful error message when the funnel call fails', () => {
    swrErrors.set(FUNNEL_KEY, new Error('boom'));
    swrData.set(FUNNEL_KEY, SAMPLE_FUNNEL); // present but error takes precedence
    render(<FunnelKpiBar period="24h" />);
    expect(screen.getByText(/Funnel metrics unavailable/i)).toBeInTheDocument();
  });
});

describe('EfficiencyReport', () => {
  beforeEach(() => {
    swrData.clear();
    swrErrors.clear();
    swrLoading.clear();
  });

  it('renders correlation efficiency, alert yield, and MITRE coverage', () => {
    swrData.set(FUNNEL_KEY, SAMPLE_FUNNEL);
    render(<EfficiencyReport period="24h" />);

    expect(screen.getByText(/Efficiency Report/i)).toBeInTheDocument();
    // 0.48 → 48%, 0.034 → 3.4%, coverage "42/201 · 20.9%".
    expect(screen.getByText('48%')).toBeInTheDocument();
    expect(screen.getByText('3.4%')).toBeInTheDocument();
    expect(screen.getByText(/42\/201/)).toBeInTheDocument();
  });

  it('falls back to a helpful empty state when the call errors', () => {
    swrErrors.set(FUNNEL_KEY, new Error('boom'));
    render(<EfficiencyReport period="24h" />);
    expect(screen.getByText(/Efficiency metrics unavailable/i)).toBeInTheDocument();
  });
});

describe('PipelineHealth', () => {
  beforeEach(() => {
    swrData.clear();
    swrErrors.clear();
    swrLoading.clear();
  });

  it('renders all five pipeline stages with formatted latency + backlog', () => {
    swrData.set(PIPELINE_KEY, SAMPLE_PIPELINE);
    render(<PipelineHealth />);

    // Each stage card has a unique subtitle — use those to assert the
    // five-card rail is present without colliding with the header subtitle.
    expect(screen.getByText('Connector → raw events')).toBeInTheDocument();
    expect(screen.getByText('OCSF mapping')).toBeInTheDocument();
    expect(screen.getByText('Alert fusion')).toBeInTheDocument();
    expect(screen.getByText('Cross-source correlation')).toBeInTheDocument();
    expect(screen.getByText('Final alert emission')).toBeInTheDocument();

    // Formatted values: backlog 42, p95 1.8s, error 3% on the "fuse" stage.
    expect(screen.getByText('1.8 s')).toBeInTheDocument();
    expect(screen.getByText('3%')).toBeInTheDocument();
  });

  it('surfaces the unavailable badge when the pipeline call errors', () => {
    swrErrors.set(PIPELINE_KEY, new Error('boom'));
    render(<PipelineHealth />);
    // Header keeps the title; the live/unavailable indicator flips to
    // "unavailable" without the rest of the rail throwing.
    expect(screen.getByText('Pipeline Health')).toBeInTheDocument();
    expect(screen.getByText('unavailable')).toBeInTheDocument();
  });

  // `health.py`: "The SOC Console UI renders zeros as 'n/a' pills rather than
  // zero-bars so operators don't read absence as 'all good'." These are that
  // promise, asserted.
  it('does not call the correlate observation a backlog', () => {
    // "Backlog 7" told an operator seven items were queued; the seven were
    // alerts that had each absorbed exactly one event. The count is still
    // published — under a sentence that says what it counts.
    swrData.set(PIPELINE_KEY, {
      ...SAMPLE_PIPELINE,
      stages: SAMPLE_PIPELINE.stages.map((s) =>
        s.stage === 'correlate'
          ? {
              ...s,
              backlog: 0,
              unmeasured: ['backlog', 'p95_latency_ms', 'error_rate'],
              detail: '7 of 9 alerts absorbed exactly one event',
            }
          : s,
      ),
    });

    render(<PipelineHealth />);

    expect(screen.getByText('7 of 9 alerts absorbed exactly one event')).toBeInTheDocument();
  });

  it('renders a cell the endpoint could not measure as n/a, not as a number', () => {
    swrData.set(PIPELINE_KEY, SAMPLE_PIPELINE);
    render(<PipelineHealth />);

    // Four stages declare an unmeasured cell; six cells in total.
    expect(screen.getAllByText('n/a')).toHaveLength(6);
    // The reassuring readings those placeholder zeros used to produce are
    // gone. `ingest.error_rate` really is measured (unhealthy/enabled), so
    // exactly one genuine `0%` remains — an over-eager n/a would be the same
    // defect pointing the other way.
    expect(screen.queryByText('< 1 ms')).not.toBeInTheDocument();
    expect(screen.getAllByText('0%')).toHaveLength(1);
  });

  it('still renders a measured zero as zero', () => {
    swrData.set(PIPELINE_KEY, {
      ...SAMPLE_PIPELINE,
      stages: [{ stage: 'ingest' as const, backlog: 0, p95_latency_ms: 0, error_rate: 0, status: 'green' as const }],
    });
    render(<PipelineHealth />);
    // Nothing declared unmeasured, so a genuine zero must survive: an
    // over-eager n/a would be the same defect pointing the other way.
    expect(screen.getByText('0%')).toBeInTheDocument();
    expect(screen.getByText('< 1 ms')).toBeInTheDocument();
    expect(screen.queryByText('n/a')).not.toBeInTheDocument();
  });

  // FIRST PAINT. The error branch runs before any data arrives, so a header
  // that reads "Live" whenever `error` is falsy asserts liveness before a
  // single byte has been received. This is the case the suite never had.
  it('does not claim Live before the first response arrives', () => {
    swrLoading.add(PIPELINE_KEY);
    render(<PipelineHealth />);
    expect(screen.queryByText('Live')).not.toBeInTheDocument();
    expect(screen.getByText('Loading…')).toBeInTheDocument();
  });

  it('claims Live only once data has arrived', () => {
    swrData.set(PIPELINE_KEY, SAMPLE_PIPELINE);
    render(<PipelineHealth />);
    expect(screen.getByText('Live')).toBeInTheDocument();
  });

  it('marks a stage missing from a successful response rather than loading it forever', () => {
    swrData.set(PIPELINE_KEY, { ...SAMPLE_PIPELINE, stages: SAMPLE_PIPELINE.stages.slice(0, 4) });
    render(<PipelineHealth />);
    expect(screen.getByText('not reported')).toBeInTheDocument();
  });
});
