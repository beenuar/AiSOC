import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import type { FeedValueReport } from '@/lib/api';

const feedValue = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, threatIntelApi: { ...actual.threatIntelApi, feedValue: (d: number) => feedValue(d) } };
});

import { FeedValuePanel } from './FeedValuePanel';

const base = {
  subscribed: true,
  indicators_marked_false_positive: 0,
  alerts_decided: 0,
  last_indicator_at: '2026-12-31T08:00:00+00:00',
  days_since_last_indicator: 0,
  freshness: 'fresh' as const,
  last_polled_at: null,
};

function report(feeds: FeedValueReport['feeds']): FeedValueReport {
  return {
    window_days: 30,
    stale_after_days: 7,
    min_decided_for_precision: 5,
    attribution_note: 'from the indicator store',
    feeds,
  };
}

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <FeedValuePanel />
    </SWRConfig>,
  );
}

describe('FeedValuePanel', () => {
  beforeEach(() => feedValue.mockReset());

  it('shows a measured precision and the suggestion with its reason', async () => {
    feedValue.mockResolvedValue(
      report([
        {
          ...base,
          source: 'feed-good',
          indicators: 3,
          alerts_matched: 6,
          alerts_confirmed: 5,
          alerts_noise: 1,
          precision: 0.833,
          precision_note: '5 of 6 decided matches were true positives',
          suggestion: 'keep',
          reason: 'precision 83% over 6 decided matches',
        },
      ]),
    );
    renderPanel();
    expect(await screen.findByText('83%')).toBeInTheDocument();
    expect(screen.getByText('Keep')).toBeInTheDocument();
    expect(screen.getByText('precision 83% over 6 decided matches')).toBeInTheDocument();
  });

  it('says not measured rather than showing a precision of zero', async () => {
    feedValue.mockResolvedValue(
      report([
        {
          ...base,
          source: 'feed-new',
          indicators: 4,
          alerts_matched: 2,
          alerts_confirmed: 0,
          alerts_noise: 0,
          precision: null,
          precision_note: 'not measured: 0 decided matches, 5 needed',
          suggestion: 'watch',
          reason: '2 matched alerts, too few decided to score',
        },
      ]),
    );
    renderPanel();
    expect(await screen.findByText('not measured')).toBeInTheDocument();
    expect(screen.queryByText('0%')).not.toBeInTheDocument();
  });

  it('flags a feed that stopped delivering and never invents a date for an empty one', async () => {
    const quiet = {
      ...base,
      indicators: 0,
      alerts_matched: 0,
      alerts_confirmed: 0,
      alerts_noise: 0,
      precision: null,
      precision_note: 'not measured: 0 decided matches, 5 needed',
    };
    feedValue.mockResolvedValue(
      report([
        {
          ...quiet,
          source: 'feed-stale',
          indicators: 4,
          last_indicator_at: '2026-12-01T08:00:00+00:00',
          days_since_last_indicator: 30,
          freshness: 'stale',
          suggestion: 'retire_candidate',
          reason: '4 indicators matched no alert in 30 days',
        },
        {
          ...quiet,
          source: 'feed-empty',
          last_indicator_at: null,
          days_since_last_indicator: null,
          freshness: 'no_indicators',
          suggestion: 'check_ingest',
          reason: 'subscribed but no indicators from it are in the store',
        },
        { ...quiet, source: 'feed-today', indicators: 2, suggestion: 'watch', reason: 'new' },
      ]),
    );
    renderPanel();
    const stale = await screen.findByText('Stale, 30 days');
    expect(stale.closest('tr')).toHaveTextContent('feed-stale');
    expect(screen.getByText('No indicators').closest('tr')).toHaveTextContent('feed-empty');
    expect(screen.getByText('Today').closest('tr')).toHaveTextContent('feed-today');
    expect(screen.getByText(/older than 7 days reads stale/)).toBeInTheDocument();
  });

  it('reports a failed load instead of an empty table', async () => {
    feedValue.mockRejectedValueOnce(new Error('HTTP 503'));
    renderPanel();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
    expect(feedValue).toHaveBeenCalledTimes(1);
  });
});
