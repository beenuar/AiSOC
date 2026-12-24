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
};

function report(feeds: FeedValueReport['feeds']): FeedValueReport {
  return { window_days: 30, min_decided_for_precision: 5, attribution_note: 'from the indicator store', feeds };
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

  it('reports a failed load instead of an empty table', async () => {
    feedValue.mockRejectedValueOnce(new Error('HTTP 503'));
    renderPanel();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
    expect(feedValue).toHaveBeenCalledTimes(1);
  });
});
