import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import type { LearningCurve } from '@/lib/api';

const learningCurve = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, feedbackApi: { ...actual.feedbackApi, learningCurve: (m: number) => learningCurve(m) } };
});

import { LearningCurvePanel } from './LearningCurvePanel';

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <LearningCurvePanel months={2} />
    </SWRConfig>,
  );
}

const curve: LearningCurve = {
  min_triaged_for_share: 20,
  note: 'upper bound on the error rate',
  months: [
    {
      month: '2026-11-01',
      ai_triaged: 30,
      analyst_replaced: 12,
      replaced_share: 0.4,
      context_statements_written: 1,
      overrides_remembered: 2,
    },
    {
      month: '2026-12-01',
      ai_triaged: 4,
      analyst_replaced: 1,
      replaced_share: null,
      context_statements_written: 0,
      overrides_remembered: 0,
    },
  ],
};

describe('LearningCurvePanel', () => {
  beforeEach(() => learningCurve.mockReset());

  it('shows each month with its share and the memory written', async () => {
    learningCurve.mockResolvedValueOnce(curve);
    renderPanel();
    const row = (await screen.findByText('Nov 2026')).closest('tr') as HTMLElement;
    expect(within(row).getByText('40%')).toBeInTheDocument();
    expect(within(row).getByText('3')).toBeInTheDocument();
    expect(screen.getByText('upper bound on the error rate')).toBeInTheDocument();
  });

  it('says not measured for a month too small to have a share', async () => {
    learningCurve.mockResolvedValueOnce(curve);
    renderPanel();
    const row = (await screen.findByText('Dec 2026')).closest('tr') as HTMLElement;
    expect(within(row).getByText('not measured')).toBeInTheDocument();
    expect(within(row).queryByText('25%')).not.toBeInTheDocument();
  });

  it('says not measured when the route fails, rather than showing an empty curve', async () => {
    learningCurve.mockRejectedValueOnce(new Error('HTTP 503'));
    renderPanel();
    expect(await screen.findByText(/Not measured: the learning curve could not be loaded/)).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
});
