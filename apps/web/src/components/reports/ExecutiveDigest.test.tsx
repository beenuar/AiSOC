import { act, fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import { reportsApi, type ExecutiveDigest as Digest } from '@/lib/api';
import { ExecutiveDigest } from './ExecutiveDigest';

const digest: Digest = {
  tenant_id: 'test',
  period: { start: '2026-01-01T00:00:00Z', end: '2026-01-08T00:00:00Z', label: 'Week 1' },
  headline: 'Weekly summary',
  alerts: {
    total: 0, new: 0, resolved: 0, open_at_period_end: 0,
    severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  },
  cases: { opened: 0, closed: 0, open_at_period_end: 0, sla_breached: 0 },
  mtt: { mttd_hours: null, mttr_hours: null, mttc_hours: null },
  automation: { total_decisions: 0, auto_executed: 0, escalated: 0, review_pending: 0 },
  top_tactics: [],
  top_sources: [],
  high_risk_alerts: [],
  recommendations: [],
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(reportsApi, 'weeklyDigestHtml').mockResolvedValue('<h1>Weekly summary</h1>');
  vi.spyOn(window, 'open').mockReturnValue(null);
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL = vi.fn(() => 'blob:digest');
    static revokeObjectURL = vi.fn();
  });
  render(
    <SWRConfig value={{ provider: () => new Map(), fallbackData: digest, revalidateOnMount: false }}>
      <ExecutiveDigest />
    </SWRConfig>,
  );
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

async function printDigest() {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Print / Save as PDF' }));
  });
}

it('offers the same isolated report when the browser returns no window handle', async () => {
  await printDigest();
  expect(window.open).toHaveBeenCalledExactlyOnceWith('blob:digest', '_blank', 'noopener,noreferrer');
  expect(screen.queryByText(/pop-up blocked/i)).not.toBeInTheDocument();
  const link = screen.getByRole('link', { name: /printable digest/i });
  expect(link).toHaveAttribute('href', 'blob:digest');
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  expect(URL.revokeObjectURL).not.toHaveBeenCalled();

  act(() => { vi.advanceTimersByTime(60_000); });
  expect(URL.revokeObjectURL).toHaveBeenCalledExactlyOnceWith('blob:digest');
  expect(link).not.toBeInTheDocument();
});

it('does not offer a report for a different reporting period', async () => {
  await printDigest();
  const link = screen.getByRole('link', { name: /printable digest/i });
  fireEvent.change(screen.getByRole('combobox'), { target: { value: '14' } });
  expect(link).not.toBeInTheDocument();
});

it('shows a failed request and allows retry without opening a tab', async () => {
  vi.mocked(reportsApi.weeklyDigestHtml).mockRejectedValueOnce(new Error('Digest unavailable'));
  await printDigest();
  expect(screen.getByText('Digest unavailable')).toBeInTheDocument();
  expect(window.open).not.toHaveBeenCalled();
  expect(URL.createObjectURL).not.toHaveBeenCalled();
  await printDigest();
  expect(screen.queryByText('Digest unavailable')).not.toBeInTheDocument();
  expect(window.open).toHaveBeenCalledTimes(1);
});
