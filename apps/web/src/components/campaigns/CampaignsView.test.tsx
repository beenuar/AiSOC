import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const list = vi.fn();
const get = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, campaignsApi: { list: (d: number) => list(d), get: (id: string) => get(id) } };
});

import { CampaignsView } from './CampaignsView';

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <CampaignsView />
    </SWRConfig>,
  );
}

const summary = {
  chain_id: 'chain-7f3a',
  alerts: 4,
  open_alerts: 3,
  first_seen: '2026-12-17T09:00:00+00:00',
  last_seen: '2026-12-20T07:00:00+00:00',
  span_hours: 70,
  multi_day: true,
  stages: ['execution', 'initial-access'],
  highest_severity: 'critical',
};

describe('CampaignsView', () => {
  beforeEach(() => {
    list.mockReset();
    get.mockReset();
  });

  it('lists each story and opens its narrative on demand', async () => {
    list.mockResolvedValueOnce({ window_days: 30, campaigns: [summary] });
    get.mockResolvedValueOnce({
      chain_id: 'chain-7f3a',
      narrative: '4 linked alerts involved hosts WS-17 and DC-01.',
      disclaimer: 'It is a chronology, not a confirmed account of what caused what.',
      first_seen: summary.first_seen,
      last_seen: summary.last_seen,
      stages_reached: [{ stage: 'initial-access', first_seen: summary.first_seen, alert_id: 'a1' }],
      cases: [{ id: 'c1', title: 'Dana workstation compromise' }],
      hosts: ['WS-17', 'DC-01'],
      users: ['dana'],
      truncated: false,
      alerts: [
        {
          id: 'a1',
          title: 'Phishing link clicked',
          severity: 'medium',
          status: 'resolved',
          observed_at: summary.first_seen,
          position: 1,
          stage: 'initial-access',
          hosts: ['WS-17'],
          users: ['dana'],
        },
      ],
    });
    renderView();
    const row = await screen.findByRole('button', { name: /chain-7f3a/ });
    expect(row).toHaveTextContent('4 alerts · 3 open · 3 days · highest critical');
    expect(get).not.toHaveBeenCalled();

    fireEvent.click(row);
    expect(await screen.findByText('4 linked alerts involved hosts WS-17 and DC-01.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Phishing link clicked' })).toHaveAttribute('href', '/alerts/a1');
    expect(screen.getByRole('link', { name: 'Dana workstation compromise' })).toHaveAttribute('href', '/cases/c1');
  });

  it('says there are none rather than showing an empty list', async () => {
    list.mockResolvedValueOnce({ window_days: 30, campaigns: [] });
    renderView();
    expect(await screen.findByText(/No alerts have been linked into a story/)).toBeInTheDocument();
  });

  it('reports a failed load', async () => {
    list.mockRejectedValueOnce(new Error('HTTP 503'));
    renderView();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
  });
  it('marks a story an AI agent ran at machine speed', async () => {
    list.mockResolvedValueOnce({ window_days: 30, campaigns: [{ ...summary, machine_speed: true, agentic: true }, { ...summary, chain_id: 'chain-plain' }] });
    renderView();
    expect(await screen.findByText('Machine speed')).toBeInTheDocument();
    expect(screen.getAllByText('AI agent')).toHaveLength(1);
  });
});
