import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const actors = vi.fn();
const alerts = vi.fn();
const behaviours = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      actors: (hours: number, mode?: string) => actors(hours, mode),
      alerts: (key: string, hours: number) => alerts(key, hours),
      behaviours: (hours: number) => behaviours(hours),
    },
  };
});

import { AgenticActorsView } from './AgenticActorsView';

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AgenticActorsView />
    </SWRConfig>,
  );
}

const agent = {
  actor_key: 'fp:0d4c2b8e91a7f3c5d6e2',
  key_kind: 'fingerprint',
  mode: 'agentic',
  score: 3.6,
  threshold: 2,
  signals: [
    { kind: 'blocked_then_mutated', label: 'A blocked payload came back re-encoded, split or padded', detail: '2 blocked payload(s) retried in a different form', weight: 2.4 },
    { kind: 'rotating_addresses', label: 'One TLS fingerprint behind several source addresses', detail: '3 addresses behind one ja4 fingerprint', weight: 1.2 },
  ],
  addresses: ['192.0.2.44', '198.51.100.7', '203.0.113.1'],
  requests_in_window: 42,
  think_cycles: 0,
  mutations: 2,
  distinct_paths: 9,
  user_agent_family: 'headlesschrome',
  tls_kind: 'ja4',
  host: 'shop.example.com',
  mutation_examples: [{ blocked: "/search?q=1' UNION SELECT 1--", retried_as: '/search?q=1%27%20UN/**/ION%20SELECT%201--' }],
  alerts: 2,
  tempo_alerts: 1,
  stories: 1,
  machine_speed_stories: 1,
  parallel_chains: 2,
  highest_severity: 'high',
  first_alert_at: '2026-12-20T10:00:00+00:00',
  last_alert_at: '2026-12-20T10:04:00+00:00',
  recent_alert_ids: ['a2', 'a1'],
};

const overview = {
  window_hours: 24,
  totals: { actors: 1, agentic: 1, automated: 0, unknown: 0, tempo_alerts: 1, machine_speed_stories: 1, rotating_actors: 1 },
  actors: [agent],
};

describe('AgenticActorsView', () => {
  beforeEach(() => {
    actors.mockReset();
    alerts.mockReset();
    behaviours.mockReset();
    behaviours.mockResolvedValue({ window_hours: 24, behaviours: [] });
  });

  it('lists each actor and explains it on demand', async () => {
    actors.mockResolvedValueOnce(overview);
    alerts.mockResolvedValueOnce({
      actor_key: agent.actor_key,
      window_hours: 24,
      alerts: [
        {
          id: 'a2',
          title: 'SQL injection attempt',
          severity: 'medium',
          status: 'new',
          rule_id: 'web-sqli',
          created_at: '2026-12-20T10:04:00+00:00',
          chain_id: 'chain-agentic-1',
          chain_stage: 'initial-access',
          machine_speed: true,
        },
      ],
    });
    renderView();

    expect(await screen.findByText('3 addresses behind one ja4 fingerprint')).toBeInTheDocument();
    expect(screen.getAllByText('AI agent').length).toBeGreaterThan(0);
    expect(screen.getByText('Machine speed')).toBeInTheDocument();
    expect(actors).toHaveBeenCalledWith(24, undefined);

    fireEvent.click(screen.getByRole('button', { expanded: false }));
    expect(await screen.findByText(/A blocked payload came back re-encoded/)).toBeInTheDocument();
    expect(screen.getByText("/search?q=1' UNION SELECT 1--")).toBeInTheDocument();
    const link = await screen.findByRole('link', { name: 'SQL injection attempt' });
    expect(link).toHaveAttribute('href', '/alerts/a2');
    expect(alerts).toHaveBeenCalledWith(agent.actor_key, 24);
  });

  it('guides the reader when nothing has been seen, rather than showing an empty page', async () => {
    actors.mockResolvedValueOnce({ ...overview, totals: { ...overview.totals, actors: 0, agentic: 0 }, actors: [] });
    renderView();
    expect(await screen.findByText(/No source has shown an AI attack agent's tempo/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Connectors' })).toHaveAttribute('href', '/connectors');
    expect(screen.getByRole('link', { name: 'agentic attacks guide' }).getAttribute('href')).toMatch(/detections\/agentic-attacks$/);
  });

  it('filters by classification and window', async () => {
    actors.mockResolvedValue(overview);
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.change(screen.getByLabelText('Classification'), { target: { value: 'automated' } });
    fireEvent.change(screen.getByLabelText('Window'), { target: { value: '168' } });
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    expect(actors).toHaveBeenCalledWith(24, 'automated');
    expect(actors).toHaveBeenLastCalledWith(168, 'automated');
  });

  it('says so when the list cannot be loaded', async () => {
    actors.mockRejectedValueOnce(new Error('HTTP 503'));
    renderView();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
  });

  it('shows what agents did once in, with an honest none', async () => {
    actors.mockResolvedValueOnce({ ...overview, actors: [] });
    behaviours.mockReset();
    behaviours.mockResolvedValueOnce({
      window_hours: 24,
      behaviours: [
        {
          rule_id: 'agentic-web-shell-chain',
          label: 'Web shell upgrade chain',
          meaning: 'A web server wrote a script, then ran a shell, then fetched tooling.',
          alerts: 1,
          recent: [{ id: 'w1', title: 'Web shell upgrade chain on web-01: 3 stages in order', severity: 'critical', status: 'new', created_at: '2026-12-20T10:05:00+00:00', hosts: ['web-01'], ips: [] }],
        },
        { rule_id: 'agentic-callback-rotation', label: 'Rotating webhook and callback endpoints', meaning: 'x', alerts: 0, recent: [] },
      ],
    });
    renderView();
    expect(await screen.findByText('After the front door')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Web shell upgrade chain on web-01/ })).toHaveAttribute('href', '/alerts/w1');
    expect(screen.getByText('None in this window.')).toBeInTheDocument();
    expect(behaviours).toHaveBeenCalledWith(24);
  });
});
