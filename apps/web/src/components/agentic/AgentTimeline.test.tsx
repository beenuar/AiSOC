import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';

const timeline = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, agenticApi: { timeline: (key: string, hours: number) => timeline(key, hours) } };
});

import { AgentTimeline } from './AgentTimeline';

function renderIt() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AgentTimeline actorKey="fp:abc" hours={24} />
    </SWRConfig>,
  );
}

const summary = {
  first_attacker_action_at: '2026-12-28T08:00:00+00:00',
  first_contained_at: '2026-12-28T08:06:00+00:00',
  time_to_contain_seconds: 360,
  stage_reached_before_containment: 'execution',
  furthest_stage: 'exfiltration',
  acted_after_containment: true,
  machine_speed: true,
  decoys_read: true,
  verdict: 'contained_but_kept_acting',
};

beforeEach(() => timeline.mockReset());

describe('AgentTimeline', () => {
  it('puts both sides on one clock and says whether we were ahead', async () => {
    timeline.mockResolvedValue({
      actor_key: 'fp:abc',
      mode: 'agentic',
      window_hours: 72,
      summary,
      entries: [
        { at: '2026-12-28T08:00:00+00:00', side: 'attacker', kind: 'alert', title: 'agent recon', stage: 'reconnaissance', alert_id: 'a1' },
        { at: '2026-12-28T08:06:00+00:00', side: 'defender', kind: 'containment', title: 'Containment run for tempo intrusion: contained' },
        { at: '2026-12-28T08:40:00+00:00', side: 'attacker', kind: 'alert', title: 'agent exfil', stage: 'exfiltration', alert_id: 'a2' },
      ],
    });
    renderIt();
    expect(await screen.findByText('Contained, but it kept acting')).toBeInTheDocument();
    expect(screen.getByText(/first contained 6 min after it first acted, by which point it had reached execution/)).toBeInTheDocument();
    const rows = within(screen.getByRole('region', { name: 'Attack timeline' })).getAllByRole('listitem');
    expect(rows.map((r) => r.textContent)).toEqual([
      '2026-12-28 08:00:00agentagent reconreconnaissance',
      '2026-12-28 08:06:00usContainment run for tempo intrusion: contained',
      '2026-12-28 08:40:00agentagent exfilexfiltration',
    ]);
    expect(screen.getByRole('link', { name: 'agent recon' })).toHaveAttribute('href', '/alerts/a1');
    expect(timeline).toHaveBeenCalledWith('fp:abc', 72);
  });

  it('says plainly when nothing contained it', async () => {
    timeline.mockResolvedValue({
      actor_key: 'fp:abc',
      mode: 'agentic',
      window_hours: 72,
      summary: { ...summary, verdict: 'not_contained', time_to_contain_seconds: null, first_contained_at: null, decoys_read: false },
      entries: [],
    });
    renderIt();
    expect(await screen.findByText('Not contained')).toBeInTheDocument();
    expect(screen.getByText(/it reached exfiltration and nothing contained it/)).toBeInTheDocument();
    expect(screen.getByText(/Decoys are not deployed here/)).toBeInTheDocument();
  });
});
