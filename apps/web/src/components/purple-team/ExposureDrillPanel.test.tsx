/**
 * ExposureDrillPanel: evidence-ranked targets, a plan that names what cannot
 * be drilled, and a queue that sends the same priorities.
 */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ targets: vi.fn(), plan: vi.fn(), queue: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, exposureDrillApi: api };
});

import { ExposureDrillPanel } from './ExposureDrillPanel';

const EVIDENCE = { cases_last_90_days: 2, alerts_with_techniques_last_30_days: 5, internet_facing_web_assets: 1, hosts_with_remote_access_ports: 0 };
const TARGETS = {
  generated_at: '2026-12-22T00:00:00Z',
  evidence: EVIDENCE,
  techniques: [
    { technique_id: 'T1071.001', score: 9, reasons: [{ source: 'alerts', count: 3 }] },
    { technique_id: 'T1486', score: 8, reasons: [{ source: 'incidents', count: 2 }] },
  ],
  note: '',
};
const PLAN = {
  steps: [{ order: 1, technique_id: 'T1071.001', technique_name: 'Web Protocols', tactic: 'command-and-control', test_guid: 'g1', test_name: 'Beacon over HTTPS', platform: 'windows', score: 9, reasons: [] }],
  unrunnable: [{ technique_id: 'T1486', score: 8, reason: 'no synced atomic test' }],
};

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ExposureDrillPanel tenantId="t1" />
    </SWRConfig>,
  );
}

beforeEach(() => Object.values(api).forEach((fn) => fn.mockReset()));

describe('ExposureDrillPanel', () => {
  it('says no evidence is not no exposure', async () => {
    api.targets.mockResolvedValue({ ...TARGETS, techniques: [], note: 'that is an absence of evidence, not a statement that nothing is exposed.' });
    renderPanel();
    expect(await screen.findByText(/absence of evidence/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Plan drill' })).not.toBeInTheDocument();
  });

  it('plans, lists what cannot be drilled, and queues the same priorities', async () => {
    api.targets.mockResolvedValue(TARGETS);
    api.plan.mockResolvedValue(PLAN);
    api.queue.mockResolvedValue({ ...PLAN, drill_id: 'd-123' });
    renderPanel();
    expect(await screen.findByText('alerts: 3')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Windows' }));
    await userEvent.click(screen.getByRole('button', { name: 'Plan drill' }));
    const sent = {
      tenant_id: 't1',
      priorities: [
        { technique_id: 'T1071.001', score: 9, reasons: ['alerts: 3'] },
        { technique_id: 'T1486', score: 8, reasons: ['incidents: 2'] },
      ],
      platform: 'windows',
    };
    expect(api.plan).toHaveBeenCalledWith(sent);
    expect(await screen.findByText('Beacon over HTTPS')).toBeInTheDocument();
    expect(screen.getByText('Exposed but not drillable')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Queue 1 test' }));
    expect(api.queue).toHaveBeenCalledWith(sent);
    expect(await screen.findByText('d-123')).toBeInTheDocument();
  });
});
