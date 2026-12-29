import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const attackerView = vi.fn();
const setAttackerView = vi.fn();
const runAttackerView = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      attackerView: () => attackerView(),
      setAttackerView: (body: unknown) => setAttackerView(body),
      runAttackerView: () => runAttackerView(),
    },
  };
});

import { AttackerViewPanel } from './AttackerViewPanel';

const off = { enabled: false, interval_hours: 24, run_sweep: true, last_run_at: null };
const item = { key: 'no_auth:203.0.113.4:6379', kind: 'no_auth', title: 'Redis on 203.0.113.4:6379 answers without a login', detail: 'd' };

beforeEach(() => {
  for (const m of [attackerView, setAttackerView, runAttackerView]) m.mockReset();
});

describe('AttackerViewPanel', () => {
  it('turns the schedule on with the chosen interval', async () => {
    attackerView.mockResolvedValue({ settings: off, snapshot: null });
    setAttackerView.mockResolvedValue({ ...off, enabled: true, interval_hours: 6 });
    render(<AttackerViewPanel />);
    expect(await screen.findByText(/No snapshot yet\. The first one is the baseline/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Interval in hours'), { target: { value: '6' } });
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    await waitFor(() => expect(setAttackerView).toHaveBeenCalledWith({ enabled: true, interval_hours: 6, run_sweep: true }));
    expect(await screen.findByRole('button', { name: 'Turn off' })).toBeInTheDocument();
  });

  it('takes a snapshot and says what was new, and which views were not read', async () => {
    attackerView.mockResolvedValueOnce({ settings: off, snapshot: null });
    attackerView.mockResolvedValue({
      settings: off,
      snapshot: { id: 's2', taken_at: '2026-12-28T10:00:00Z', items: [item], summary: { items: 1, new: 1, gone: 0, baseline: false, views: {} } },
    });
    runAttackerView.mockResolvedValue({
      snapshot_id: 's2',
      taken_at: '2026-12-28T10:00:00Z',
      items: 1,
      new: 1,
      gone: 0,
      baseline: false,
      views: { sweep: 're-run', exposure: 'read', shadow_apis: 'not read, previous items carried over: no lake' },
      new_items: [item],
      gone_keys: [],
      alert_ids: ['a1'],
    });
    render(<AttackerViewPanel />);
    fireEvent.click(await screen.findByRole('button', { name: 'Take a snapshot now' }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('1 new (an alert each), 0 gone, 1 in all.');
    expect(status).toHaveTextContent('shadow apis: not read, previous items carried over: no lake.');
    const latest = await screen.findByRole('list', { name: 'Latest snapshot' });
    expect(within(latest).getByText('answers without a login')).toBeInTheDocument();
  });

  it('calls the first snapshot a baseline', async () => {
    attackerView.mockResolvedValue({ settings: off, snapshot: null });
    runAttackerView.mockResolvedValue({
      snapshot_id: 's1', taken_at: 't', items: 3, new: 0, gone: 0, baseline: true, views: {}, new_items: [], gone_keys: [], alert_ids: [],
    });
    render(<AttackerViewPanel />);
    fireEvent.click(await screen.findByRole('button', { name: 'Take a snapshot now' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Baseline taken: 3 items. Changes from here raise alerts.');
  });
});
