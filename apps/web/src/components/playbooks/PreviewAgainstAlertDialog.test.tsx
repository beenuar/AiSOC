/**
 * PreviewAgainstAlertDialog — depth 5.6's console half.
 *
 * Pinned contract:
 *
 *   1. Opening the dialog loads the tenant's recent alerts once and
 *      renders them as picker rows.
 *   2. "Run preview" POSTs the playbook *document it was handed* plus the
 *      chosen alert_id to /api/v1/playbooks/preview — unsaved edits ride
 *      along because the parent passes its live editor state.
 *   3. A completed preview renders one row per step result with the
 *      engine's status, and the context is available to inspect.
 *   4. A backend refusal (404/422/502) surfaces its ``detail`` verbatim;
 *      nothing renders as a result. An empty preview must never stand in
 *      for a failed lookup.
 *   5. No alerts is an honest empty state, not a spinner.
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import PreviewAgainstAlertDialog from './PreviewAgainstAlertDialog';
import type { Playbook } from './types';

const apiFetchMock = vi.hoisted(() => vi.fn());
const alertsListMock = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', () => ({
  __esModule: true,
  apiFetch: apiFetchMock,
  alertsApi: { list: alertsListMock },
}));

const playbook: Playbook = {
  id: 'draft-1',
  name: 'Draft under review',
  description: '',
  version: '1.0.0',
  tags: [],
  enabled: false,
  trigger: { on: 'manual' },
  steps: [
    { id: 's1', name: 'Tell on-call', type: 'notify', params: {} },
  ],
} as unknown as Playbook;

function okJson(body: unknown): Response {
  return {
    ok: true,
    status: 200,
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

function errJson(status: number, detail: string): Response {
  return {
    ok: false,
    status,
    json: async () => ({ detail }),
    text: async () => JSON.stringify({ detail }),
  } as unknown as Response;
}

beforeEach(() => {
  apiFetchMock.mockReset();
  alertsListMock.mockReset();
  alertsListMock.mockResolvedValue({
    alerts: [
      { id: 'al-1', title: 'Impossible travel for svc-deploy', severity: 'high' },
      { id: 'al-2', title: 'Malware beacon on WS-FIN-04', severity: 'critical' },
    ],
    total: 2,
    page: 1,
    pageSize: 25,
  });
});

describe('PreviewAgainstAlertDialog', () => {
  it('loads recent alerts and previews the handed document against the chosen one', async () => {
    apiFetchMock.mockResolvedValue(
      okJson({
        run: {
          status: 'completed',
          dry_run: true,
          step_results: [
            {
              step_id: 's1',
              name: 'Tell on-call',
              type: 'notify',
              status: 'success',
              result: { dry_run: true, executed: false },
            },
          ],
          error: null,
        },
        context: { alert_id: 'al-1', severity: 'high' },
        alert: { id: 'al-1', title: 'Impossible travel for svc-deploy', severity: 'high' },
      }),
    );

    render(
      <PreviewAgainstAlertDialog open onClose={() => {}} playbook={playbook} />,
    );

    // 1. picker rows from the one list call
    await screen.findByText('Impossible travel for svc-deploy');
    expect(alertsListMock).toHaveBeenCalledTimes(1);

    await userEvent.click(screen.getByText('Impossible travel for svc-deploy'));
    await userEvent.click(screen.getByRole('button', { name: 'Run preview' }));

    // 2. the POST carries the document and the chosen alert
    await waitFor(() => expect(apiFetchMock).toHaveBeenCalledTimes(1));
    const [url, init] = apiFetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/playbooks/preview');
    const sent = JSON.parse(String(init.body));
    expect(sent.alert_id).toBe('al-1');
    expect(sent.playbook.name).toBe('Draft under review');
    expect(sent.playbook.steps).toHaveLength(1);

    // 3. per-step result with the engine's status
    await screen.findByText('success');
    expect(screen.getByText(/Tell on-call/)).toBeTruthy();
    expect(screen.getByText('Context the playbook read')).toBeTruthy();
  });

  it('surfaces a backend refusal verbatim and renders no result', async () => {
    apiFetchMock.mockResolvedValue(
      errJson(
        502,
        'Could not reach the API service to load the alert (ConnectError). This is a lookup failure, not an absence of evidence — the preview was not run.',
      ),
    );

    render(
      <PreviewAgainstAlertDialog open onClose={() => {}} playbook={playbook} />,
    );
    await screen.findByText('Malware beacon on WS-FIN-04');
    await userEvent.click(screen.getByText('Malware beacon on WS-FIN-04'));
    await userEvent.click(screen.getByRole('button', { name: 'Run preview' }));

    await screen.findByText(/lookup failure, not an absence of evidence/);
    expect(screen.queryByText('Context the playbook read')).toBeNull();
  });

  it('renders an honest empty state when the tenant has no alerts', async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, page: 1, pageSize: 25 });
    render(
      <PreviewAgainstAlertDialog open onClose={() => {}} playbook={playbook} />,
    );
    await screen.findByText(/No alerts to pick from/);
    expect(
      (screen.getByRole('button', { name: 'Run preview' }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });
});
