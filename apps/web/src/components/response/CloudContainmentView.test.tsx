import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';

const matrix = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, cloudContainmentApi: { matrix: () => matrix() } };
});

import { CloudContainmentView } from './CloudContainmentView';

const cell = (capability: string, available = true, extra = {}) => ({
  vendor_id: 'v',
  capability,
  available,
  how: `how ${capability}`,
  approval: 'analyst',
  reversal: 'platform',
  reverse_capability: null,
  ...extra,
});

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <CloudContainmentView />
    </SWRConfig>,
  );
}

describe('CloudContainmentView', () => {
  beforeEach(() => matrix.mockReset());

  it('shows each outcome on each cloud with approval and reversal', async () => {
    matrix.mockResolvedValueOnce({
      clouds: ['aws', 'azure', 'gcp'],
      outcomes: [
        {
          key: 'isolate_workload',
          label: 'Isolate a workload from the network',
          cells: {
            aws: cell('quarantine_instance', true, { reverse_capability: 'release_instance' }),
            azure: cell('quarantine_instance'),
            gcp: cell('quarantine_instance', false),
          },
        },
        {
          key: 'disable_key',
          label: 'Disable a long-lived key',
          cells: {
            aws: cell('deactivate_access_key'),
            azure: cell('revoke_token', true, { approval: 'mandatory_human', reversal: 'none' }),
            gcp: cell('revoke_token'),
          },
        },
      ],
    });
    renderView();
    const row = (await screen.findByRole('rowheader', { name: 'Isolate a workload from the network' })).closest('tr') as HTMLElement;
    const cells = within(row).getAllByRole('cell');
    expect(cells[0]).toHaveTextContent('available');
    expect(cells[0]).toHaveTextContent('Analyst approves · Reversible here (release_instance)');
    expect(cells[2]).toHaveTextContent('not registered');
    const keyRow = screen.getByRole('rowheader', { name: 'Disable a long-lived key' }).closest('tr') as HTMLElement;
    expect(within(keyRow).getAllByRole('cell')[1]).toHaveTextContent('Named person approves · Cannot be undone');
  });

  it('reports a failed load', async () => {
    matrix.mockRejectedValueOnce(new Error('HTTP 503'));
    renderView();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
  });
});
