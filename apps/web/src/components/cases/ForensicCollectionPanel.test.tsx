/**
 * ForensicCollectionPanel: the plan before the request, the approval it
 * creates, and results that distinguish a failed read from an empty one.
 */
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { ForensicCollection } from '@/lib/api';

const api = vi.hoisted(() => ({
  plan: vi.fn(),
  list: vi.fn(),
  request: vi.fn(),
  read: vi.fn(),
}));

vi.mock('@/lib/api', () => {
  class ApiError extends Error {
    status: number;
    body: string;
    constructor(message: string, status: number, body: string) {
      super(message);
      this.status = status;
      this.body = body;
    }
  }
  return { __esModule: true, ApiError, forensicsApi: api };
});

import { ApiError } from '@/lib/api';
import { ForensicCollectionPanel } from './ForensicCollectionPanel';

const PLAN = {
  case_id: 'c1',
  stages: ['Persistence'],
  os: 'windows',
  note: '',
  plan: [
    { artifact: 'Generic.Client.Info', reason: 'Baseline. Host identity.' },
    { artifact: 'Windows.System.TaskScheduler', reason: 'Persistence. Scheduled tasks and their actions.' },
  ],
};

function collection(over: Partial<ForensicCollection> = {}): ForensicCollection {
  return {
    id: 'a1',
    hostname: 'WS-4471',
    status: 'approved',
    requested_at: null,
    decided_at: null,
    plan: PLAN.plan,
    stages: ['Persistence'],
    dispatch_state: 'executed',
    action_id: 'act-1',
    action_status: 'running',
    vendor_id: 'velociraptor',
    results: null,
    ...over,
  };
}

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ForensicCollectionPanel caseId="c1" />
    </SWRConfig>,
  );
}

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.plan.mockResolvedValue(PLAN);
  api.list.mockResolvedValue({ collections: [] });
});

describe('ForensicCollectionPanel', () => {
  it('shows what would be collected, and why, before anything is requested', async () => {
    renderPanel();
    expect(await screen.findByText('Windows.System.TaskScheduler')).toBeInTheDocument();
    expect(screen.getByText(/Persistence\. Scheduled tasks/)).toBeInTheDocument();
    expect(screen.getByText(/runs once another analyst approves it/)).toBeInTheDocument();
    expect(screen.getByText('No collection requested on this case.')).toBeInTheDocument();
  });

  it('requests a collection for the host and OS, and shows a refusal verbatim', async () => {
    api.request.mockRejectedValueOnce(new ApiError('422', 422, 'not on the forensic collection allow-list: X'));
    renderPanel();
    await screen.findByText('Windows.System.TaskScheduler');
    await userEvent.type(screen.getByPlaceholderText('Hostname'), 'WS-4471');
    await userEvent.click(screen.getByRole('button', { name: 'Request collection' }));
    expect(api.request).toHaveBeenCalledWith('c1', { hostname: 'WS-4471', os: 'windows' });
    expect(await screen.findByRole('alert')).toHaveTextContent('not on the forensic collection allow-list: X');
  });

  it('says a pending collection is waiting for approval and offers no read', async () => {
    api.list.mockResolvedValue({ collections: [collection({ status: 'pending', dispatch_state: null, action_id: null })] });
    renderPanel();
    expect(await screen.findByText('waiting for approval')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Read results' })).not.toBeInTheDocument();
  });

  it('renders a failed read as failed, not as an empty collection', async () => {
    api.list.mockResolvedValue({
      collections: [
        collection({
          results: {
            read_at: '2026-12-22T09:00:00Z',
            action_status: 'running',
            read_status: 'failed',
            summary: 'Velociraptor read failed',
            error: 'Velociraptor read failed: UNAVAILABLE',
            collection: {},
          },
        }),
      ],
    });
    renderPanel();
    expect(await screen.findByText(/Read failed: Velociraptor read failed: UNAVAILABLE/)).toBeInTheDocument();
    expect(screen.queryByText('No artifact has produced rows yet.')).not.toBeInTheDocument();
  });

  it('reads results on demand and shows each artifact with its rows', async () => {
    api.list
      .mockResolvedValueOnce({ collections: [collection()] })
      .mockResolvedValue({
        collections: [
          collection({
            action_status: 'completed',
            results: {
              read_at: '2026-12-22T09:00:00Z',
              action_status: 'completed',
              read_status: 'succeeded',
              summary: 'FINISHED: 2 rows and 0 files across 1 artifacts',
              error: '',
              collection: {
                state: 'FINISHED',
                artifacts: [{ artifact: 'Windows.System.Pslist', rows: [{ Pid: 4 }, { Pid: 8 }], truncated: false }],
              },
            },
          }),
        ],
      });
    api.read.mockResolvedValue(collection());
    renderPanel();
    await userEvent.click(await screen.findByRole('button', { name: 'Read results' }));
    expect(api.read).toHaveBeenCalledWith('a1');
    await waitFor(() => expect(screen.getByText('Windows.System.Pslist')).toBeInTheDocument());
    expect(screen.getByText('velociraptor · FINISHED')).toBeInTheDocument();
    expect(screen.getByText('2 rows')).toBeInTheDocument();
  });
});
