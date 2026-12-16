import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import useSWR, { SWRConfig, useSWRConfig } from 'swr';
import { AlertDetailView } from './AlertDetailView';
import { ApiError, type Alert } from '@/lib/api';

const api = vi.hoisted(() => ({
  get: vi.fn(),
  update: vi.fn(),
  submit: vi.fn(),
  feedback: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('@/lib/api', () => ({
  alertsApi: { get: api.get, update: api.update },
  casesApi: {},
  ledgerApi: {},
  ApiError: class ApiError extends Error {
    constructor(
      message: string,
      public status: number,
    ) {
      super(message);
    }
  },
  feedbackApi: { submitOverride: api.submit, applyRedisposition: api.feedback },
  computeRedispositionToken: vi.fn(async () => 'fixture-token'),
}));
vi.mock('@/lib/demoFallback', () => ({ demoFallback: () => undefined }));
vi.mock('react-hot-toast', () => ({ default: toast }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock('@/components/copilot/ContextualActions', () => ({
  ContextualActions: () => null,
}));
vi.mock('@/components/alerts/ExplainDrawer', () => ({
  ExplainDrawer: () => null,
}));
vi.mock('@/components/alerts/CreateCaseModal', () => ({
  CreateCaseModal: () => null,
  alertSeverityToCaseSeverity: (sev: string) => sev,
}));
const base = {
  id: 'fixture-alert',
  title: 'Synthetic alert',
  severity: 'critical',
  status: 'new',
  source: 'fixture',
  tenantId: 'fixture-tenant',
  createdAt: '2026-12-16T04:01:00Z',
  iocs: [],
};
let serverStatus: string;
function RecheckButton() {
  const { mutate } = useSWRConfig();
  return (
    <button type="button" onClick={() => void mutate(['alert', base.id])}>
      Recheck alert fixture
    </button>
  );
}
function wrap() {
  return function TestCache({ children }: { children: React.ReactNode }) {
    return (
      <SWRConfig
        value={{
          provider: () => new Map(),
          revalidateOnFocus: false,
          dedupingInterval: 0,
          errorRetryCount: 0,
        }}
      >
        {children}
        <RecheckButton />
      </SWRConfig>
    );
  };
}
function mount() {
  return render(<AlertDetailView alertId={base.id} />, { wrapper: wrap() });
}
async function statusSelect() {
  await screen.findByRole('heading', { name: 'Synthetic alert' });
  return screen.getByRole('combobox') as HTMLSelectElement;
}
const wait = () => new Promise((r) => setTimeout(r, 1));
beforeEach(() => {
  vi.clearAllMocks();
  serverStatus = 'new';
  api.get.mockImplementation(async () => ({ ...base, status: serverStatus }));
  api.update.mockImplementation(
    async (_id: string, data: { status: string }) => {
      serverStatus = data.status;
      return { ...base, status: serverStatus };
    },
  );
  api.submit.mockResolvedValue({
    memory_key: 'fixture',
    redisposition_candidates: [],
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
describe('AlertDetailView status and recoverable loading', () => {
  it('reflects a confirmed successful update', async () => {
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'investigating');
    await waitFor(() => expect(select.value).toBe('investigating'));
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'investigating',
    });
  });

  it('keeps the confirmed status on save failure and retries only when asked', async () => {
    api.update.mockRejectedValueOnce(new Error('503 fixture status save'));
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    const error = await screen.findByRole('alert');
    expect(error.textContent).toContain('503 fixture status save');
    expect(select.value).toBe('new');
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
    await userEvent.click(
      within(error).getByRole('button', { name: 'Retry status update' }),
    );
    await waitFor(() => expect(select.value).toBe('resolved'));
    expect(api.update.mock.calls).toEqual([
      [base.id, { status: 'resolved' }],
      [base.id, { status: 'resolved' }],
    ]);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('does not start another status write while the first status write is pending', async () => {
    let resolve!: (value: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((r) => {
          resolve = r;
        }),
    );
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    expect(select.disabled).toBe(true);
    expect(screen.getByRole('status').textContent).toMatch(/Saving status/);
    // Dispatched changes are guarded in the handler in addition to the disabled UI.
    fireEvent.change(select, { target: { value: 'investigating' } });
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
    act(() => resolve({ ...base, status: 'resolved' }));
    await waitFor(() => expect(select.value).toBe('resolved'));
    expect(select.disabled).toBe(false);
    await userEvent.selectOptions(select, 'investigating');
    await waitFor(() => expect(select.value).toBe('investigating'));
    expect(api.update).toHaveBeenLastCalledWith(base.id, {
      status: 'investigating',
    });
  });

  it('keeps a save response in the original alert cache after navigation', async () => {
    let resolve!: (value: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((r) => {
          resolve = r;
        }),
    );
    api.get.mockImplementation(async (id: string) =>
      id === base.id
        ? base
        : { ...base, id, title: 'Second synthetic alert', status: 'triaged' },
    );
    const { rerender } = mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    rerender(<AlertDetailView alertId="second-fixture-alert" />);
    await screen.findByRole('heading', { name: 'Second synthetic alert' });
    act(() => resolve({ ...base, status: 'resolved' }));
    await act(wait);
    expect(
      screen.getByRole('heading', { name: 'Second synthetic alert' }),
    ).toBeTruthy();
    expect((screen.getByRole('combobox') as HTMLSelectElement).value).toBe(
      'triaged',
    );
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
  });

  it('adopts a status that the first PATCH committed before its 503 response', async () => {
    api.update.mockImplementationOnce(async (_id, data) => {
      serverStatus = data.status;
      throw new ApiError('503 after commit', 503, '');
    });
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    const error = await screen.findByRole('alert');
    expect(select.value).toBe('new');
    await userEvent.click(
      within(error).getByRole('button', { name: 'Retry status update' }),
    );
    await waitFor(() => expect(select.value).toBe('resolved'));
    expect(api.get).toHaveBeenCalledTimes(2);
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
  });

  it('never PATCHes if it cannot verify the current status', async () => {
    api.update.mockRejectedValueOnce(
      new ApiError('503 original status save', 503, ''),
    );
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    const error = await screen.findByRole('alert');
    api.get.mockRejectedValueOnce(
      new ApiError('503 verifying current status', 503, ''),
    );
    await userEvent.click(
      within(error).getByRole('button', { name: 'Retry status update' }),
    );
    const retryError = await screen.findByRole('alert');
    expect(retryError.textContent).toContain(
      'Could not verify the current status',
    );
    expect(select.value).toBe('new');
    expect(api.get).toHaveBeenCalledTimes(2);
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('does not PATCH on a fresh read of a different alert ID', async () => {
    api.update.mockRejectedValueOnce(new Error('first save failed'));
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    api.get.mockResolvedValueOnce({ ...base, id: 'other-alert' });
    await userEvent.click(
      within(await screen.findByRole('alert')).getByRole('button', {
        name: 'Retry status update',
      }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain(
      'The server returned a different alert',
    );
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('does not retry a PATCH to a missing alert', async () => {
    api.update.mockRejectedValueOnce(
      new ApiError('404 alert removed during save', 404, ''),
    );
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    const error = await screen.findByRole('alert');
    expect(
      within(error).getByRole('heading', { name: 'Alert not found' }),
    ).toBeTruthy();
    expect(
      within(error)
        .getByRole('link', { name: 'Back to alerts' })
        .getAttribute('href'),
    ).toBe('/alerts');
    expect(within(error).queryByRole('button', { name: /retry/i })).toBeNull();
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('offers only navigation if the alert disappeared before retry', async () => {
    api.update.mockRejectedValueOnce(new Error('first save failed'));
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    api.get.mockRejectedValueOnce(
      new ApiError('404 alert removed before retry', 404, ''),
    );
    await userEvent.click(
      within(await screen.findByRole('alert')).getByRole('button', {
        name: 'Retry status update',
      }),
    );
    const error = await screen.findByRole('alert');
    expect(
      within(error).getByRole('heading', { name: 'Alert not found' }),
    ).toBeTruthy();
    expect(
      within(error)
        .getByRole('link', { name: 'Back to alerts' })
        .getAttribute('href'),
    ).toBe('/alerts');
    expect(within(error).queryByRole('button', { name: /retry/i })).toBeNull();
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('does not issue a retry PATCH if verification completes after navigation', async () => {
    api.get.mockImplementation(async (id: string) =>
      id === base.id
        ? base
        : { ...base, id, title: 'Second synthetic alert', status: 'triaged' },
    );
    api.update.mockRejectedValueOnce(new Error('first save failed'));
    const { rerender } = mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    let release!: (value: unknown) => void;
    api.get.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    );
    await userEvent.click(
      within(await screen.findByRole('alert')).getByRole('button', {
        name: 'Retry status update',
      }),
    );
    expect(select.disabled).toBe(true);
    expect(screen.getByRole('status').textContent).toContain(
      'Checking current status',
    );
    fireEvent.change(select, { target: { value: 'triaged' } });
    expect(api.update).toHaveBeenCalledTimes(1);
    rerender(<AlertDetailView alertId="second-fixture-alert" />);
    await screen.findByRole('heading', { name: 'Second synthetic alert' });
    act(() => release({ ...base }));
    await act(wait);
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
    expect((screen.getByRole('combobox') as HTMLSelectElement).value).toBe(
      'triaged',
    );
  });

  it('keeps a confirmed Alert Not Found after a delayed PATCH success', async () => {
    let finish!: (value: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    api.get.mockRejectedValueOnce(
      new ApiError('404 disappeared during save', 404, ''),
    );
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    const error = await screen.findByRole('heading', {
      name: 'Alert not found',
    });
    act(() => finish({ ...base, status: 'resolved' }));
    await act(wait);
    expect(error).toBeInTheDocument();
    expect(screen.queryByRole('combobox')).toBeNull();
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('does not overwrite a new successful read with a PATCH invalidated by a 404', async () => {
    let finish!: (value: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    api.get.mockRejectedValueOnce(
      new ApiError('404 disappeared during save', 404, ''),
    );
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    await screen.findByRole('heading', { name: 'Alert not found' });
    serverStatus = 'triaged';
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    const select = await statusSelect();
    expect(select.value).toBe('triaged');
    act(() => finish({ ...base, status: 'resolved' }));
    await act(wait);
    expect(select.value).toBe('triaged');
  });

  it('keeps the pending lock when the same alert is reopened', async () => {
    let finish!: () => void;
    api.get.mockImplementation(async (id: string) =>
      id === base.id
        ? { ...base, status: serverStatus }
        : { ...base, id, title: 'Second synthetic alert', status: 'triaged' },
    );
    api.update.mockImplementationOnce(
      (_id, data) =>
        new Promise((resolve) => {
          finish = () => {
            serverStatus = data.status;
            resolve({ ...base, status: serverStatus });
          };
        }),
    );
    const { rerender } = mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    rerender(<AlertDetailView alertId="second-fixture-alert" />);
    await screen.findByRole('heading', { name: 'Second synthetic alert' });
    rerender(<AlertDetailView alertId={base.id} />);
    const select = await statusSelect();
    expect(select.disabled).toBe(true);
    fireEvent.change(select, { target: { value: 'investigating' } });
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
    act(finish);
    await waitFor(() => expect(select.value).toBe('resolved'));
    expect(select.disabled).toBe(false);
    await userEvent.selectOptions(select, 'investigating');
    await waitFor(() => expect(select.value).toBe('investigating'));
    expect(api.update.mock.calls.map(([, data]) => data.status)).toEqual([
      'resolved',
      'investigating',
    ]);
  });

  it('does not use an older verification read to repeat an already confirmed status', async () => {
    api.update.mockRejectedValueOnce(new Error('first save response lost'));
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    let finish!: (value: unknown) => void;
    api.get.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    await userEvent.click(
      within(await screen.findByRole('alert')).getByRole('button', {
        name: 'Retry status update',
      }),
    );
    serverStatus = 'resolved';
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    await waitFor(() => expect(select.value).toBe('resolved'));
    act(() => finish({ ...base, status: 'new' }));
    await waitFor(() => expect(select.disabled).toBe(false));
    expect(select.value).toBe('resolved');
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
  });

  it('does not let a GET that started before PATCH 404 reopen the alert', async () => {
    let finishRead!: (value: unknown) => void;
    let failSave!: (error: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          failSave = reject;
        }),
    );
    mount();
    await userEvent.selectOptions(await statusSelect(), 'resolved');
    api.get.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finishRead = resolve;
        }),
    );
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    act(() => failSave(new ApiError('404 alert removed during save', 404, '')));
    await screen.findByRole('heading', { name: 'Alert not found' });
    act(() => finishRead({ ...base }));
    await act(wait);
    expect(
      screen.getByRole('heading', { name: 'Alert not found' }),
    ).toBeTruthy();
    expect(screen.queryByRole('combobox')).toBeNull();
    expect(api.update).toHaveBeenCalledTimes(1);
  });

  it('does not mark the alert missing if the old verification failed after a newer confirmation', async () => {
    api.update.mockRejectedValueOnce(new Error('first save response lost'));
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    let failRead!: (error: unknown) => void;
    api.get.mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          failRead = reject;
        }),
    );
    await userEvent.click(
      within(await screen.findByRole('alert')).getByRole('button', {
        name: 'Retry status update',
      }),
    );
    serverStatus = 'resolved';
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    await waitFor(() => expect(select.value).toBe('resolved'));
    act(() => failRead(new ApiError('404 earlier verification', 404, '')));
    await act(wait);
    expect(
      screen.queryByRole('heading', { name: 'Alert not found' }),
    ).toBeNull();
    expect(select.value).toBe('resolved');
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
  });

  it('keeps raw evidence and investigation rail fields after a real slim PATCH response', async () => {
    const { alertsApi } =
      await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
    const created = '2026-12-16T04:01:00Z';
    const confirmedUpdate = '2026-12-16T04:03:00Z';
    const alertId = '269c8c8a-462e-4b38-befe-a52b18c04503';
    const row = {
      id: alertId,
      tenant_id: '9e10aee0-0c38-48b4-9ad2-5606be47f629',
      title: 'Enriched alert fixture',
      description: 'Synthetic alert fixture',
      severity: 'critical',
      status: 'new',
      priority: 1,
      category: null,
      mitre_tactics: [],
      mitre_techniques: [],
      connector_type: 'syslog_cef',
      ai_score: null,
      ai_summary: null,
      ai_recommendations: [],
      affected_ips: [],
      affected_hosts: [],
      affected_users: [],
      case_id: null,
      tags: [],
      event_time: created,
      first_seen: created,
      last_seen: created,
      created_at: created,
      updated_at: created,
    };
    const evidence = {
      narrative: 'Matched fixture asset to the fixture alert',
      related_entities: [
        {
          group: 'principal',
          kind: 'host',
          value: 'fixture-workstation',
          pivot: '/graph?entity=fixture-workstation',
        },
      ],
      mini_timeline: [
        {
          id: 'timeline-item',
          timestamp: created,
          type: 'alert',
          title: 'Fixture event',
          source: 'audit_log',
        },
      ],
      recommended_actions: [
        { priority: 'high', action: 'Review the fixture workstation' },
      ],
      raw_event: { marker: 'raw evidence marker' },
      wazuh_locator: { rule_id: 'fixture-rule' },
    };
    const getBody = { ...row, ...evidence };
    const patchBody = {
      ...row,
      status: 'investigating',
      updated_at: confirmedUpdate,
    };
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      const request = new URL(String(url), window.location.origin);
      if (
        request.origin !== window.location.origin ||
        request.pathname !== '/api/v1/alerts/' + alertId
      ) {
        throw new Error('Unexpected fixture endpoint');
      }
      if (init?.method === 'PATCH') {
        expect(JSON.parse(String(init.body))).toEqual({
          status: 'investigating',
        });
        return Response.json(patchBody);
      }
      expect(init?.method ?? 'GET').toBe('GET');
      return Response.json(getBody);
    });
    vi.stubGlobal('fetch', fetch);
    api.get.mockImplementation(alertsApi.get);
    api.update.mockImplementation(alertsApi.update);

    function RailCacheProbe() {
      const { data } = useSWR<Alert>(['alert', alertId], null, {
        revalidateOnMount: false,
      });
      return <output data-testid="detail-cache">{JSON.stringify(data)}</output>;
    }

    render(
      <>
        <AlertDetailView alertId={alertId} />
        <RailCacheProbe />
      </>,
      { wrapper: wrap() },
    );
    await screen.findByRole('heading', { name: row.title });
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    await userEvent.selectOptions(select, 'investigating');
    await waitFor(() => expect(select.value).toBe('investigating'));
    await userEvent.click(screen.getByRole('button', { name: 'raw' }));
    expect(
      screen.getByText(/raw evidence marker/, { selector: 'pre' }),
    ).toBeInTheDocument();
    const detail = JSON.parse(
      screen.getByTestId('detail-cache').textContent ?? '{}',
    );
    expect(detail).toMatchObject({
      status: 'investigating',
      updatedAt: confirmedUpdate,
      narrative: evidence.narrative,
      relatedEntities: [{ value: 'fixture-workstation' }],
      miniTimeline: [{ title: 'Fixture event' }],
      recommendedActions: [{ action: 'Review the fixture workstation' }],
      rawEvent: evidence.raw_event,
      wazuhLocator: evidence.wazuh_locator,
    });
    expect(fetch.mock.calls.map(([, opts]) => opts?.method ?? 'GET')).toEqual([
      'GET',
      'PATCH',
    ]);
  });

  it('does not replace a detail with the status in a mismatched PATCH response', async () => {
    api.update.mockResolvedValueOnce({
      ...base,
      id: 'wrong-alert',
      status: 'resolved',
    });
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'resolved');
    const error = await screen.findByRole('alert');
    expect(error.textContent).toContain(
      'The server returned a different alert.',
    );
    expect(select.value).toBe('new');
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'resolved',
    });
  });

  it('keeps the fresh GET status and evidence if an earlier PATCH response arrives later', async () => {
    let finish!: (record: unknown) => void;
    api.update.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    mount();
    const select = await statusSelect();
    await userEvent.selectOptions(select, 'triaged');

    // Both timestamps fall into the same JavaScript millisecond.
    const older = '2026-12-16T04:03:00.123401Z';
    const newer = '2026-12-16T04:03:00.123499Z';
    api.get.mockResolvedValueOnce({
      ...base,
      status: 'resolved',
      updatedAt: newer,
      rawEvent: { marker: 'newer fixture evidence' },
    });
    await userEvent.click(
      screen.getByRole('button', { name: 'Recheck alert fixture' }),
    );
    await waitFor(() => expect(select.value).toBe('resolved'));
    act(() => finish({ ...base, status: 'triaged', updatedAt: older }));
    await waitFor(() => expect(select.disabled).toBe(false));
    expect(select.value).toBe('resolved');
    await userEvent.click(screen.getByRole('button', { name: 'raw' }));
    expect(
      screen.getByText(/newer fixture evidence/, { selector: 'pre' }),
    ).toBeInTheDocument();
    expect(api.update).toHaveBeenCalledExactlyOnceWith(base.id, {
      status: 'triaged',
    });
  });

  it('offers Retry after a failed detail read and recovers without writing', async () => {
    api.get.mockRejectedValueOnce(
      new ApiError('503 fixture detail unavailable', 503, ''),
    );
    mount();
    const error = await screen.findByRole('alert');
    expect(error.textContent).toContain('503 fixture detail unavailable');
    expect(screen.queryByText('Loading alert...')).toBeNull();
    await userEvent.click(within(error).getByRole('button', { name: 'Retry' }));
    await screen.findByRole('heading', { name: 'Synthetic alert' });
    expect(screen.queryByRole('alert')).toBeNull();
    expect(api.get).toHaveBeenCalledTimes(2);
    expect(api.update).not.toHaveBeenCalled();
  });

  it('offers navigation instead of retry for a 404 alert detail read', async () => {
    api.get.mockRejectedValue(
      new ApiError('404 fixture alert not found', 404, ''),
    );
    mount();
    const error = await screen.findByRole('alert');
    expect(
      within(error).getByRole('heading', { name: 'Alert not found' }),
    ).toBeTruthy();
    expect(
      within(error)
        .getByRole('link', { name: 'Back to alerts' })
        .getAttribute('href'),
    ).toBe('/alerts');
    expect(within(error).queryByRole('button', { name: /retry/i })).toBeNull();
    expect(screen.queryByText('Loading alert...')).toBeNull();
    expect(api.update).not.toHaveBeenCalled();
  });
});
