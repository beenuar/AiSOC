import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ApiError, type Connector, type ConnectorCatalogEntry, type ConnectorTestResult, type UpdateConnectorPayload } from '@/lib/api';
import { ConnectorsView } from './ConnectorsView';

const { api, toasts } = vi.hoisted(() => ({
  api: {
    list: vi.fn(),
    health: vi.fn(),
    catalog: vi.fn(),
    test: vi.fn(),
    update: vi.fn(),
    delete: vi.fn(),
  },
  toasts: Object.assign(vi.fn(), { success: vi.fn(), error: vi.fn() }),
}));
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  connectorsApi: api,
}));
vi.mock('react-hot-toast', () => ({ __esModule: true, default: toasts }));
vi.mock('./InboxTokensPanel', () => ({ InboxTokensPanel: () => null }));

const entry: ConnectorCatalogEntry = {
  connector_id: 'synthetic',
  connector_name: 'Synthetic feed',
  description: 'No external connection',
  category: 'other',
  fields: [{ name: 'region', label: 'Region', type: 'string', required: true }],
};
const instance = (id: string, name: string): Connector => ({
  id, name, type: entry.connector_id, status: 'active', enabled: true, config: { region: 'East' },
});

let rows: Connector[];
let listGate: Promise<void> | undefined;
let pending: {
  id: string;
  region: unknown;
  finish: (result: ConnectorTestResult) => void;
  fail: (error: ApiError) => void;
}[];

beforeEach(() => {
  vi.resetAllMocks();
  rows = [instance('a', 'Alpha'), instance('b', 'Bravo')];
  pending = [];
  listGate = undefined;
  api.list.mockImplementation(async () => {
    await listGate;
    return { connectors: structuredClone(rows), total: rows.length };
  });
  api.health.mockResolvedValue(null);
  api.catalog.mockResolvedValue({ connectors: [entry] });
  api.test.mockImplementation((id: string) => {
    const region = rows.find((row) => row.id === id)?.config?.region;
    return new Promise<ConnectorTestResult>((finish, fail) => pending.push({ id, region, finish, fail }));
  });
  api.update.mockImplementation(async (id: string, body: UpdateConnectorPayload) => {
    const row = rows.find((connector) => connector.id === id);
    if (!row) throw new Error('Missing synthetic connector');
    row.config = { ...row.config, ...body.connector_config };
    return structuredClone(row);
  });
  api.delete.mockImplementation(async (id: string) => {
    rows = rows.filter((row) => row.id !== id);
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const card = (name: string) => {
  const heading = screen.getByRole('heading', { name });
  const element = heading.parentElement?.parentElement?.parentElement?.parentElement;
  if (!element) throw new Error('Missing connector card');
  return within(element);
};
const testButton = (name: string) => card(name).getByRole('button', { name: /^Test$/ });
const passed = (name: string) => card(name).queryByText('✓ Connection successful');

async function openPage() {
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ConnectorsView />
    </SWRConfig>,
  );
  await screen.findByRole('heading', { name: 'Alpha' });
}

async function finish(index: number, success: boolean, message: string) {
  await act(async () => {
    pending[index].finish({ success, message });
  });
}

async function saveWest() {
  fireEvent.click(screen.getByRole('button', { name: 'Configure Alpha' }));
  const region = await screen.findByRole('textbox', { name: /Region/ });
  expect(region).toHaveProperty('value', 'East');
  fireEvent.change(region, { target: { value: 'West' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  await waitFor(() => expect(toasts.success).toHaveBeenCalledWith('Saved Alpha'));
  expect(api.update).toHaveBeenCalledWith('a', { connector_config: { region: 'West' } });
}

it('keeps tests for different cards independent and prevents a duplicate test', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  fireEvent.click(testButton('Bravo'));
  expect(testButton('Alpha')).toHaveProperty('disabled', true);
  expect(testButton('Bravo')).toHaveProperty('disabled', true);
  fireEvent.click(testButton('Alpha'));
  expect(pending.map(({ id }) => id)).toEqual(['a', 'b']);

  await finish(0, false, 'Alpha unreachable');
  expect(testButton('Alpha')).toHaveProperty('disabled', false);
  expect(testButton('Bravo')).toHaveProperty('disabled', true);
  expect(card('Alpha').getByText('✗ Connection failed')).toBeTruthy();
  await finish(1, true, 'Bravo reachable');
  expect(passed('Bravo')).toBeTruthy();
});

it('clears a previous green verdict when different settings are saved', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  fireEvent.click(testButton('Bravo'));
  await finish(0, true, 'East reachable');
  await finish(1, true, 'Bravo reachable');
  expect(passed('Alpha')).toBeTruthy();

  await saveWest();
  expect(passed('Alpha')).toBeNull();
  expect(passed('Bravo')).toBeTruthy();
});

it('does not show a success from the old settings after save', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  await saveWest();
  await finish(0, true, 'East reachable');

  expect(passed('Alpha')).toBeNull();
  expect(toasts.success).not.toHaveBeenCalledWith('East reachable');
});

it('waits for the old request before testing saved settings, even during list refresh', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  let refresh: () => void = () => {};
  listGate = new Promise<void>((resolve) => { refresh = resolve; });
  try {
    await saveWest();
    fireEvent.click(testButton('Alpha'));
    expect(pending.map(({ region }) => region)).toEqual(['East']);
    expect(testButton('Alpha')).toHaveProperty('disabled', true);

    await finish(0, true, 'East reachable');
    expect(testButton('Alpha')).toHaveProperty('disabled', false);
    expect(passed('Alpha')).toBeNull();
    expect(toasts.success).not.toHaveBeenCalledWith('East reachable');

    fireEvent.click(testButton('Alpha'));
    expect(pending.map(({ region }) => region)).toEqual(['East', 'West']);
    await finish(1, false, 'West unreachable');
    expect(card('Alpha').getByText('✗ Connection failed')).toBeTruthy();
    expect(testButton('Alpha')).toHaveProperty('disabled', false);
  } finally {
    await act(async () => { refresh(); });
  }
});

it('does not show a success after the tested connector has been removed', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  let refresh: () => void = () => {};
  listGate = new Promise<void>((resolve) => { refresh = resolve; });
  try {
    fireEvent.click(screen.getByRole('button', { name: 'Delete Alpha' }));
    await waitFor(() => expect(!!screen.queryByRole('heading', { name: 'Alpha' })).toBe(false));
    await finish(0, true, 'Deleted connector reachable');

    expect(api.delete).toHaveBeenCalledWith('a');
    expect(toasts.success).toHaveBeenCalledWith('Removed Alpha');
    expect(toasts.success).not.toHaveBeenCalledWith('Deleted connector reachable');
  } finally {
    await act(async () => { refresh(); });
  }
});

it('keeps a card and its pending test if deletion fails', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  api.delete.mockRejectedValueOnce(new Error('Delete unavailable'));
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  fireEvent.click(screen.getByRole('button', { name: 'Delete Alpha' }));
  await waitFor(() => expect(toasts.error).toHaveBeenCalledWith('Delete unavailable'));

  expect(testButton('Alpha')).toHaveProperty('disabled', true);
  await finish(0, true, 'East reachable');
  expect(passed('Alpha')).toBeTruthy();
  expect(toasts.success).not.toHaveBeenCalledWith('Removed Alpha');
});

it('does not undo a confirmed delete if the follow-up list request fails', async () => {
  await openPage();
  api.list.mockRejectedValueOnce(new Error('List unavailable'));
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  fireEvent.click(screen.getByRole('button', { name: 'Delete Alpha' }));
  const retry = await screen.findByRole('button', { name: 'Retry' });
  expect(toasts.success).toHaveBeenCalledWith('Removed Alpha');
  expect(toasts.error).not.toHaveBeenCalled();

  fireEvent.click(retry);
  await screen.findByRole('heading', { name: 'Bravo' });
  expect(screen.queryByRole('heading', { name: 'Alpha' })).toBeNull();
});

const conflict = () => new ApiError(
  'API 409 Conflict — /api/v1/connectors/a/test',
  409,
  '{"detail":"The connector changed or was removed during the test. Refresh and test the current settings."}',
);

async function rejectTest(index: number, error: ApiError) {
  await act(async () => { pending[index].fail(error); });
}

it('clears the card and refreshes the list when a current test conflicts with a change', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  await finish(0, true, 'East reachable');
  expect(passed('Alpha')).toBeTruthy();
  toasts.success.mockClear();
  fireEvent.click(testButton('Alpha'));
  await rejectTest(1, conflict());

  expect(testButton('Alpha')).toHaveProperty('disabled', false);
  expect(passed('Alpha')).toBeNull();
  expect(card('Alpha').queryByText('✗ Connection failed')).toBeNull();
  expect(toasts).toHaveBeenCalledWith(
    'Connector changed or was removed. Run Test again after the list refreshes.',
  );
  expect(toasts.error).not.toHaveBeenCalled();
  expect(toasts.success).not.toHaveBeenCalled();
  expect(api.list).toHaveBeenCalledTimes(2);
});

it('keeps the existing failure verdict for a non-conflict API error', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  const unavailable = new ApiError('API 503 Service Unavailable', 503, '');
  await rejectTest(0, unavailable);

  expect(testButton('Alpha')).toHaveProperty('disabled', false);
  expect(card('Alpha').getByText('✗ Connection failed')).toBeTruthy();
  expect(toasts.error).toHaveBeenCalledWith(unavailable.message);
  expect(toasts).not.toHaveBeenCalled();
  expect(api.list).toHaveBeenCalledTimes(1);
});

it('ignores a conflict from a test made obsolete by saving settings', async () => {
  await openPage();
  fireEvent.click(testButton('Alpha'));
  await saveWest();
  await rejectTest(0, conflict());

  expect(testButton('Alpha')).toHaveProperty('disabled', false);
  expect(passed('Alpha')).toBeNull();
  expect(card('Alpha').queryByText('✗ Connection failed')).toBeNull();
  expect(toasts).not.toHaveBeenCalled();
  expect(toasts.error).not.toHaveBeenCalled();
  expect(api.list).toHaveBeenCalledTimes(2);
});
