import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig, useSWRConfig } from 'swr';
import { afterEach, expect, it, vi } from 'vitest';

import AlertsPage from '@/app/(app)/alerts/page';
import { NavigationTestProvider } from '@/test/NavigationTestProvider';

vi.mock('./EntityRiskQueue', () => ({ EntityRiskQueue: () => null }));
vi.mock('./InvestigationRail', () => ({
  InvestigationRail: ({ alertId }: { alertId: string | null }) => <span>{alertId && `Rail: ${alertId}`}</span>,
}));

const a = { id: 'A', title: 'Example A', severity: 'low', status: 'new', created_at: '2026-12-01T12:00:00Z' };
const b = { ...a, id: 'B', title: 'Example B', severity: 'critical', status: 'investigating' };
const bulk = () => screen.queryByRole('region', { name: 'Bulk triage' });
const all = () => screen.getByLabelText('Select all alerts on this page');
const apply = () => screen.getByRole('button', { name: 'Apply' });

async function mount({ pending, paginated = false }: { pending?: Promise<void>; paginated?: boolean } = {}) {
  const user = userEvent.setup();
  let rows = [a, b];
  let failed = false;
  const requests: { alert_ids: string[]; max_count: number }[] = [];
  const reply = (data: unknown, status = 200) => Response.json(data, { status });
  vi.stubGlobal('fetch', async (url: string, options?: RequestInit) => {
    const { pathname, searchParams } = new URL(url, window.location.origin);
    if (pathname === '/api/v1/case-depth/alerts/bulk-triage') {
      requests.push(JSON.parse(String(options?.body)));
      await pending;
      return reply({ updated_count: 1, changes: { set_status: 'resolved' } });
    }
    if (pathname !== '/api/v1/alerts') return reply([]);
    if (failed) return reply({ detail: 'Unavailable' }, 503);
    if (paginated) {
      const firstPage = Array.from({ length: 25 }, (_, index) => index === 0 ? a : { ...a, id: String(index), title: String(index) });
      const page = Number(searchParams.get('page'));
      return reply({ items: page === 1 ? firstPage : [b], total: 26, page, page_size: 25 });
    }
    const severity = searchParams.get('severity');
    const items = severity ? rows.filter((row) => row.severity === severity) : rows;
    return reply({ items, total: items.length, page: 1, page_size: 25 });
  });
  let mutate!: ReturnType<typeof useSWRConfig>['mutate'];
  function CaptureRefresh() {
    mutate = useSWRConfig().mutate;
    return null;
  }
  window.history.replaceState(null, '', '/alerts?view=alerts');
  const page = await AlertsPage({ searchParams: Promise.resolve({ view: 'alerts' }) });
  render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      <CaptureRefresh />
      <NavigationTestProvider>{page}</NavigationTestProvider>
    </SWRConfig>,
  );
  await screen.findByLabelText('Select Example A');
  const refresh = async (next: typeof rows | null) => {
    failed = next === null;
    rows = next ?? rows;
    await act(async () => { await mutate((key) => Array.isArray(key) && key[0] === 'alerts'); });
  };
  return { user, requests, refresh };
}

afterEach(() => { vi.unstubAllGlobals(); });

it('submits only the current page after switching severity and selecting all', async () => {
  const { user, requests } = await mount();
  await user.click(screen.getByLabelText('Select Example A'));
  await user.click(screen.getByText('Example A'));
  expect(screen.getByText('Rail: A')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Critical' }));
  await screen.findByLabelText('Select Example B');
  expect(screen.queryByLabelText('Select Example A')).not.toBeInTheDocument();
  expect(screen.queryByText('Rail: A')).not.toBeInTheDocument();
  expect(bulk()).not.toBeInTheDocument();
  await user.click(all());
  await user.selectOptions(screen.getByLabelText('Set status'), 'resolved');
  await user.click(apply());
  await waitFor(() => expect(bulk()).not.toBeInTheDocument());
  expect(requests).toEqual([expect.objectContaining({ alert_ids: ['B'], max_count: 1 })]);
  await user.click(all());
  expect(screen.queryByText(/Updated 1 alert/)).not.toBeInTheDocument();
  expect(apply()).toBeDisabled();
});

it('keeps visible selections on refresh but does not revive a removed row', async () => {
  const { user, refresh } = await mount();
  await user.click(all());
  await user.click(screen.getByText('Example A'));
  await refresh([b]);
  expect(screen.getByLabelText('Select Example B')).toBeChecked();
  expect(bulk()).toHaveTextContent('1 selected');
  expect(screen.queryByText('Rail: A')).not.toBeInTheDocument();
  await refresh([a, b]);
  expect(screen.getByLabelText('Select Example A')).not.toBeChecked();
  expect(screen.getByLabelText('Select Example B')).toBeChecked();
});

it('never exposes cached rows to bulk actions while the grid shows an error', async () => {
  const { user, refresh } = await mount();
  await user.click(all());
  await refresh(null);
  expect(screen.getByText('Could not load alerts')).toBeInTheDocument();
  expect(all()).toBeDisabled();
  expect(bulk()).not.toBeInTheDocument();
  await refresh([a, b]);
  expect(all()).toBeEnabled();
  expect(bulk()).not.toBeInTheDocument();
});

it('does not carry checked rows across pages or restore them on return', async () => {
  const { user } = await mount({ paginated: true });
  await user.click(all());
  expect(bulk()).toHaveTextContent('25 selected');
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await screen.findByLabelText('Select Example B');
  expect(bulk()).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Prev' }));
  expect(await screen.findByLabelText('Select Example A')).not.toBeChecked();
});

it('a previous batch finishing cannot clear a newer selection', async () => {
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => { finish = resolve; });
  const { user, requests } = await mount({ pending });
  await user.click(screen.getByLabelText('Select Example A'));
  await user.selectOptions(screen.getByLabelText('Set status'), 'resolved');
  await user.click(apply());
  await waitFor(() => expect(requests).toHaveLength(1));
  await user.click(screen.getByRole('button', { name: 'Critical' }));
  await user.click(await screen.findByLabelText('Select Example B'));
  await act(async () => { finish(); await pending; });
  expect(screen.getByLabelText('Select Example B')).toBeChecked();
  expect(screen.queryByText(/Updated 1 alert/)).not.toBeInTheDocument();
  expect(apply()).toBeDisabled();
});

it.each(['add', 'reselect', 'switch tabs'])('keeps the Apply lock while a batch is pending: %s', async (change) => {
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => { finish = resolve; });
  const { user, requests } = await mount({ pending });
  await user.click(screen.getByLabelText('Select Example A'));
  await user.selectOptions(screen.getByLabelText('Set status'), 'resolved');
  await user.click(apply());
  await waitFor(() => expect(requests).toHaveLength(1));
  if (change === 'switch tabs') {
    await user.click(screen.getByRole('tab', { name: 'Entities' }));
    await user.click(screen.getByRole('tab', { name: 'Alerts' }));
  } else if (change === 'reselect') {
    await user.click(screen.getByRole('button', { name: 'Clear' }));
  }
  const target = change === 'add' ? 'Select Example B' : 'Select Example A';
  await user.click(await screen.findByLabelText(target));
  await user.selectOptions(screen.getByLabelText('Set status'), 'dismissed');
  const button = screen.getByRole('button', { name: /^Apply(ing…)?$/ });
  await user.click(button);
  expect(button).toBeDisabled();
  expect(requests).toHaveLength(1);
  await act(async () => { finish(); await pending; });
  expect(await screen.findByRole('button', { name: 'Apply' })).toBeEnabled();
  expect(screen.getByLabelText(target)).toBeChecked();
  expect(screen.queryByText(/Updated 1 alert/)).not.toBeInTheDocument();
});
