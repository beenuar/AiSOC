import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { afterEach, expect, it, vi } from 'vitest';

import AlertsPage from '@/app/(app)/alerts/page';
import { NavigationTestProvider } from '@/test/NavigationTestProvider';

vi.mock('./EntityRiskQueue', () => ({ EntityRiskQueue: () => null }));
vi.mock('./InvestigationRail', () => ({
  InvestigationRail: ({ alertId }: { alertId: string | null }) => <span>{alertId && `Rail: ${alertId}`}</span>,
}));

const a = { id: 'A', title: 'Example A', severity: 'low', status: 'new', created_at: '2026-12-01T12:00:00Z' };
const b = { ...a, id: 'B', title: 'Example B', severity: 'high' };

async function mount({ claimStatus = 200 }: { claimStatus?: number } = {}) {
  const user = userEvent.setup();
  const writes: string[] = [];
  vi.stubGlobal('fetch', async (url: string, options?: RequestInit) => {
    const { pathname } = new URL(url, window.location.origin);
    const method = options?.method ?? 'GET';
    if (method !== 'GET') {
      writes.push(`${method} ${pathname}${options?.body ? ` ${options.body}` : ''}`);
      if (pathname.endsWith('/claim') && claimStatus !== 200) {
        return Response.json({ detail: 'Already claimed by sam@example.com' }, { status: claimStatus });
      }
      return Response.json({ ...a, id: pathname.split('/')[4] });
    }
    if (pathname !== '/api/v1/alerts') return Response.json([]);
    return Response.json({ items: [a, b], total: 2, page: 1, page_size: 25 });
  });
  window.history.replaceState(null, '', '/alerts?view=alerts');
  const page = await AlertsPage({ searchParams: Promise.resolve({ view: 'alerts' }) });
  render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      <NavigationTestProvider>{page}</NavigationTestProvider>
    </SWRConfig>,
  );
  await screen.findByLabelText('Select Example A');
  const queue = screen.getByRole('group', { name: /Alert queue/ });
  queue.focus();
  await user.keyboard('j');
  expect(screen.getByText('Rail: A')).toBeInTheDocument();
  return { user, writes };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

it('A claims the selected alert for me', async () => {
  const { user, writes } = await mount();
  await user.keyboard('a');
  await waitFor(() => expect(writes).toEqual(['POST /api/v1/alerts/A/claim']));
  expect(await screen.findByRole('status', { name: 'Triage result' })).toHaveTextContent('Assigned Example A to you');
});

it('E escalates the selected alert', async () => {
  const { user, writes } = await mount();
  await user.keyboard('e');
  await waitFor(() => expect(writes).toEqual(['POST /api/v1/alerts/A/escalate']));
  expect(await screen.findByRole('status', { name: 'Triage result' })).toHaveTextContent('Escalated Example A');
});

it('C resolves the selected alert and moves to the next one', async () => {
  const { user, writes } = await mount();
  await user.keyboard('c');
  await waitFor(() => expect(writes).toEqual(['PATCH /api/v1/alerts/A {"status":"resolved"}']));
  expect(await screen.findByText('Rail: B')).toBeInTheDocument();
});

it('a refused claim says why and writes nothing else', async () => {
  const { user, writes } = await mount({ claimStatus: 409 });
  await user.keyboard('a');
  expect(await screen.findByRole('status', { name: 'Triage result' })).toHaveTextContent('Already claimed by sam@example.com');
  expect(writes).toEqual(['POST /api/v1/alerts/A/claim']);
  expect(screen.getByText('Rail: A')).toBeInTheDocument();
});

it('does nothing with no alert selected, and ignores modified keys', async () => {
  const { user, writes } = await mount();
  await user.keyboard('{Escape}');
  await user.keyboard('c');
  await user.keyboard('j');
  await user.keyboard('{Control>}c{/Control}');
  expect(writes).toEqual([]);
});
