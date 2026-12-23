import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import toast, { Toaster } from 'react-hot-toast';
import { SWRConfig } from 'swr';
import { afterEach, expect, it, vi } from 'vitest';
import { AlertDetailView } from './AlertDetailView';

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }));

const alertId = 'raw-event-fixture';
const rawEvent = {
  event: { message: 'Fixture event\nSecond line' },
  records: Array.from({ length: 100 }, (_, index) => ({ index })),
};

async function openRawTab(payload?: Record<string, unknown>) {
  const user = userEvent.setup();
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const url = new URL(input, window.location.origin);
    expect(url.origin).toBe(window.location.origin);
    expect(init?.method ?? 'GET').toBe('GET');
    if (url.pathname === '/api/v1/contextual/actions') {
      return Response.json({ pages: { alerts: [] } });
    }
    expect(url.pathname).toBe(`/api/v1/alerts/${alertId}`);
    return Response.json({
      id: alertId,
      title: 'Synthetic raw event alert',
      severity: 'high',
      status: 'new',
      source: 'fixture',
      created_at: '2026-12-16T04:01:00Z',
      raw_event: payload,
      wazuh_locator: { rule_id: 'separate-locator', full_log: 'Separate locator log' },
    });
  });
  render(
    <SWRConfig value={{ provider: () => new Map(), revalidateOnFocus: false }}>
      <AlertDetailView alertId={alertId} />
      <Toaster />
    </SWRConfig>,
  );
  await screen.findByRole('heading', { name: 'Synthetic raw event alert' });
  expect(screen.queryByRole('button', { name: 'Copy raw event data' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'raw' }));
  return user;
}

afterEach(() => {
  toast.remove();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('copies the full formatted raw event JSON without the source locator', async () => {
  const user = await openRawTab(rawEvent);
  const copy = screen.getByRole('button', { name: 'Copy raw event data' });
  const json = screen.getByText(/"records":/, { selector: 'pre' });
  expect(screen.getByText('separate-locator')).toBeInTheDocument();
  await user.click(copy);
  const clipboardText = await navigator.clipboard.readText();
  expect(clipboardText).toBe(json.textContent);
  expect(clipboardText).toBe(JSON.stringify(rawEvent, null, 2));
  expect(await screen.findByRole('status')).toHaveTextContent('Raw event data copied');
});

it('reports a clipboard write failure without reporting success', async () => {
  const user = await openRawTab(rawEvent);
  vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValueOnce(new Error('Permission denied'));
  await user.click(screen.getByRole('button', { name: 'Copy raw event data' }));
  expect(await screen.findByRole('status')).toHaveTextContent('Could not copy raw event data');
  expect(screen.queryByText('Raw event data copied')).not.toBeInTheDocument();
});

it('keeps the empty state without a copy action when the raw event is unavailable', async () => {
  await openRawTab();
  expect(screen.getByText(/Raw event data not available/, { selector: 'pre' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Copy raw event data' })).not.toBeInTheDocument();
});
