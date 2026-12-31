/**
 * The investigation queue and the dashboard render in the reader's language.
 *
 * Rendered through the real provider and the real fetch path, with the
 * English literals asserted absent, so a string reverted to a literal reds
 * this file. Japanese for the queue, French for the dashboard's empty
 * states: two scripts, two surfaces.
 */

import { cleanup, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { afterEach, expect, it, vi } from 'vitest';

import { LOCALE_STORAGE_KEY } from '@/lib/i18n';
import { LocaleProvider } from './LocaleProvider';
import { QueueView } from '@/components/queue/QueueView';
import { DashboardView } from '@/components/dashboard/DashboardView';
import { TimeWindowProvider } from '@/components/layout/TimeWindowProvider';

vi.mock('@/components/dashboard/LiveFeedPanel', () => ({ LiveFeedPanel: () => null }));
vi.mock('@/components/dashboard/SOCMetricsDashboard', () => ({ SOCMetricsDashboard: () => null }));
vi.mock('@/components/dashboard/FunnelKpiBar', () => ({ FunnelKpiBar: () => null }));
vi.mock('@/components/dashboard/EfficiencyReport', () => ({ EfficiencyReport: () => null }));
vi.mock('@/components/dashboard/PipelineHealth', () => ({ PipelineHealth: () => null }));
vi.mock('@/components/dashboard/DashboardWelcome', () => ({ DashboardWelcome: () => null }));

function mount(locale: string, ui: React.ReactNode) {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  return render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      <LocaleProvider>{ui}</LocaleProvider>
    </SWRConfig>,
  );
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  vi.unstubAllGlobals();
});

it('renders the investigation queue in Japanese', async () => {
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname } = new URL(url, window.location.origin);
    if (pathname === '/api/v1/alerts/queue') {
      return Response.json({
        items: [],
        total: 0,
        counts: { mine: 0, unassigned: 0, all: 0 },
        period: 'all',
        owner: 'me',
        page: 1,
        page_size: 25,
        pages: 0,
        generated_at: '2026-12-31T08:00:00Z',
      });
    }
    return Response.json({});
  });
  mount('ja', <QueueView />);
  expect(await screen.findByRole('heading', { name: '調査キュー' })).toBeInTheDocument();
  expect(await screen.findByText('あなたのキューは空です')).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: /未割り当て/ })).toBeInTheDocument();
  expect(screen.queryByText('Investigation Queue')).not.toBeInTheDocument();
  expect(screen.queryByText('Nothing in your queue')).not.toBeInTheDocument();
});

it('renders the dashboard in French, empty states included', async () => {
  vi.stubGlobal('fetch', async () => Response.json({ detail: 'down' }, { status: 503 }));
  mount(
    'fr',
    <TimeWindowProvider>
      <DashboardView />
    </TimeWindowProvider>,
  );
  expect(await screen.findByText('Métriques du tableau de bord indisponibles')).toBeInTheDocument();
  expect(screen.getByText('Sources connectées')).toBeInTheDocument();
  expect(screen.queryByText('Dashboard metrics unavailable')).not.toBeInTheDocument();
  expect(screen.queryByText('Connected Sources')).not.toBeInTheDocument();
});
