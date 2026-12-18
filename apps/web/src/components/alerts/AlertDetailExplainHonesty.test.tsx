import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { AlertDetailView } from './AlertDetailView';

const { explain, toastSuccess, explainStream } = vi.hoisted(() => ({
  explain: vi.fn(),
  toastSuccess: vi.fn(),
  explainStream: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    alertsApi: { ...actual.alertsApi, explain },
    agentsApi: { ...actual.agentsApi, explainStream },
  };
});
vi.mock('swr', () => ({
  default: (key: unknown) => Array.isArray(key) && key[0] === 'alert'
    ? { data: { id: 'synthetic-alert', tenantId: 'fixture', title: 'Synthetic alert', status: 'new',
        severity: 'high', source: 'fixture', createdAt: '2026-01-01T00:00:00Z', tags: [] }, mutate: vi.fn() }
    : {},
}));
vi.mock('react-hot-toast', () => ({ default: { success: toastSuccess, error: vi.fn() } }));
vi.mock('@/components/copilot/ContextualActions', () => ({ ContextualActions: () => null }));
vi.mock('@/components/alerts/CreateCaseModal', () => ({
  CreateCaseModal: () => null,
  alertSeverityToCaseSeverity: () => 'high',
}));
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }));

afterEach(() => { cleanup(); vi.clearAllMocks(); });

it('never claims an explanation suggestion was queued without an execution flow', async () => {
  explain.mockResolvedValue({
    summary: 'Synthetic explanation',
    mitre_techniques: [],
    contributing_events: [],
    suggested_actions: [{ title: 'Review synthetic procedure', rationale: 'Recommendation only',
      priority: 'soon', playbook_id: 'fixture-only' }],
  });
  render(<AlertDetailView alertId="synthetic-alert" />);
  fireEvent.click(screen.getByRole('button', { name: 'Explain' }));
  const drawer = screen.getByRole('dialog', { name: 'Explain alert' });
  expect(await within(drawer).findByText('Review synthetic procedure')).toBeTruthy();
  const run = within(drawer).queryByRole('button', { name: 'Run playbook' });
  if (run) fireEvent.click(run);
  expect(toastSuccess).not.toHaveBeenCalled();
  expect(run).toBeNull();
  expect(within(drawer).getByText('fixture-only')).toBeTruthy();
  expect(explainStream).not.toHaveBeenCalled();
});

it('keeps a streaming next step visible without advertising a queue operation', async () => {
  explain.mockRejectedValue(new Error('Synthetic structured endpoint unavailable'));
  explainStream.mockResolvedValue(new Response([
    { kind: 'next_step', title: 'Review another synthetic procedure', rationale: 'Recommendation only', playbook_id: 'stream-fixture-only' },
    { kind: 'done', alert_id: 'synthetic-alert' },
  ].map((item) => JSON.stringify(item)).join('\n') + '\n'));
  render(<AlertDetailView alertId="synthetic-alert" />);
  fireEvent.click(screen.getByRole('button', { name: 'Explain' }));
  const drawer = screen.getByRole('dialog', { name: 'Explain alert' });
  expect(await within(drawer).findByText('Review another synthetic procedure')).toBeTruthy();
  expect(within(drawer).queryByRole('button', { name: 'Run playbook' })).toBeNull();
  expect(within(drawer).getByText('stream-fixture-only')).toBeTruthy();
  expect(toastSuccess).not.toHaveBeenCalled();
});
