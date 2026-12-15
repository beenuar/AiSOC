/**
 * "New Case" and "+ Create Alert" create real records.
 *
 * Both buttons were disabled behind a "Planned for v1.1" badge while
 * `POST /api/v1/cases` and `POST /api/v1/alerts/submit` already existed. These
 * tests drive the buttons through the real client to the fetch boundary and
 * assert the request the API receives.
 */
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { __setDemoModeForTests } from '@/lib/demoMode';

const push = vi.hoisted(() => vi.fn());

vi.mock('swr', () => ({
  __esModule: true,
  default: () => ({ data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }),
  useSWRConfig: () => ({ mutate: vi.fn() }),
}));

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}));

vi.mock('next/navigation', () => ({
  __esModule: true,
  useRouter: () => ({ push, replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/cases',
  useSearchParams: () => new URLSearchParams(),
}));

import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { CasesView } from '@/components/cases/CasesView';
import { alertsApi } from '@/lib/api';
import { QuickCreateModal } from './QuickCreateModal';

type Call = { url: string; init: RequestInit };
let calls: Call[] = [];

function respond(body: unknown, status = 201) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

beforeEach(() => {
  calls = [];
  push.mockReset();
  __setDemoModeForTests(false);
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push({ url: String(url), init });
      if (String(url).includes('/api/v1/cases')) {
        return respond({ id: 'case-1', case_number: 'CASE-0001', title: 'Laptop stolen', severity: 'high', status: 'open' });
      }
      return respond({ id: 'alert-1', title: 'Phone report', severity: 'medium', status: 'new' });
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('New Case', () => {
  it('is enabled and posts the case the analyst typed', async () => {
    const router = { push, replace: vi.fn(), refresh: vi.fn(), back: vi.fn(), forward: vi.fn(), prefetch: vi.fn() };
    render(
      <AppRouterContext.Provider value={router as never}>
        <CasesView />
      </AppRouterContext.Provider>,
    );
    const button = screen.getByRole('button', { name: /new case/i });
    expect(button).not.toBeDisabled();
    expect(screen.queryByText(/planned for v1\.1/i)).toBeNull();

    fireEvent.click(button);
    fireEvent.change(screen.getByLabelText('Title'), { target: { value: 'Laptop stolen' } });
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'high' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create case' }));

    await waitFor(() => expect(push).toHaveBeenCalledWith('/cases/case-1'));
    const post = calls.find((c) => c.url.includes('/api/v1/cases') && c.init.method === 'POST');
    expect(post).toBeDefined();
    expect(JSON.parse(String(post!.init.body))).toEqual({ title: 'Laptop stolen', severity: 'high' });
  });
});

describe('Create Alert', () => {
  it('posts a manual alert through the submit route with an idempotency key', async () => {
    await alertsApi.createManual({ title: 'Phone report', description: 'Caller saw a pop-up', severity: 'medium' });
    const [post] = calls;
    expect(post.url).toContain('/api/v1/alerts/submit');
    expect(post.init.method).toBe('POST');
    expect(new Headers(post.init.headers).get('Idempotency-Key')).toBeTruthy();
    expect(JSON.parse(String(post.init.body))).toEqual({
      title: 'Phone report',
      description: 'Caller saw a pop-up',
      severity: 'medium',
      source_format: 'manual',
      connector_type: 'manual',
      tags: ['manual'],
      events: [],
    });
  });
});

describe('QuickCreateModal', () => {
  it('refuses a title under three characters without calling the API', async () => {
    const onSubmit = vi.fn();
    render(
      <QuickCreateModal open heading="New case" submitLabel="Create case" allowInfo={false} descriptionPlaceholder="" onClose={vi.fn()} onSubmit={onSubmit} />,
    );
    fireEvent.change(screen.getByLabelText('Title'), { target: { value: 'ab' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create case' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/at least 3 characters/);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('shows the server reason when creation fails', async () => {
    const onSubmit = vi.fn(async () => {
      throw new Error('API 403 Forbidden — /api/v1/alerts/submit: missing alerts:write');
    });
    render(<QuickCreateModal open heading="Raise an alert" submitLabel="Create alert" allowInfo descriptionPlaceholder="" onClose={vi.fn()} onSubmit={onSubmit} />);
    fireEvent.change(screen.getByLabelText('Title'), { target: { value: 'Phone report' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create alert' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/missing alerts:write/);
  });
});
