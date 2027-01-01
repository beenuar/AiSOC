/**
 * Data-honesty gate for the case workspace.
 *
 * Three separate ways this screen published invented incident state, all of
 * them reachable on any deployment whose backend was merely unreachable:
 *
 *   1. `const useFallback = !!error` — no demo gate at all. A failed case load
 *      rendered `buildDemoCase(caseId)`, which takes its id from the route
 *      param, so the fabrication presented *as the case the analyst opened*:
 *      a title, an assignee, four linked alert ids, three ATT&CK techniques
 *      and a five-event timeline including "Auto-investigation completed".
 *
 *   2. A failed `casesApi.investigate` was caught and turned into
 *      `status: 'completed'` with invented recon IOCs, a forensic root cause
 *      at 0.88 confidence drawn as a progress bar, three containment actions
 *      and a four-entry agent audit log. The structured panels carried no
 *      caveat — only a transient toast, which is gone by the time anyone
 *      reads the verdict.
 *
 *   3. `updateStatus` mutated the SWR cache optimistically and, on failure,
 *      toasted "writes disabled" without rolling back — so the workspace
 *      showed a status the database did not have.
 *
 * These assert the negative (no fabricated string reaches the DOM) plus the
 * positive half that stops the fix becoming "render nothing": the demo build
 * is still populated, and a real case still renders.
 */

import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { __setDemoModeForTests } from '@/lib/demoMode';
import type { Case } from '@/lib/api';
import { NavigationTestProvider } from '@/test/NavigationTestProvider';

const swrData = vi.hoisted(() => new Map<string, unknown>());
const swrErrors = vi.hoisted(() => new Map<string, unknown>());
const swrMutate = vi.hoisted(() => vi.fn());

vi.mock('swr', () => ({
  __esModule: true,
  useSWRConfig: () => ({
    mutate: (key: unknown, update: unknown) => {
      if (JSON.stringify(key) === SWR_KEY) swrMutate(update);
    },
  }),
  default: (key: unknown) => {
    const k = typeof key === 'string' ? key : JSON.stringify(key);
    return {
      data: swrData.get(k),
      error: swrErrors.get(k),
      isLoading: false,
      mutate: swrMutate,
    };
  },
}));

const casesApi = vi.hoisted(() => ({
  get: vi.fn(),
  update: vi.fn(),
  investigate: vi.fn(),
  getInvestigation: vi.fn(),
  addComment: vi.fn(),
  addTask: vi.fn(),
  updateTask: vi.fn(),
  openAutoSummaryHtml: vi.fn(),
  downloadReportPdf: vi.fn(),
  getAttackChain: vi.fn(),
  getTimeline: vi.fn(),
  reopen: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  __esModule: true,
  casesApi,
  getActiveTenantId: () => 'test-tenant',
  graphApi: { getCaseAttackPath: vi.fn() },
  realtimeApi: { ticket: vi.fn().mockRejectedValue(new Error('no ticket')) },
}));

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ children, href }: { children: React.ReactNode; href: string }) => (
    <a href={href}>{children}</a>
  ),
}));

vi.mock('next/navigation', async () => {
  const actual = await vi.importActual<typeof import('next/navigation')>('next/navigation');
  return {
    ...actual,
    useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
    usePathname: () => '/cases/INC-2026-0042',
  };
});

// Both are exercised by their own suites and each opens its own requests.
vi.mock('./InvestigationLedger', () => ({
  __esModule: true,
  InvestigationLedger: () => null,
}));

vi.mock('@/components/copilot/ContextualActions', () => ({
  __esModule: true,
  ContextualActions: () => null,
}));

import { CaseWorkspace } from './CaseWorkspace';

/** The route param. `buildDemoCase` copied it, so the invention wore this id. */
const CASE_ID = 'INC-2026-0042';

function renderWorkspace() {
  return render(<CaseWorkspace caseId={CASE_ID} />, { wrapper: NavigationTestProvider });
}

const SWR_KEY = JSON.stringify(['case', CASE_ID]);

/** Every string `buildDemoCase()` would put on screen. */
const FABRICATED_CASE_STRINGS = [
  'Suspected lateral movement from finance subnet',
  'WIN-FIN-DB01',
  'BACKUP-SRV-12',
  'sasha.lin',
  'alert-9012',
  'alert-9024',
  'T1021.002',
  'Auto-investigation completed',
  'Rotate svc_backup credentials',
  'lateral-movement',
];

/** Every string the investigate `catch` block would put on screen. */
const FABRICATED_INVESTIGATION_STRINGS = [
  '192.168.1.105',
  'c2.evil-corp.io',
  'Compromised svc_backup service account used for lateral movement.',
  '88% confidence',
  'Isolate WIN-FIN-DB01',
  'Block C2 domain at perimeter',
  'ReconAgent',
  'ForensicAgent',
];

function expectNoFabrication(names: string[]) {
  for (const name of names) {
    expect(
      document.body.textContent ?? '',
      `"${name}" is fabricated case data and must not render outside demo mode`,
    ).not.toContain(name);
  }
}

/** A real case, as the API would return it. */
function realCase(overrides: Partial<Case> = {}): Case {
  return {
    id: CASE_ID,
    title: 'Unusual sign-in from an unrecognised ASN',
    description: 'One failed conditional-access challenge followed by a success.',
    status: 'new',
    severity: 'medium',
    alertIds: [],
    alertCount: 0,
    tags: [],
    mitre: [],
    createdBy: 'system',
    createdAt: '2026-05-06T09:00:00Z',
    updatedAt: '2026-05-06T09:05:00Z',
    timeline: [],
    tasks: [],
    ...overrides,
  } as Case;
}

beforeEach(() => {
  window.history.replaceState(null, '', `/cases/${CASE_ID}`);
  swrData.clear();
  swrErrors.clear();
  swrMutate.mockClear();
  // Bound SWR mutations may take a value or an updater over the latest case.
  swrMutate.mockImplementation((update) => {
    if (update === undefined) return;
    swrData.set(SWR_KEY, typeof update === 'function' ? update(swrData.get(SWR_KEY)) : update);
  });
  for (const fn of Object.values(casesApi)) fn.mockReset();
  // Methods whose callers chain (.then/.catch) need a resolved default;
  // mockReset() alone would make them return undefined and explode.
  casesApi.getTimeline.mockResolvedValue({ events: [] });
  casesApi.getAttackChain.mockResolvedValue({ nodes: [], edges: [] });
  __setDemoModeForTests(false);
});

afterEach(() => {
  cleanup();
  __setDemoModeForTests(null);
});

describe('a failed case load does not invent the case', () => {
  it('renders an error naming the failure, not a fabricated incident', () => {
    swrErrors.set(SWR_KEY, new Error('503 Service Unavailable'));

    renderWorkspace();

    expectNoFabrication(FABRICATED_CASE_STRINGS);
    expect(screen.getByText(/Couldn't load case/i)).toBeTruthy();
    expect(screen.getByText(/503 Service Unavailable/i)).toBeTruthy();
  });

  it('offers a retry that re-issues the request', async () => {
    swrErrors.set(SWR_KEY, new Error('network down'));

    renderWorkspace();
    await userEvent.click(screen.getByRole('button', { name: /retry/i }));

    expect(swrMutate).toHaveBeenCalled();
  });

  it('still shows the seeded case in the hosted demo', () => {
    // The gate must not have become "never show sample data anywhere".
    __setDemoModeForTests(true);
    swrErrors.set(SWR_KEY, new Error('no backend in the demo'));

    renderWorkspace();

    expect(screen.getByText('Suspected lateral movement from finance subnet')).toBeTruthy();
  });
});

describe('a failed investigation is not reported as a completed one', () => {
  it('surfaces the failure instead of inventing IOCs and a root cause', async () => {
    swrData.set(SWR_KEY, realCase());
    casesApi.investigate.mockRejectedValue(new Error('agents service unreachable'));
    window.history.replaceState(null, '', `/cases/${CASE_ID}?tab=ledger&window=24h#evidence`);

    renderWorkspace();
    await userEvent.click(screen.getByRole('button', { name: /investigate with agent/i }));

    await waitFor(() => {
      expect(screen.getByText(/Investigation failed/i)).toBeTruthy();
    });
    expectNoFabrication(FABRICATED_INVESTIGATION_STRINGS);
    expect(screen.getByText(/agents service unreachable/i)).toBeTruthy();
    const url = new URL(window.location.href);
    expect(url.searchParams.get('tab')).toBe('investigation');
    expect(url.searchParams.get('window')).toBe('24h');
    expect(url.hash).toBe('#evidence');
  });

  it('does not claim the investigation completed', async () => {
    swrData.set(SWR_KEY, realCase());
    casesApi.investigate.mockRejectedValue(new Error('502 Bad Gateway'));

    renderWorkspace();
    await userEvent.click(screen.getByRole('button', { name: /investigate with agent/i }));

    await waitFor(() => {
      expect(screen.getByText(/Investigation failed/i)).toBeTruthy();
    });
    expect(screen.queryByText(/Investigation complete/i)).toBeNull();
    expect(screen.queryByText(/View full report/i)).toBeNull();
  });

  it('writes no report for an investigation that never ran', async () => {
    swrData.set(SWR_KEY, realCase());
    casesApi.investigate.mockRejectedValue(new Error('down'));

    renderWorkspace();
    await userEvent.click(screen.getByRole('button', { name: /investigate with agent/i }));
    await waitFor(() => {
      expect(screen.getByText(/Investigation failed/i)).toBeTruthy();
    });

    await userEvent.click(screen.getByRole('button', { name: /^report$/i }));

    expect(screen.getByText(/No report yet/i)).toBeTruthy();
    expect(screen.queryByText(/Incident Report — /i)).toBeNull();
    expect(new URLSearchParams(window.location.search).get('tab')).toBe('report');
  });
});

describe('a rejected status write does not stick in the UI', () => {
  it('rolls the optimistic mutation back when the API refuses it', async () => {
    swrData.set(SWR_KEY, realCase({ status: 'investigating' }));
    casesApi.update.mockRejectedValue(new Error('403 Forbidden'));

    renderWorkspace();
    await userEvent.selectOptions(screen.getByRole('combobox'), 'resolved');

    await waitFor(() => {
      expect(casesApi.update).toHaveBeenCalled();
    });

    // The last mutate call has to restore the status the server still holds.
    // Before the fix the only mutate was the optimistic one, so the workspace
    // sat on `resolved` for a case the database still had as `investigating`.
    await waitFor(() => {
      const restored = swrData.get(SWR_KEY) as Case | undefined;
      expect(restored?.status, 'the rejected write must be rolled back').toBe('investigating');
    });
  });

  it('keeps the write when the API accepts it', async () => {
    swrData.set(SWR_KEY, realCase({ status: 'investigating' }));
    casesApi.update.mockResolvedValue(realCase({ status: 'resolved' }));

    renderWorkspace();
    await userEvent.selectOptions(screen.getByRole('combobox'), 'resolved');

    await waitFor(() => {
      expect(casesApi.update).toHaveBeenCalled();
    });
    const last = swrData.get(SWR_KEY) as Case | undefined;
    expect(last?.status).toBe('resolved');
  });
});

describe('case status choices match the write contract', () => {
  it.each([
    ['new', ['triaged']],
    ['triaged', ['investigating']],
    ['investigating', ['contained', 'resolved']],
    ['contained', ['resolved']],
    ['resolved', ['closed']],
    ['closed', ['new', 'triaged', 'investigating']],
  ] as const)('offers only valid transitions from %s', (status, targets) => {
    swrData.set(SWR_KEY, realCase({ status }));
    renderWorkspace();
    const select = screen.getByRole('combobox', { name: 'Change case status' }) as HTMLSelectElement;
    expect(select.value).toBe(status);
    expect(Array.from(select.options)
      .filter((o) => !o.disabled && !o.selected)
      .map((o) => o.value)).toEqual(targets);
  });

  it.each(['new', 'triaged', 'investigating'] as const)('reopens a closed case to exactly %s', async (status) => {
    swrData.set(SWR_KEY, realCase({ status: 'closed' }));
    casesApi.reopen.mockResolvedValue(realCase({ status }));
    renderWorkspace();
    await userEvent.selectOptions(screen.getByRole('combobox'), status);
    expect(casesApi.reopen).toHaveBeenCalledWith(CASE_ID, expect.objectContaining({ status }));
    expect(casesApi.update).not.toHaveBeenCalled();
    expect((swrData.get(SWR_KEY) as Case).status).toBe(status);
  });
});

describe('a delayed status response cannot undo a newer note', () => {
  it.each([true, false])('retains a posted comment after status success=%s', async (accepted) => {
    swrData.set(SWR_KEY, realCase({ status: 'new' }));
    let finish!: () => void;
    casesApi.update.mockReturnValue(new Promise<Case>((resolve, reject) => {
      finish = () => accepted
        ? resolve(realCase({ status: 'triaged' }))
        : reject(new Error('Status denied'));
    }));
    casesApi.addComment.mockResolvedValue({});
    renderWorkspace();
    await userEvent.selectOptions(screen.getByRole('combobox'), 'triaged');
    await userEvent.type(screen.getByPlaceholderText(/Drop your findings/), 'Handed over');
    await userEvent.click(screen.getByRole('button', { name: 'Post' }));
    expect(casesApi.addComment).toHaveBeenCalledWith(CASE_ID, 'Handed over');
    finish();
    await waitFor(() => expect(screen.getByRole('combobox')).toBeEnabled());
    const saved = swrData.get(SWR_KEY) as Case;
    expect(saved.status).toBe(accepted ? 'triaged' : 'new');
    // Comments live in their own hook now (useCaseComments), deliberately
    // outside the case cache, so a status rollback cannot undo them. The
    // observable promise is the note staying on screen, not a cache shape.
    expect(await screen.findByText('Handed over')).toBeTruthy();
  });
});
