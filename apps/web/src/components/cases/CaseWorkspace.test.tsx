import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { AttackChainTimeline, Case } from '@/lib/api';
import { __setDemoModeForTests } from '@/lib/demoMode';
import { NavigationTestProvider } from '@/test/NavigationTestProvider';

// We mock SWR rather than the real network layer so the test stays
// hermetic and so we can exercise both the loaded and fallback paths.
// The mock is key-aware so different panels in the workspace (the case
// header vs the attack-chain panel) can return different shapes.
const swrState = vi.hoisted(() => ({
  caseData: undefined as Case | undefined,
  caseError: undefined as Error | undefined,
  attackChainData: undefined as AttackChainTimeline | null | undefined,
  attackChainError: undefined as Error | undefined,
  attackChainLoading: false,
}));

function isAttackChainKey(key: unknown): boolean {
  if (Array.isArray(key)) return key[0] === 'case:attack-chain';
  return false;
}

function isAttackPathKey(key: unknown): boolean {
  return typeof key === 'string' && key.startsWith('case:') && key.endsWith(':attack-path');
}

vi.mock('swr', () => ({
  __esModule: true,
  useSWRConfig: () => ({ mutate: vi.fn(async () => undefined) }),
  default: (key: unknown) => {
    if (key === null || (Array.isArray(key) && (key[0] === 'case-tasks' || key[0] === 'case-tasks-demo'))) {
      return {
        data: key === null ? undefined : [],
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (isAttackChainKey(key)) {
      return {
        data: swrState.attackChainData,
        error: swrState.attackChainError,
        isLoading:
          swrState.attackChainLoading ||
          (swrState.attackChainData === undefined && !swrState.attackChainError),
        mutate: vi.fn(async () => undefined),
      };
    }
    if (isAttackPathKey(key)) {
      // We don't exercise the attack-path tab in these tests; return an
      // empty resolved state so it doesn't show a phantom loading skeleton.
      return {
        data: null,
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (Array.isArray(key) && key[0] === 'war-rooms') {
      // Depth 9.4's panel reads a list; an empty one renders its empty state
      // without the panel swallowing the case fetch below.
      return {
        data: [],
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (Array.isArray(key) && (key[0] === 'case:regulatory-clocks' || key[0] === 'regulatory-regimes')) {
      // The regulatory panel reads two lists; empty ones render its empty
      // state without the panel swallowing the case fetch below.
      return {
        data: [],
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (Array.isArray(key) && (key[0] === 'forensic-plan' || key[0] === 'forensic-collections')) {
      // The forensic collection panel: no plan yet and no collections.
      return {
        data: key[0] === 'forensic-plan' ? undefined : { collections: [] },
        error: undefined,
        isLoading: key[0] === 'forensic-plan',
        mutate: vi.fn(async () => undefined),
      };
    }
    if (Array.isArray(key) && key[0] === 'case:related') {
      return {
        data: { related: [], limit: 20, has_more: false },
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    // Default: case workspace fetch.
    return {
      data: swrState.caseData,
      error: swrState.caseError,
      isLoading: !swrState.caseData && !swrState.caseError,
      mutate: vi.fn(async () => undefined),
    };
  },
}));

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ children, href, ...rest }: { children: React.ReactNode; href: string }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

vi.mock('next/navigation', async () => {
  const actual = await vi.importActual<typeof import('next/navigation')>('next/navigation');
  return {
    ...actual,
    useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
    usePathname: () => '/cases/INC-001',
  };
});

vi.mock('react-hot-toast', () => {
  const fn = vi.fn();
  // react-hot-toast exports both `toast()` and `toast.success/error`; mirror that.
  return {
    __esModule: true,
    default: Object.assign(fn, {
      success: vi.fn(),
      error: vi.fn(),
      loading: vi.fn(),
    }),
    toast: Object.assign(fn, {
      success: vi.fn(),
      error: vi.fn(),
      loading: vi.fn(),
    }),
    Toaster: () => null,
  };
});

// Stub the heavy children — they have their own SWR + WS deps and are
// not what we're smoke-testing here.
vi.mock('./InvestigationLedger', () => ({
  InvestigationLedger: () => <div data-testid="investigation-ledger" />,
}));

vi.mock('@/components/copilot/ContextualActions', () => ({
  ContextualActions: () => <div data-testid="contextual-actions" />,
}));

import { CaseWorkspace } from './CaseWorkspace';

function renderWorkspace() {
  return render(<CaseWorkspace caseId="INC-001" />, { wrapper: NavigationTestProvider });
}

const fakeCase: Case = {
  id: 'INC-001',
  title: 'Suspected lateral movement from finance subnet',
  description: 'Multiple high-severity alerts indicate a pivot via SMB.',
  status: 'investigating',
  severity: 'critical',
  assignee: 'sasha.lin@example.com',
  tags: ['lateral-movement'],
  mitre: ['T1021.002', 'T1078'],
  alertIds: ['alert-1'],
  alertCount: 1,
  createdBy: 'system',
  createdAt: new Date(Date.now() - 60_000).toISOString(),
  updatedAt: new Date(Date.now() - 30_000).toISOString(),
  timeline: [],
  tasks: [],
};

describe('CaseWorkspace', () => {
  beforeEach(() => {
    swrState.caseData = fakeCase;
    swrState.caseError = undefined;
    swrState.attackChainData = undefined;
    swrState.attackChainError = undefined;
    swrState.attackChainLoading = false;
    window.history.replaceState(null, '', '/cases/INC-001');
  });

  afterEach(() => {
    vi.clearAllMocks();
    __setDemoModeForTests(null);
  });

  it('shows related cases in the case overview', () => {
    renderWorkspace();
    expect(screen.getByRole('region', { name: 'Related cases' })).toBeInTheDocument();
    expect(screen.getByText('No related cases found')).toBeInTheDocument();
  });

  it('renders the case header with title, severity, and MITRE chips', () => {
    renderWorkspace();

    expect(
      screen.getByRole('heading', { level: 1, name: /lateral movement from finance subnet/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('critical')).toBeInTheDocument();

    // MITRE techniques should render as outbound links to attack.mitre.org.
    const t1021 = screen.getByRole('link', { name: /T1021\.002/ });
    expect(t1021).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1021/002/');
    expect(screen.getByRole('link', { name: /T1078/ })).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1078/',
    );
  });

  it('shows the demo banner when the backend errors out in the hosted demo', () => {
    // This case previously asserted the fallback fired on *any* deployment.
    // `buildDemoCase(caseId)` copies the route param, so outside the demo it
    // put an invented title, assignee and timeline on screen under the id the
    // analyst had opened. The fallback is right for the hosted demo, which
    // has no backend of its own, and wrong everywhere else — see
    // `CaseWorkspaceHonesty.test.tsx` for the other half.
    __setDemoModeForTests(true);
    swrState.caseData = undefined;
    swrState.caseError = new Error('fetch failed');

    renderWorkspace();

    expect(
      screen.getByRole('heading', { level: 1, name: /lateral movement from finance subnet/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/demo data — writes disabled/i)).toBeInTheDocument();
  });

  describe('URL-selected tabs', () => {
    it('opens the linked ledger panel directly', () => {
      window.history.replaceState(null, '', '/cases/INC-001?tab=ledger');

      renderWorkspace();

      expect(screen.getByTestId('investigation-ledger')).toBeInTheDocument();
      expect(screen.queryByRole('complementary', { name: 'Linked alerts' })).not.toBeInTheDocument();
    });

    it.each(['', '?tab=', '?tab=unknown'])('falls back to overview for %s', (query) => {
      window.history.replaceState(null, '', `/cases/INC-001${query}`);

      renderWorkspace();

      expect(screen.getByRole('complementary', { name: 'Linked alerts' })).toBeInTheDocument();
      expect(screen.queryByTestId('investigation-ledger')).not.toBeInTheDocument();
    });

    it('follows query-only navigation without remounting the workspace', () => {
      renderWorkspace();
      expect(screen.getByRole('complementary', { name: 'Linked alerts' })).toBeInTheDocument();

      act(() => window.history.pushState(null, '', '/cases/INC-001?tab=ledger'));

      expect(screen.getByTestId('investigation-ledger')).toBeInTheDocument();
      expect(screen.queryByRole('complementary', { name: 'Linked alerts' })).not.toBeInTheDocument();

      act(() => window.history.replaceState(null, '', '/cases/INC-001?tab=unknown'));

      expect(screen.getByRole('complementary', { name: 'Linked alerts' })).toBeInTheDocument();
      expect(screen.queryByTestId('investigation-ledger')).not.toBeInTheDocument();
    });

    it('writes tab clicks to the URL while retaining the lookback, other parameters and hash', async () => {
      window.history.replaceState(null, '', '/cases/INC-001?tab=ledger&window=72h&source=alerts#notes');
      renderWorkspace();

      await userEvent.click(screen.getByRole('button', { name: /^report$/i }));

      expect(screen.getByText(/No report yet/i)).toBeInTheDocument();
      const url = new URL(window.location.href);
      expect(url.pathname).toBe('/cases/INC-001');
      expect(url.searchParams.get('tab')).toBe('report');
      expect(url.searchParams.get('window')).toBe('72h');
      expect(url.searchParams.get('source')).toBe('alerts');
      expect(url.hash).toBe('#notes');
    });
  });

  describe('attack-chain panel', () => {
    beforeEach(() => {
      // Force the attack-chain tab to render by setting ?tab=attack-chain.
      window.history.replaceState(null, '', '/cases/INC-001?tab=attack-chain');
    });

    it('renders an empty state when the backend returns no chain', () => {
      swrState.attackChainData = null;

      renderWorkspace();

      expect(screen.getByText(/no attack chain yet/i)).toBeInTheDocument();
    });

    it('renders an error state when the chain request fails', () => {
      swrState.attackChainData = undefined;
      swrState.attackChainError = new Error('boom');

      renderWorkspace();

      expect(screen.getByText(/failed to load attack chain/i)).toBeInTheDocument();
    });

    it('renders chain links, confidence, and entity summary when data is loaded', () => {
      const now = new Date('2026-05-15T00:00:00Z').toISOString();
      const timeline: AttackChainTimeline = {
        caseId: 'INC-001',
        tenantId: 'tenant-1',
        window: '24h',
        seedAlertId: 'alert-seed',
        // The seed is NOT a chain link: the API scores every non-seed
        // candidate. The fixture used to put it at chain[0], which is how
        // the view came to label its top-ranked link "seed".
        seedEventTime: now,
        chainSignature: 'sig-xyz',
        confidence: 0.82,
        generatedAt: now,
        chain: [
          {
            // Ranked first, but it happened AFTER the link below it, so
            // rank order and reading order genuinely differ here.
            alertId: 'alert-3',
            title: 'Credential dumping on FIN-WS-01',
            severity: 'critical',
            eventTime: new Date('2026-05-15T00:12:00Z').toISOString(),
            score: 1.0,
            distance: 1,
            dtSeconds: 720,
            sharedEntities: [{ kind: 'host', value: 'FIN-WS-01' }],
            mitreTechniques: ['T1059.001'],
            connectorType: 'edr',
            sourceEventIds: ['evt-1'],
          },
          {
            alertId: 'alert-2',
            title: 'Lateral SMB session to FIN-DB-02',
            severity: 'high',
            eventTime: new Date('2026-05-15T00:05:00Z').toISOString(),
            score: 0.74,
            distance: 1,
            dtSeconds: 300,
            sharedEntities: [{ kind: 'user', value: 'svc-finance' }],
            mitreTechniques: ['T1021.002'],
            connectorType: 'edr',
            sourceEventIds: ['evt-2'],
          },
        ],
        entityGraph: {
          nodes: [
            { id: 'alert-3', kind: 'alert', severity: 'critical', event_time: now },
            { id: 'alert-2', kind: 'alert', severity: 'high' },
            { id: 'user:svc-finance', kind: 'user', label: 'svc-finance' },
          ],
          edges: [{ source: 'alert-3', target: 'alert-2', kind: 'shares_entity' }],
        },
      };
      swrState.attackChainData = timeline;

      renderWorkspace();

      // Both chain links should render.
      expect(screen.getByText(/Credential dumping on FIN-WS-01/i)).toBeInTheDocument();
      expect(screen.getByText(/Lateral SMB session to FIN-DB-02/i)).toBeInTheDocument();

      // Confidence is surfaced as a percentage to the analyst.
      expect(screen.getByText(/82%/)).toBeInTheDocument();

      // MITRE techniques from the chain should be visible.
      expect(screen.getByText('T1059.001')).toBeInTheDocument();
      expect(screen.getByText('T1021.002')).toBeInTheDocument();

      // The list is read oldest-first even though the API ranked
      // 'Credential dumping' (t+12m) above 'Lateral SMB' (t+5m).
      const rendered = screen.getAllByText(
        /Lateral SMB session to FIN-DB-02|Credential dumping on FIN-WS-01/i,
      );
      expect(rendered.map((n) => n.textContent)).toEqual([
        'Lateral SMB session to FIN-DB-02',
        'Credential dumping on FIN-WS-01',
      ]);

      // No chain row may claim to be the seed — the seed is not in the chain.
      expect(screen.queryByText(/^seed$/i)).not.toBeInTheDocument();

      // Deltas are signed from the seed rather than hidden behind a label.
      expect(screen.getByText(/Δt \+5m/)).toBeInTheDocument();
      expect(screen.getByText(/Δt \+12m/)).toBeInTheDocument();
    });

    // Helper: read the active window from the WindowSelector. The UI is a
    // segmented button group (role=group, buttons with aria-pressed) rather
    // than a <select>, so we resolve the active choice by looking inside the
    // labelled group for the lone button with aria-pressed="true".
    const readActiveWindow = (): string | null => {
      const group = screen.getByLabelText(/attack chain time window/i);
      const pressed = within(group).getAllByRole('button', { pressed: true });
      // The component invariant is exactly one option pressed at a time.
      expect(pressed).toHaveLength(1);
      return pressed[0]?.textContent?.replace(/\s+/g, '') ?? null;
    };

    it('honors the ?window=… deep link on first render', () => {
      // Regression for PR #145 review: the changelog claims the window
      // selection survives reload via ?window=…. Mount with both the
      // tab AND window params set, and assert the WindowSelector is
      // showing the linked value rather than the default `24h`.
      window.history.replaceState(null, '', '/cases/INC-001?tab=attack-chain&window=72h');
      swrState.attackChainData = null;

      renderWorkspace();

      // The window selector must show 72h as the active choice. Since
      // `WindowSelector value={windowParam}` is bound directly to the
      // panel state, the selector reading 72h proves the URL value
      // flowed through `initialWindow` into the state — which in turn
      // is what SWR keys the fetch on.
      expect(readActiveWindow()).toBe('72h');
    });

    it('falls back to the 24h default when ?window=… is missing or unknown', () => {
      // Just the tab, no window param → default `24h` (NOT the previous
      // `1h` default the PR shipped with; switched to 24h per review
      // because 1h showed an empty state for most realistic cases).
      window.history.replaceState(null, '', '/cases/INC-001?tab=attack-chain');
      swrState.attackChainData = null;

      const { unmount } = renderWorkspace();
      expect(readActiveWindow()).toBe('24h');
      unmount();

      // An obviously-invalid value must also fall back to the default
      // (defence-in-depth: the type guard refuses anything outside the
      // closed `AttackChainWindow` set), not crash the panel.
      window.history.replaceState(null, '', '/cases/INC-001?tab=attack-chain&window=900years');
      swrState.attackChainData = null;

      renderWorkspace();
      expect(readActiveWindow()).toBe('24h');
    });
  });
});
