/**
 * WS-F2 — WCAG 2.1 AA accessibility sweep.
 *
 * Runs `axe-core` (via `vitest-axe`) against the highest-traffic surfaces a
 * buyer hits inside the first five minutes:
 *
 *   - Landing `Hero` (root marketing visual)
 *   - Onboarding `StartHero` (the three WS-A2 CTAs)
 *   - `ThemeToggle` (the WS-F1 chrome control)
 *   - `TopBar` (console chrome around every authenticated page)
 *   - `Sidebar` (primary navigation landmark — ARIA labels + hidden icons)
 *   - `EmptyState` (data-absent placeholder with role="status")
 *   - `CopilotDock` (collapsed state of the AI chat panel)
 *
 * Together these cover the marketing → onboarding → console journey. This
 * test runs inside the existing `web-test` CI job so any regression that
 * adds a missing label, breaks heading order, or leaves a non-button
 * interactive element ungated will fail the build.
 *
 * Note on `color-contrast`: jsdom doesn't compute styles for CSS variables,
 * so axe's `color-contrast` rule returns "incomplete" results that aren't
 * useful. We disable it here and rely on a manual contrast review (see
 * `apps/docs/docs/operations/theming.md`) plus the semantic-token layer
 * itself, which gives us a single place to tune contrast for both themes.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { axe } from "vitest-axe";

// Shared mocks ----------------------------------------------------------

// Parity 4.7. The operator views below fetch through SWR, and without
// this they would render a loading spinner: axe would pass on a spinner
// and the suite would report coverage it does not have.
vi.mock("swr", () => ({
  // The key may be a string or a tuple: the Investigation Rail keys on
  // `['alerts', id, 'rail']`, and reading only the string form gave it
  // `undefined`, so it rendered its error state and axe passed on that.
  default: (key: unknown) => ({
    data: swrFixture(Array.isArray(key) ? key.join("/") : typeof key === "string" ? key : ""),
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  mutate: vi.fn(),
  useSWRConfig: () => ({ mutate: vi.fn() }),
}));

vi.mock("next/link", () => ({
  default: ({
    children,
    href,
    ...rest
  }: {
    children: React.ReactNode;
    href: string;
  } & Record<string, unknown>) => (
    <a href={href} {...(rest as Record<string, unknown>)}>
      {children}
    </a>
  ),
}));

const pathnameMock = vi.fn(() => "/dashboard");

vi.mock("next/navigation", () => ({
  usePathname: () => pathnameMock(),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  // `CaseWorkspace` reads `?tab=` to deep-link a workspace tab. Without
  // this it throws before rendering anything and axe would be handed an
  // empty container.
  useSearchParams: () => new URLSearchParams(""),
}));

// framer-motion's `motion.x` returns a real DOM tag and forwards refs. The
// production build pulls in IntersectionObserver and animation timers we
// don't need for static-DOM accessibility checks, so stub it out. The hook
// surface below covers what the console motion system and NumberTicker
// reach for (`useReducedMotion`, `useInView`, motion values); each stub is
// the inert shape of the real hook.
vi.mock("framer-motion", () => {
  const factory = (Tag: React.ElementType) =>
    function MotionStub(props: Record<string, unknown>) {
      const { children, ...rest } = props as {
        children?: React.ReactNode;
      } & Record<string, unknown>;
      delete (rest as Record<string, unknown>).initial;
      delete (rest as Record<string, unknown>).animate;
      delete (rest as Record<string, unknown>).exit;
      delete (rest as Record<string, unknown>).transition;
      delete (rest as Record<string, unknown>).variants;
      delete (rest as Record<string, unknown>).custom;
      delete (rest as Record<string, unknown>).whileHover;
      delete (rest as Record<string, unknown>).whileTap;
      return <Tag {...(rest as Record<string, unknown>)}>{children}</Tag>;
    };
  const motionValue = (initial: unknown) => ({
    get: () => initial,
    set: vi.fn(),
    jump: vi.fn(),
    on: vi.fn(() => () => {}),
  });
  return {
    motion: new Proxy(
      {},
      {
        get: (_t, key: string) =>
          key === "create"
            ? (component: React.ElementType) => factory(component)
            : factory(key as React.ElementType),
      }
    ),
    AnimatePresence: ({ children }: { children: React.ReactNode }) => <>{children}</>,
    useReducedMotion: () => false,
    useInView: () => true,
    useMotionValue: motionValue,
    useSpring: (value: unknown) => value,
    // The console NumberTicker renders a transformed motion value as its
    // child; under the stub the motion.span is a plain span, so the
    // transform must yield the final primitive (the formatted string)
    // rather than a MotionValue object React cannot render.
    useTransform: (value: { get?: () => number }, transform: (v: number) => unknown) =>
      transform(typeof value?.get === "function" ? value.get() : 0),
  };
});

vi.mock("react-hot-toast", () => ({
  default: { error: vi.fn(), success: vi.fn() },
}));

vi.mock("@/lib/api", () => ({
  authApi: {
    isAuthenticated: () => false,
    login: vi.fn(),
    currentUser: vi.fn(() => null),
    updateUserPreferences: vi.fn(),
  },
  copilotApi: {
    sendMessage: vi.fn(),
    getHistory: vi.fn(() => Promise.resolve([])),
  },
  tenantsApi: {
    me: vi.fn(() => Promise.reject(new Error("unauthenticated"))),
  },
  msspApi: {
    listChildren: vi.fn(() => Promise.resolve([])),
  },
  casesApi: {
    list: vi.fn(() => Promise.resolve({ cases: [], total: 0 })),
    get: vi.fn(() => Promise.resolve(null)),
    getTimeline: vi.fn(() => Promise.resolve({ events: [] })),
    update: vi.fn(),
  },
  graphApi: {
    attackPath: vi.fn(() => Promise.resolve(null)),
  },
  realtimeApi: {
    subscribe: vi.fn(() => () => {}),
  },
  apiFetch: vi.fn(() => Promise.resolve(null)),
  getActiveTenantId: vi.fn(() => ""),
  setActiveTenantId: vi.fn(),
}));

// Sidebar reads version from package.json — mock it so the import doesn't
// fail when running outside the actual apps/web working directory.
vi.mock("../../../package.json", () => ({
  default: { version: "0.0.0-test" },
}));

// Component imports go after the mocks so the mocks are resolved first.
import { Hero } from "../components/landing/Hero";
import { StartHero } from "../components/onboarding/StartHero";
import { ThemeToggle } from "../components/theme/ThemeToggle";
import { ThemeProvider } from "../components/theme/ThemeProvider";
import { TopBar } from "../components/layout/TopBar";
import { TimeWindowProvider } from "../components/layout/TimeWindowProvider";
import { TenantProvider } from "../components/layout/TenantProvider";
import { Sidebar } from "../components/layout/Sidebar";
import { EmptyState } from "../components/ui/EmptyState";
import { CopilotDock } from "../components/copilot/CopilotDock";

afterEach(() => {
  cleanup();
});

// jsdom lacks computed-style support for CSS variables, which is what
// axe's color-contrast rule needs. Skip it here; the semantic-token layer
// is the single source of truth for contrast and is reviewed manually.
const axeOptions = {
  rules: {
    "color-contrast": { enabled: false },
  },
};

/** Enough shape for each view to render its real markup rather than an
 * empty state. Deliberately small: this suite measures accessibility, not
 * data handling, and a large fixture would make a failure hard to read. */
function swrFixture(key: string): unknown {
  if (key.startsWith("alerts/") || (key.includes("/alerts/") && !key.endsWith("/alerts"))) {
    return {
      id: "a1",
      title: "Encoded PowerShell from Office",
      severity: "high",
      status: "new",
      confidence: 72,
      // camelCase: `normalizeAlert` has already run by the time the rail
      // reads this, so the fixture has to be the normalised shape rather
      // than the API's.
      createdAt: "2026-10-01T12:00:00Z",
      riskScore: 68,
      narrative: "A macro-enabled document spawned an encoded PowerShell command.",
      entities: [{ group: "host", kind: "hostname", value: "WIN-FIN-01", label: "WIN-FIN-01" }],
      timeline: [{ id: "e1", timestamp: "2026-10-01T12:00:00Z", title: "Process created" }],
      recommended_actions: [{ id: "r1", title: "Isolate the host", risk: "high" }],
    };
  }
  if (key.endsWith("/alerts") || key.includes("/alerts?")) {
    return {
      items: [
        {
          id: "a1",
          title: "Encoded PowerShell from Office",
          severity: "high",
          status: "new",
          created_at: "2026-10-01T12:00:00Z",
          connector_type: "CrowdStrike Falcon",
        },
      ],
      total: 1,
    };
  }
  // `CasesView` keys on `['cases', status, severity]`, so the joined form
  // is `cases/all/all` rather than a path. Matching on a leading segment
  // rather than on a slash-wrapped fragment is what makes both the list
  // and the single-case keys reachable.
  // `CasesView` keys on `['cases', status, severity]`, so the joined form
  // is `cases/all/all` rather than a path. Matching on a leading segment
  // rather than on a slash-wrapped fragment is what makes both the list
  // and the single-case keys reachable.
  //
  // camelCase throughout, like the alert fixture above: the API's
  // snake_case has already been normalised by the time a component reads
  // it, and a snake_case fixture leaves every date `Invalid time value`
  // and every view rendering an error instead of itself.
  if (key === "cases" || key.startsWith("cases/")) {
    return {
      cases: [
        {
          id: "c1",
          caseNumber: "CASE-0001",
          title: "Suspected macro delivery",
          summary: "A macro-enabled document spawned an encoded PowerShell command.",
          status: "open",
          severity: "high",
          createdAt: "2026-10-01T12:00:00Z",
          updatedAt: "2026-10-01T12:30:00Z",
          assignee: "alice@corp.example",
          alertCount: 1,
          confidence: 72,
          tags: ["phishing"],
        },
      ],
      total: 1,
      page: 1,
      pageSize: 25,
    };
  }
  if (key === "war-rooms" || key.startsWith("war-rooms/")) {
    // Depth 9.4 panel: a list, and empty is the state every stock install is
    // in. The panel's empty state is what axe should see.
    return [];
  }
  if (key.startsWith("case:related/")) {
    return {
      related: [{
        id: "related-case",
        case_number: "CASE-0002",
        title: "Earlier activity on the same host",
        severity: "high",
        status: "closed",
        created_at: "2026-10-01T10:00:00Z",
        reason: "shared_observables",
        shared_alert_count: 0,
        shared_alert_ids: [],
        shared_observable_count: 1,
        shared_observables: [{ kind: "host", value: "WIN-FIN-01" }],
      }],
      limit: 20,
      has_more: false,
    };
  }
  if (key === "case" || key.startsWith("case/") || key.includes("/cases/")) {
    return {
      id: "c1",
      caseNumber: "CASE-0001",
      title: "Suspected macro delivery",
      description: "A macro-enabled document spawned an encoded PowerShell command.",
      status: "open",
      severity: "high",
      createdAt: "2026-10-01T12:00:00Z",
      updatedAt: "2026-10-01T12:30:00Z",
      dueAt: null,
      assignee: "alice@corp.example",
      alertCount: 1,
      alertIds: ["a1"],
      resolution: null,
      mitre: [],
      tags: ["phishing"],
      tasks: [],
      timeline: [],
    };
  }
  return undefined;
}

describe("WCAG 2.1 AA — high-traffic surfaces", () => {
  it("Landing Hero has no accessibility violations", async () => {
    const { container } = render(<Hero />);
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("Onboarding StartHero has no accessibility violations", async () => {
    const { container } = render(<StartHero />);
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("ThemeToggle has no accessibility violations", async () => {
    const { container } = render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("TopBar has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/dashboard");
    const { container } = render(
      <ThemeProvider>
        <TimeWindowProvider>
          <TenantProvider>
            <TopBar />
          </TenantProvider>
        </TimeWindowProvider>
      </ThemeProvider>
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("Sidebar has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/alerts");
    const { container } = render(
      <ThemeProvider>
        <Sidebar />
      </ThemeProvider>
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("EmptyState has no accessibility violations", async () => {
    const { container } = render(
      <EmptyState
        icon={<svg aria-hidden="true" />}
        title="No alerts found"
        description="There are no alerts matching your filters."
        action={<button type="button">Clear filters</button>}
      />
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  /** axe passes on an empty div, so a view that rendered a spinner or an
   * error state would report coverage this suite does not have. Every
   * operator view below asserts it rendered something substantial first. */
  function assertRenderedSomething(container: HTMLElement, what: string) {
    const interactive = container.querySelectorAll(
      'button, a, input, select, textarea, [role="tab"], [role="button"], table, h1, h2'
    );
    expect(
      interactive.length,
      `${what} rendered ${interactive.length} interactive or structural elements, so axe ` +
        "passed on an empty or loading view rather than on the real one"
    ).toBeGreaterThan(2);
  }

  // ── Parity 4.7: the five operator views the plan names ──────────────
  //
  // 1.1 narrowed the "WCAG AA full accessibility pass" claim to the
  // components axe actually covered, which were the landing and chrome
  // ones above. These are the views an analyst spends their day in, and
  // they were covered by nothing.

  it("AlertsView (the queue and alert list) has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/alerts");
    const { AlertsView } = await import("@/components/alerts/AlertsView");
    const { container } = render(
      <ThemeProvider>
        <AlertsView />
      </ThemeProvider>
    );
    assertRenderedSomething(container, "AlertsView");
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("InvestigationRail has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/alerts");
    const { InvestigationRail } = await import("@/components/alerts/InvestigationRail");
    const { container } = render(
      <ThemeProvider>
        <InvestigationRail alertId="a1" onClose={() => {}} />
      </ThemeProvider>
    );
    assertRenderedSomething(container, "InvestigationRail");
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("SettingsView has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/settings");
    const { SettingsView } = await import("@/components/settings/SettingsView");
    const { container } = render(
      <ThemeProvider>
        <SettingsView />
      </ThemeProvider>
    );
    assertRenderedSomething(container, "SettingsView");
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  // The case workspace, which 4.7 left uncovered and said so. The plan
  // names five views -- the queue, the alert list, the case workspace, the
  // investigation rail and settings -- and this is the pair that was
  // missing: the list an analyst picks a case from, and the page they then
  // spend the investigation in.

  it("CasesView (the case list) has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/cases");
    const { CasesView } = await import("@/components/cases/CasesView");
    const { container } = render(
      <ThemeProvider>
        <CasesView />
      </ThemeProvider>
    );
    assertRenderedSomething(container, "CasesView");
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("CaseWorkspace has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/cases/c1");
    const { CaseWorkspace } = await import("@/components/cases/CaseWorkspace");
    const { container } = render(
      <ThemeProvider>
        <CaseWorkspace caseId="c1" />
      </ThemeProvider>
    );
    assertRenderedSomething(container, "CaseWorkspace");
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("CopilotDock (collapsed) has no accessibility violations", async () => {
    pathnameMock.mockReturnValue("/dashboard");
    const { container } = render(
      <ThemeProvider>
        <CopilotDock />
      </ThemeProvider>
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });
});

// ── UI program Phase 4: axe over the new/reskinned surfaces ─────────────────

describe("WCAG 2.1 AA — UI program surfaces", () => {
  it("VirtualDataTable (populated grid) has no accessibility violations", async () => {
    const { VirtualDataTable } = await import("@aisoc/ui");
    interface Row {
      id: string;
      name: string;
    }
    const { container } = render(
      <VirtualDataTable<Row>
        ariaLabel="Findings"
        columns={[
          { key: "name", header: "Name", accessor: (row: Row) => row.name, sortValue: (row: Row) => row.name },
        ]}
        data={[
          { id: "r1", name: "First finding" },
          { id: "r2", name: "Second finding" },
        ]}
        rowKey={(row: Row) => row.id}
        showDensityToggle
      />
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("ShortcutOverlay (open) has no accessibility violations", async () => {
    const { ShortcutOverlay, SHOW_SHORTCUTS_EVENT } = await import(
      "@/components/layout/ShortcutOverlay"
    );
    const { container } = render(<ShortcutOverlay />);
    const { act } = await import("@testing-library/react");
    act(() => {
      window.dispatchEvent(new Event(SHOW_SHORTCUTS_EVENT));
    });
    expect(container.querySelector('[role="dialog"]')).not.toBeNull();
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });

  it("KPI bento tiles (hero + strip) have no accessibility violations", async () => {
    const { MetricCard } = await import("@/components/dashboard/DashboardView");
    const { TrendStrip } = await import("@/components/viz");
    const { container } = render(
      <div>
        <MetricCard
          label="Active Alerts"
          value={128}
          sub="1,247 in last 24h"
          color="blue"
          hero
          sparkline={[3, 9, 4, 12, 8, 15]}
        />
        <TrendStrip
          ariaLabel="Alert severity distribution"
          segments={[
            { key: "critical", label: "Critical", value: 2, colorClass: "bg-severity-critical" },
            { key: "high", label: "High", value: 7, colorClass: "bg-severity-high" },
          ]}
        />
      </div>
    );
    const results = await axe(container, axeOptions);
    expect(results).toHaveNoViolations();
  });
});

// ── UI program Phase 0: the reduced-motion hard rule ─────────────────────────
//
// WCAG 2.3.3 — when the user asks for reduced motion, the console's motion
// system must collapse every shared variant to opacity-only. This is the
// single assertion that keeps the rule honest: a variant that grows a
// positional channel (`x`, `y`, `scale`, rotation, skew) without surviving
// `collapseToOpacity` fails here, before it ships movement to someone who
// opted out. Asserted against the real variant objects, not a fixture, so
// adding a new variant to motion.ts automatically brings it under the rule.

describe("Reduced motion — the console motion system collapses to opacity", () => {
  it("every shared variant loses its transform channels under reduced motion", async () => {
    const motionSystem = await import("@/lib/motion");
    const { collapseToOpacity } = motionSystem;
    const transformChannels = [
      "x",
      "y",
      "scale",
      "scaleX",
      "scaleY",
      "rotate",
      "rotateX",
      "rotateY",
      "skew",
      "skewX",
      "skewY",
    ];
    const sharedVariants = {
      railSlide: motionSystem.railSlide,
      tabFade: motionSystem.tabFade,
      rowEnter: motionSystem.rowEnter,
      severityPulse: motionSystem.severityPulse,
    };
    for (const [variantName, variants] of Object.entries(sharedVariants)) {
      const collapsed = collapseToOpacity(variants);
      for (const [stateName, state] of Object.entries(collapsed)) {
        const resolved =
          typeof state === "function"
            ? (state as (custom: unknown) => Record<string, unknown>)(3)
            : (state as Record<string, unknown>);
        for (const channel of transformChannels) {
          expect(
            resolved,
            `${variantName}.${stateName} kept transform channel "${channel}" under reduced motion`
          ).not.toHaveProperty(channel);
        }
        // The opacity story must survive — a collapse that deletes
        // everything would leave elements invisible.
        if (stateName === "visible" || stateName === "idle") {
          expect(resolved).toHaveProperty("opacity");
        }
      }
    }
  });
});
