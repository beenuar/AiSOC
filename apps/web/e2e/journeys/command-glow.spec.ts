/**
 * Command-glow journey (UI program Phase 4).
 *
 * Extends the buyer-journey coverage through the surfaces the UI program
 * rebuilt, in a real browser against stubbed APIs (hermetic, same idiom
 * as buyer-journey.spec.ts):
 *
 *   1. The dashboard bento — hero tile, ticker numeral, severity strip —
 *      and the `?` keyboard-shortcut overlay.
 *   2. The alerts queue's keyboard-first contract: J/K walks the
 *      selection, the Investigation Rail follows, Escape closes it.
 *   3. One long-tail surface on the shared virtualized grid: the MSSP
 *      portfolio table, including a sortable column header.
 */
import { expect, test } from "@playwright/test";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const DASHBOARD_METRICS = {
  alerts: {
    total: 1247,
    new: 89,
    critical: 12,
    high: 43,
    medium: 156,
    low: 289,
    info: 0,
    resolvedToday: 67,
    mttr: 4.2,
    mttr_sample_count: 34,
    active: 128,
    criticalActive: 9,
    resolved: 1119,
  },
  cases: { open: 23, inProgress: 15, resolvedThisWeek: 34 },
  sources: [
    { name: "CrowdStrike EDR", count: 412, status: "active" },
    { name: "Microsoft Sentinel", count: 287, status: "active" },
  ],
  topMitre: [{ tactic: "Execution", count: 89 }],
  alertsTrend: Array.from({ length: 24 }, (_, i) => ({
    timestamp: new Date(Date.UTC(2026, 10, 30, i)).toISOString(),
    count: ((i * 37 + 13) % 80) + 20,
    severity: "all",
  })),
  threatsBySource: [{ source: "CrowdStrike EDR", count: 412 }],
};

const ALERTS_LIST = {
  alerts: [
    {
      id: "ALT-7001",
      title: "Suspicious PowerShell Execution via Encoded Command",
      severity: "high",
      status: "new",
      source: "CrowdStrike",
      created_at: "2026-11-30T08:30:00Z",
      updated_at: "2026-11-30T08:35:00Z",
      tenant_id: "default",
      risk_score: 87,
      confidence_label: "high",
      confidence_score: 0.92,
    },
    {
      id: "ALT-7002",
      title: "Credential Dumping Detected: LSASS Access",
      severity: "critical",
      status: "new",
      source: "Microsoft Defender",
      created_at: "2026-11-30T07:15:00Z",
      updated_at: "2026-11-30T07:20:00Z",
      tenant_id: "default",
      risk_score: 94,
      confidence_label: "high",
      confidence_score: 0.88,
    },
  ],
  total: 2,
  page: 1,
  page_size: 25,
  facets: {
    by_severity: { critical: 1, high: 1 },
    by_status: { new: 2 },
    unresolved: 2,
  },
};

function alertEnvelope(id: string, title: string) {
  return {
    id,
    title,
    severity: "high",
    status: "new",
    source: "CrowdStrike",
    created_at: "2026-11-30T08:30:00Z",
    updated_at: "2026-11-30T08:35:00Z",
    tenant_id: "default",
    risk_score: 87,
    narrative: `**High** alert: ${title}.`,
    related_entities: [],
    mini_timeline: [],
    recommended_actions: [],
  };
}

function portfolioTenant(index: number, name: string) {
  return {
    tenant_id: `t-${index}`,
    slug: `tenant-${index}`,
    name,
    is_active: true,
    open_alerts: 40 - index * 10,
    critical_alerts: index,
    high_alerts: 5,
    untriaged_alerts: 7,
    synthetic_alerts: 0,
    open_cases: 3,
    sla_breached_cases: index === 1 ? 2 : 0,
    mttr_minutes: 90 + index,
    connectors: { total: 4, healthy: 4 - index, stale: index, error: 0 },
    last_event_at: "2026-11-30T09:00:00Z",
    limits: [],
    limits_exhausted: 0,
    limits_warning: 0,
  };
}

const PORTFOLIO = {
  org_id: "org-1",
  org_slug: "acme-mssp",
  org_name: "Acme MSSP",
  org_role: "owner",
  portfolio_wide: true,
  scoped_tenants: 2,
  summary: {
    tenants: 2,
    tenants_active: 2,
    open_alerts: 70,
    critical_alerts: 1,
    high_alerts: 10,
    untriaged_alerts: 14,
    synthetic_alerts: 0,
    open_cases: 6,
    sla_breached_cases: 2,
    mttr_minutes: 95,
    connectors_total: 8,
    connectors_healthy: 7,
    connectors_stale: 1,
    connectors_error: 0,
    tenants_with_exhausted_limits: 0,
    tenants_with_limit_warnings: 0,
    tenants_without_connectors: 0,
  },
  tenants: [portfolioTenant(0, "Globex Industrial"), portfolioTenant(1, "Initech Finance")],
};

// ---------------------------------------------------------------------------
// Stubs
// ---------------------------------------------------------------------------

test.beforeEach(async ({ page }) => {
  // ONE handler, dispatching on the URL. Multiple overlapping page.route
  // registrations invite precedence surprises (a catch-all swallowing the
  // specific envelopes is exactly how these tests first failed); a single
  // dispatcher has no ordering to get wrong. Unmatched API calls get an
  // empty-but-valid envelope so secondary panels render their honest
  // empty states rather than error banners.
  await page.route("**/api/v1/**", (route) => {
    const url = route.request().url();
    const json = (body: unknown) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(body),
      });
    if (url.includes("/api/v1/metrics/dashboard")) return json(DASHBOARD_METRICS);
    // FunnelKpiBar reads data.deltas.* unguarded, so the funnel envelope
    // must be structurally complete — `{}` boundary-crashes the dashboard.
    if (url.includes("/api/v1/metrics/funnel"))
      return json({
        period: "24h",
        events_of_interest: 48210,
        correlation_instances: 1930,
        alerts_generated: 412,
        signal_to_noise: 0.62,
        mttd_seconds: 840,
        signal_to_noise_sample_count: 120,
        mttd_sample_count: 118,
        analyst_queue_depth: 37,
        correlation_efficiency: 0.21,
        alert_yield: 0.0085,
        mitre_coverage: { covered: 34, total: 190, ratio: 0.1789 },
        deltas: {
          events_of_interest: 4.2,
          correlation_instances: -1.1,
          alerts_generated: 2.6,
          signal_to_noise: 0.8,
          mttd_seconds: -3.4,
          analyst_queue_depth: 1.2,
        },
      });
    if (url.includes("/api/v1/alerts/ALT-7001"))
      return json(alertEnvelope("ALT-7001", "Suspicious PowerShell Execution via Encoded Command"));
    if (url.includes("/api/v1/alerts/ALT-7002"))
      return json(alertEnvelope("ALT-7002", "Credential Dumping Detected: LSASS Access"));
    // Order matters within the dispatcher too: the portfolio ALERTS feed
    // contains "/mssp/portfolio" as a prefix and expects an ARRAY — match
    // it before the portfolio object.
    if (url.includes("/api/v1/mssp/portfolio/alerts")) return json([]);
    // The two panels below the grid read their own endpoints under the same
    // prefix; each gets its real, empty shape rather than the portfolio.
    if (url.includes("/api/v1/mssp/portfolio/agentic-clusters"))
      return json({
        window_hours: 168,
        min_tenants: 2,
        totals: { clusters: 0, tenants_affected: 0, tenants_in_scope: 2 },
        clusters: [],
      });
    if (url.includes("/api/v1/mssp/portfolio/hosts"))
      return json({
        window_hours: 24,
        totals: { tenants: 0, hosts: 0, tenants_without_telemetry: 0 },
        tenants: [],
      });
    if (url.includes("/api/v1/mssp/portfolio")) return json(PORTFOLIO);
    if (url.includes("/api/v1/alerts")) return json(ALERTS_LIST);
    // Array-shaped endpoints crash on `{}` — SavedViewsBar maps over this.
    if (url.includes("/api/v1/saved-views")) return json([]);
    if (url.includes("/api/v1/queue")) return json({ entities: [], total: 0 });
    return json({});
  });
});

// ---------------------------------------------------------------------------
// 1. Dashboard bento + shortcut overlay
// ---------------------------------------------------------------------------

test("dashboard renders the bento hero and the ? overlay opens", async ({ page }) => {
  await page.goto("/dashboard");

  // Hero tile: label + the honest-first ticker numeral (128 renders as
  // text immediately; the count-up is an enhancement).
  await expect(page.getByText("Active Alerts", { exact: true }).first()).toBeVisible({
    timeout: 15_000,
  });
  await expect(page.getByText("Severity distribution", { exact: false }).first()).toBeVisible();

  // The keyboard surface announces itself: ? opens the glass overlay.
  await page.keyboard.press("?");
  const dialog = page.getByRole("dialog", { name: "Keyboard shortcuts" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText("Open the command palette")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
});

// ---------------------------------------------------------------------------
// 2. Keyboard-first queue
// ---------------------------------------------------------------------------

test("J/K walks the alert queue and the rail follows; Escape closes it", async ({ page }) => {
  await page.goto("/alerts?view=alerts");

  const queue = page.getByRole("group", { name: /Alert queue/ });
  await expect(
    page.getByText("Suspicious PowerShell Execution via Encoded Command").first(),
  ).toBeVisible({ timeout: 15_000 });

  // Focus the queue and walk down: J selects the first row, J again the
  // second; the rail (aside landmark) shows the selection's envelope.
  await queue.focus();
  await page.keyboard.press("j");
  const rail = page.getByLabel("Investigation rail", { exact: true });
  await expect(rail.getByText("Suspicious PowerShell Execution via Encoded Command").first()).toBeVisible({
    timeout: 10_000,
  });

  await page.keyboard.press("j");
  await expect(rail.getByText("Credential Dumping Detected: LSASS Access").first()).toBeVisible({
    timeout: 10_000,
  });

  await page.keyboard.press("k");
  await expect(rail.getByText("Suspicious PowerShell Execution via Encoded Command").first()).toBeVisible({
    timeout: 10_000,
  });

  // Escape clears the selection; the placeholder rail returns.
  await page.keyboard.press("Escape");
  await expect(page.getByText("Select an alert to investigate").first()).toBeVisible();
});

// ---------------------------------------------------------------------------
// 3. Long-tail: the MSSP portfolio on the shared grid
// ---------------------------------------------------------------------------

test("the MSSP portfolio renders on the virtualized grid and sorts", async ({ page }) => {
  await page.goto("/mssp");

  const grid = page.getByRole("table", { name: "Tenant portfolio" });
  await expect(grid).toBeVisible({ timeout: 15_000 });
  await expect(grid.getByText("Globex Industrial")).toBeVisible();
  await expect(grid.getByText("Initech Finance")).toBeVisible();

  // A declared sortValue renders a real sort control that announces its
  // direction.
  const openAlerts = grid.getByRole("button", { name: /open alerts/i });
  await openAlerts.click();
  await expect(grid.getByRole("columnheader", { name: /open alerts/i })).toHaveAttribute(
    "aria-sort",
    "ascending",
  );
});
