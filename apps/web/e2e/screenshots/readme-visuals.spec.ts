import { test } from "@playwright/test";
import { join } from "node:path";

/**
 * README visuals — the six screenshots README.md actually embeds.
 *
 * The older console.spec.ts records a numbered set (01–04) that drifted
 * from what the README references; the monthly console-visuals workflow
 * then diffed only *tracked* paths, so its freshly captured but
 * differently-named PNGs never registered as a change and every run
 * reported "byte-identical". This spec records the exact committed
 * names, so a capture lands where the README looks.
 *
 * Recorder contract (same as console.spec.ts): never block hard on a
 * selector — a drifted UI still produces a screenshot, and a human
 * reviews the PNGs before they land on main. Runs against a seeded demo
 * stack via AISOC_SCREENCAST_URL.
 */

const OUT = (name: string) => join(test.info().outputDir, name);

/**
 * UI login through the real form. The hosted demo's silent auto-login only
 * engages in demo mode with the API reachable at its baked-in origin; a
 * local capture stack with remapped ports needs the honest front door.
 * Credentials default to the deterministic seeded demo user and can be
 * overridden (AISOC_SCREENCAST_EMAIL / AISOC_SCREENCAST_PASSWORD, same
 * variables the screencast recorder reads) so the hand-capture procedure
 * against a real full-profile stack — how entity-risk-queue.png and
 * attack-graph.png are made — runs this exact spec rather than a one-off.
 */
async function login(page: import("@playwright/test").Page): Promise<void> {
  const emailValue = process.env.AISOC_SCREENCAST_EMAIL ?? "demo@example.com";
  const passwordValue = process.env.AISOC_SCREENCAST_PASSWORD ?? "aisoc-demo";
  await page.goto("/login");
  await page.waitForLoadState("domcontentloaded");
  const email = page.locator('input[type="email"], input[name="email"]').first();
  if (!(await email.count())) return; // already authenticated
  // pressSequentially drives the real keydown/input/change path some
  // controlled forms gate their submit button on; fill() alone left the
  // button disabled.
  await email.click();
  await email.pressSequentially(emailValue, { delay: 10 });
  const password = page.locator('input[type="password"]').first();
  await password.click();
  await password.pressSequentially(passwordValue, { delay: 10 });
  await password.press("Enter");
  await page
    .waitForURL((url) => !url.pathname.startsWith("/login"), { timeout: 15_000 })
    .catch(() => {});
}

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ page }) => {
  await login(page);
});

test("alerts-queue — the alert grid with the Investigation Rail", async ({ page }) => {
  await page.goto("/alerts?view=alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  // Select the first row so the rail shows an investigation rather than
  // the placeholder — the queue's defining two-pane view.
  const firstRow = page.locator('a[href^="/alerts/"]').first();
  if (await firstRow.count()) {
    await firstRow.click({ noWaitAfter: true }).catch(() => {});
    await page.waitForTimeout(2_500);
  }
  await page.screenshot({ path: OUT("alerts-queue.png"), fullPage: false });
});

test("entity-risk-queue — the RBA entity queue", async ({ page }) => {
  await page.goto("/alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("entity-risk-queue.png"), fullPage: false });
});

test("attack-graph — live topology with critical-path glow", async ({ page }) => {
  await page.goto("/graph");
  await page.waitForLoadState("domcontentloaded");
  // fcose needs a beat to settle its layout before the frame is worth
  // keeping.
  await page.waitForTimeout(5_000);
  await page.screenshot({ path: OUT("attack-graph.png"), fullPage: false });
});

test("soc-operations — the operations dashboard", async ({ page }) => {
  await page.goto("/dashboards/operations");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("soc-operations.png"), fullPage: false });
});

test("threat-intel-kev — the KEV-aware intel view", async ({ page }) => {
  await page.goto("/threat-intel");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("threat-intel-kev.png"), fullPage: false });
});

test("ai-triage-verdict — an alert's automated triage verdict", async ({ page }) => {
  // The verbatim model rationale renders in the Investigation Rail's
  // "Automated triage" section, which lives in the rail's **Details** tab
  // (InvestigationRail.tsx) — the alert detail page shows the verdict
  // chips but not the model's own text, and the text is the payload this
  // capture exists for. Select the first alert, switch the rail to
  // Details, and let the triage section settle.
  await page.goto("/alerts?view=alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(2_500);
  const firstRow = page.locator('a[href^="/alerts/"]').first();
  if (await firstRow.count()) {
    await firstRow.click({ noWaitAfter: true }).catch(() => {});
    await page.waitForTimeout(2_000);
  }
  const detailsTab = page.getByRole("tab", { name: "Details" }).first();
  if (await detailsTab.count()) {
    await detailsTab.click().catch(() => {});
    await page.waitForTimeout(1_500);
  }
  await page.screenshot({ path: OUT("ai-triage-verdict.png"), fullPage: false });
});
