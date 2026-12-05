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
  // Swallowing this wait is how three README captures shipped as the login
  // page (run 47497138566): an unauthenticated leg must FAIL, never shoot.
  await page.waitForURL((url) => !url.pathname.startsWith("/login"), { timeout: 15_000 });
}

/** Login with a bounded readiness retry.

The demo seeder finishes AFTER the web/API health gates open — run
47497138566's one real capture was the file's LAST leg because the
credential only existed by then, and run 47507025566 failed honestly at
the first leg's login for the same reason. Each attempt is a fresh
/login navigation; the bound keeps a genuinely broken stack loud (total
~2 min, well under the seeder's worst observed finish). */
async function loginWhenSeeded(page: import("@playwright/test").Page): Promise<void> {
  const attempts = 8;
  for (let attempt = 1; ; attempt += 1) {
    try {
      await login(page);
      return;
    } catch (err) {
      if (attempt >= attempts) throw err;
      await page.waitForTimeout(15_000);
    }
  }
}

/** Refuse to capture anything unless the authenticated chrome is on screen.

Two layers on purpose: login() already hard-fails on a stuck /login URL,
and this catches the other shape — a route that bounced back to the login
form after navigation. The account-menu button renders only for a stored
session (#2154). */
async function assertAuthenticated(page: import("@playwright/test").Page): Promise<void> {
  await page.locator('button[aria-label^="Account menu"]').first().waitFor({ state: "visible", timeout: 15_000 });
}

test.describe.configure({ mode: "serial" });

/** One page, one login, for the whole file (the documented serial pattern).

A per-test login tripped the house login-throttle on the CI stack — the
first leg authenticated and the next three were refused, which is exactly
the one-real-three-login-pages commit the pipeline pushed (run
47497138566). Serial mode already pins this file to one worker; sharing
the page makes the session span every leg with a single login. */
let page: import("@playwright/test").Page;

test.beforeAll(async ({ browser }) => {
  page = await browser.newPage();
  await loginWhenSeeded(page);
  await assertAuthenticated(page);
});

test.afterAll(async () => {
  await page?.close();
});

test.beforeEach(async () => {
  // The per-leg refusal gate: a session that expired or bounced mid-file
  // fails the leg here rather than shipping a login-page capture.
  await assertAuthenticated(page);
});

test("alerts-queue — the alert grid with the Investigation Rail", async () => {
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

test("entity-risk-queue — the RBA entity queue", async () => {
  await page.goto("/alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("entity-risk-queue.png"), fullPage: false });
});

test("attack-graph — live topology with critical-path glow", async () => {
  await page.goto("/graph");
  await page.waitForLoadState("domcontentloaded");
  // fcose needs a beat to settle its layout before the frame is worth
  // keeping.
  await page.waitForTimeout(5_000);
  await page.screenshot({ path: OUT("attack-graph.png"), fullPage: false });
});

test("soc-operations — the operations dashboard", async () => {
  await page.goto("/dashboards/operations");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("soc-operations.png"), fullPage: false });
});

test("threat-intel-kev — the KEV-aware intel view", async () => {
  await page.goto("/threat-intel");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: OUT("threat-intel-kev.png"), fullPage: false });
});

test("ai-triage-verdict — an alert's automated triage verdict", async () => {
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
