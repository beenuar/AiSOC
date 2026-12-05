import { test, expect, type Page } from "@playwright/test";

/**
 * 90-second demo screencast recorder.
 *
 * This spec is the single source of truth for the public product
 * walkthrough video that ships under `apps/web/public/demo/demo.mp4`.
 * Every "Shot N" block below maps 1:1 to a heading in
 * `docs/demo/SCREENCAST_SHOTLIST.md`. Changing the shot order or the
 * narration timing here MUST be reflected in the shot list as part of
 * the same PR — there is no other doc downstream.
 *
 * It runs against whatever `AISOC_SCREENCAST_URL` points at (the
 * playwright config defaults it to the local console on :3000, and
 * `pnpm aisoc:demo --record` threads the resolved web port in). The
 * routes below are the console's current information architecture —
 * `/alerts`, `/cases`, `/threat-intel` — top-level, not under
 * `/dashboard/*`: the previous cut of this spec walked that retired
 * prefix and recorded ninety seconds of 404 page (issue #2172,
 * defect 4).
 *
 * What this spec deliberately does NOT do:
 *   * Assert business behaviour. It's a recorder, not a test. If a
 *     selector goes missing, the recorder still completes and the
 *     resulting video shows the failure visually — the QA value is the
 *     human-reviewed cut, not a green check.
 *   * Mutate state. It only signs in, navigates and idles. Action-
 *     execution coverage lives in the Phase 4.8 e2e suite.
 */

const PRE_ROLL_MS = 2_000; // 0:00 → 0:02 (wordmark)
const SIGN_IN_MS = 4_000; // 0:02 → 0:06 (the honest front door)
const SHOT1_MS = 12_000; // 0:06 → 0:18 (Alert queue, two-pane workbench)
const SHOT2_MS = 14_000; // 0:18 → 0:32 (Investigation Rail)
const SHOT3_MS = 14_000; // 0:32 → 0:46 (AI triage verdict)
const SHOT4_MS = 10_000; // 0:46 → 0:56 (Entity-risk queue)
const SHOT5_MS = 10_000; // 0:56 → 1:06 (Cases)
const SHOT6_MS = 12_000; // 1:06 → 1:18 (Threat intel — live CISA KEV)
const OUTRO_MS = 8_000; // 1:18 → 1:26 (wordmark)

/**
 * UI sign-in through the real login form — same approach as
 * `screenshots/readme-visuals.spec.ts`: the hosted demo's silent
 * auto-login only engages in demo mode with the API reachable at its
 * baked-in origin, so a local capture stack needs the honest front
 * door. Credentials default to the deterministic seeded demo user and
 * can be overridden for recording against a non-demo stack. The
 * password never appears on screen — the form masks it.
 */
async function signIn(page: Page): Promise<void> {
  const email = process.env.AISOC_SCREENCAST_EMAIL ?? "demo@example.com";
  const password = process.env.AISOC_SCREENCAST_PASSWORD ?? "aisoc-demo";
  await page.goto("/login");
  await page.waitForLoadState("domcontentloaded");
  const emailField = page.locator('input[type="email"], input[name="email"]').first();
  if (!(await emailField.count())) return; // already authenticated
  // pressSequentially drives the real keydown/input/change path some
  // controlled forms gate their submit button on; fill() alone left the
  // button disabled.
  await emailField.click();
  await emailField.pressSequentially(email, { delay: 20 });
  const passwordField = page.locator('input[type="password"]').first();
  await passwordField.click();
  await passwordField.pressSequentially(password, { delay: 20 });
  await passwordField.press("Enter");
  // Never swallow this: a recording that starts unauthenticated walks the
  // login page for its whole runtime (the defect-4 gif was literally a 404;
  // a swallowed login is the same class). Fail the leg instead.
  await page.waitForURL((url) => !url.pathname.startsWith("/login"), { timeout: 15_000 });
  await page.locator('button[aria-label^="Account menu"]').first().waitFor({ state: "visible", timeout: 15_000 });
}

/** Bounded readiness retry: the demo seeder finishes after the health
gates open, so the first login attempts can precede the credential —
retry on a fresh /login navigation, then fail loudly (see
readme-visuals.spec.ts for the measured incident). */
async function loginWhenSeeded(page: import("@playwright/test").Page): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await loginWhenSeeded(page);
      return;
    } catch (err) {
      if (attempt >= 8) throw err;
      await page.waitForTimeout(15_000);
    }
  }
}

test.describe.configure({ mode: "serial" });

test("90s product walkthrough", async ({ page }, testInfo) => {
  // --- Pre-roll: the sign-in card as the opening frame. An unauthenticated
  // session is redirected here from `/` anyway, so this is the honest first
  // frame of the product — the front door, not a splash screen.
  await page.goto("/login");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(PRE_ROLL_MS);

  // --- Sign in (kept in the cut: the front door is part of the product) ---
  await signIn(page);
  await page.waitForTimeout(SIGN_IN_MS);

  // --- Shot 1: the alert queue, two-pane workbench ---
  // `?view=alerts` selects the alert grid; the bare route defaults to the
  // entity-risk queue, which gets its own shot below.
  await page.goto("/alerts?view=alerts");
  await page.waitForLoadState("domcontentloaded");
  // We never block hard on a selector — the recorder must finish even if
  // the data shape changes. The shot list timings are wall-clock, not
  // event-driven.
  await page.waitForTimeout(SHOT1_MS);

  // --- Shot 2: open the Investigation Rail beside the queue ---
  const firstAlert = page.locator('a[href^="/alerts/"]').first();
  const firstAlertHref = await firstAlert.getAttribute("href").catch(() => null);
  if (await firstAlert.count()) {
    await firstAlert.click({ noWaitAfter: true }).catch(() => undefined);
  }
  await page.waitForTimeout(SHOT2_MS);

  // --- Shot 3: the alert's automated triage verdict ---
  await page.goto(firstAlertHref ?? "/alerts?view=alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(SHOT3_MS);

  // --- Shot 4: the risk-based entity queue (the /alerts default view) ---
  await page.goto("/alerts");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(SHOT4_MS);

  // --- Shot 5: cases ---
  await page.goto("/cases");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(SHOT5_MS);

  // --- Shot 6: threat intelligence — the live CISA KEV catalogue ---
  await page.goto("/threat-intel");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(SHOT6_MS);

  // --- Outro: the operations dashboard — the whole deployment at a glance
  // as the closing frame. (`/` for an authenticated session redirects here;
  // named explicitly so the closing shot is deterministic.)
  await page.goto("/dashboard");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(OUTRO_MS);

  // Capture a poster frame at the dashboard.
  const posterPath = testInfo.outputPath("demo-poster.png");
  await page.screenshot({ path: posterPath, fullPage: false });
  expect(posterPath).toBeTruthy();
});
