/**
 * Capture the cloud model families and the wizard's model step.
 *
 * Driven the way `apps/web/public/screenshots/README.md` documents every
 * other capture in that directory: Playwright at 1440x900 against a signed-in
 * console on a running stack. Not a mock, not demo mode, not a design comp.
 *
 * Run with the console address and administrator credentials in the
 * environment; it writes PNGs and prints what it actually saw on each page so
 * a caption can be written from the page rather than from this file.
 */

import { chromium } from "@playwright/test";
import { mkdir } from "node:fs/promises";

const BASE = process.env.CONSOLE_URL ?? "http://localhost:3099";
const EMAIL = process.env.ADMIN_EMAIL ?? "admin@aisoc.internal";
const PASSWORD = process.env.ADMIN_PASSWORD;
const OUT = process.env.SHOT_DIR ?? "/tmp/shots";

if (!PASSWORD) {
  console.error("ADMIN_PASSWORD is required; refusing to guess.");
  process.exit(2);
}

/** Text of the guidance paragraph currently on screen, for the caption. */
async function guidance(page) {
  const hits = await page
    .locator("p")
    .filter({ hasText: /cannot list|Model Garden|control plane|Azure addresses/i })
    .allInnerTexts();
  return hits.map((t) => t.replace(/\s+/g, " ").trim());
}

async function main() {
  await mkdir(OUT, { recursive: true });
  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();

  // `networkidle`, not `domcontentloaded`: React has to hydrate before the
  // inputs are controlled, and filling an unhydrated field is silently
  // overwritten -- the form then reports no error because nothing was typed.
  await page.goto(`${BASE}/login`, { waitUntil: "networkidle" });
  // Selected by input type rather than by label. The labels wrap their
  // inputs without `htmlFor`, so `getByLabel` resolved to the wrapper and
  // the value never reached the field -- the submit button stayed disabled
  // and the page reported no error, because nothing had been typed.
  await page.locator('input[type="email"]').fill(EMAIL);
  await page.locator('input[type="password"]').fill(PASSWORD);

  // Submit from the field rather than clicking. The button is disabled while
  // the form considers itself incomplete or in flight, and racing that state
  // with a click retries against a disabled element until it times out.
  await page.locator('input[type="password"]').press("Enter");

  try {
    await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 30_000 });
  } catch {
    const shown = await page.locator("body").innerText();
    console.error("still on /login. page said:\n" + shown.slice(0, 600));
    throw new Error("login did not complete");
  }
  console.log(`signed in as ${EMAIL}`);

  // ── The provider picker, on each cloud family ──────────────────────────
  for (const [provider, slug] of [
    ["google-vertex", "byok-vertex"],
    ["aws-bedrock", "byok-bedrock"],
    ["google-gemini", "byok-gemini"],
  ]) {
    await page.goto(`${BASE}/settings?tab=deployment`, { waitUntil: "networkidle" });
    const configure = page.getByRole("button", { name: /configure byok|edit/i }).first();
    await configure.click();
    const select = page.getByRole("combobox", { name: /provider/i });
    await select.selectOption(provider);
    await page.waitForTimeout(400);

    const options = await select.locator("option").allInnerTexts();
    const path = `${OUT}/${slug}.png`;
    await page.screenshot({ path });
    console.log(`\n${slug}.png  provider=${provider}`);
    console.log(`  options on the picker (${options.length}): ${options.join(" | ")}`);
    for (const g of await guidance(page)) console.log(`  guidance: ${g}`);
  }

  // ── The wizard step, with the form open in place ───────────────────────
  await page.goto(`${BASE}/onboarding`, { waitUntil: "networkidle" });
  const step = page.getByText(/choose where the ai runs/i).first();
  await step.scrollIntoViewIfNeeded();
  const inWizard = page.getByRole("button", { name: /configure byok/i }).first();
  await inWizard.click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}/onboarding-model.png` });
  const heading = await page.getByText(/choose where the ai runs/i).first().innerText();
  console.log(`\nonboarding-model.png  step heading: ${heading.replace(/\s+/g, " ")}`);
  console.log(
    `  provider form present: ${await page.getByRole("combobox", { name: /provider/i }).isVisible()}`,
  );

  await browser.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
