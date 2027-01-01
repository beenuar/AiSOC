/**
 * The page title in the top bar stays on one line per row and inside the bar.
 *
 * The title block was an ordinary flex item. When the right-hand group grew
 * (a longer tenant name, the keyboard hint), the browser shrank the title to
 * its narrowest word and wrapped it, so "SOC operations / Detection pipeline
 * health and throughput" became five lines in a 64px bar and the first line
 * was clipped off the top. The refreshed README captures of 2027-01-01 showed
 * it on every page they took.
 *
 * API responses are synthetic fixtures; only the layout is under test.
 */
import { expect, test, type Page } from '@playwright/test';

const TENANT = '88888888-8888-4888-8888-888888888888';
const USER = {
  id: 'topbar-title-browser-test',
  email: 'analyst@example.invalid',
  role: 'admin',
  tenant_id: TENANT,
  preferences: {},
};
// Longer than the default tenant's name, as a real customer's often is.
const TENANT_NAME = 'Northwind Managed Security Tenant';
// Three dot-separated parts with no `exp`, which the console reads as a live
// session; a bare string reads as expired and the tenant badge never loads.
const ACCESS_TOKEN = `e30.${Buffer.from(JSON.stringify({ sub: USER.id })).toString('base64url')}.synthetic`;

async function prepare(page: Page) {
  await page.addInitScript(({ tenant, user, token }) => {
    localStorage.setItem('aisoc.activeTenantId', tenant);
    localStorage.setItem('aisoc.responder.user', JSON.stringify(user));
    localStorage.setItem('aisoc.responder.accessToken', token);
    localStorage.setItem('aisoc-theme', 'dark');
  }, { tenant: TENANT, user: USER, token: ACCESS_TOKEN });
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/v1/auth/me' || path === '/api/v1/auth/me/preferences') {
      await route.fulfill({ json: USER });
    } else if (path === '/api/v1/tenants/me/identity') {
      await route.fulfill({ json: { id: TENANT, name: TENANT_NAME, mssp_role: null } });
    } else {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in browser test' } });
    }
  });
}

const ROUTES = [
  { path: '/dashboards/operations', title: 'SOC operations' },
  { path: '/alerts', title: 'Alerts' },
  { path: '/threat-intel', title: 'Threat Intelligence' },
];

for (const width of [1440, 1024]) {
  for (const { path, title } of ROUTES) {
    test(`${path} keeps its title inside the bar at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await prepare(page);
      await page.goto(path);

      const banner = page.getByRole('banner');
      const heading = banner.getByRole('heading', { level: 1, name: title });
      await expect(heading).toBeVisible();
      await expect(banner.getByText(TENANT_NAME)).toBeVisible();

      const bar = (await banner.boundingBox())!;
      const block = heading.locator('xpath=..');
      for (const line of [heading, block.locator('p')]) {
        const box = (await line.boundingBox())!;
        const lineHeight = await line.evaluate((el) => parseFloat(getComputedStyle(el).lineHeight));
        // One rendered line, not a word per line.
        expect(box.height, `${await line.textContent()} wrapped`).toBeLessThanOrEqual(lineHeight + 1);
        // Inside the bar, not clipped off its top or bottom.
        expect(box.y).toBeGreaterThanOrEqual(bar.y);
        expect(box.y + box.height).toBeLessThanOrEqual(bar.y + bar.height);
      }

      // The bar itself does not push the page sideways.
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    });
  }
}
