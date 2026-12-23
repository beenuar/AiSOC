/** Browser navigation uses the real console; API responses are synthetic test fixtures. */
import { expect, test, type Page } from '@playwright/test';

const CASE_ID = '55555555-5555-4555-8555-555555555555';
const APPROVAL_ID = '66666666-6666-4666-8666-666666666666';

const CASE = {
  id: CASE_ID,
  case_number: 'INC-TEST-010',
  title: 'Synthetic test: beacon and new scheduled task on a workstation',
  description: 'Synthetic browser-test data used to verify forensic collection.',
  status: 'investigating',
  severity: 'high',
  alert_ids: [],
  tags: { labels: [] },
  mitre_tactics: ['Persistence'],
  mitre_techniques: [],
  created_at: '2026-12-20T10:00:00Z',
  updated_at: '2026-12-20T10:00:00Z',
};

const PLAN = {
  case_id: CASE_ID,
  stages: ['Persistence'],
  os: 'windows',
  note: '',
  plan: [
    { artifact: 'Generic.Client.Info', reason: "Baseline. Host identity, OS build and the Velociraptor client's own state." },
    { artifact: 'Windows.System.Pslist', reason: 'Baseline. Running processes with command lines and hashes.' },
    { artifact: 'Windows.System.TaskScheduler', reason: 'Persistence. Scheduled tasks and their actions.' },
  ],
};

function collection(results: unknown) {
  return {
    id: APPROVAL_ID,
    hostname: 'WS-4471',
    status: 'approved',
    requested_at: '2026-12-20T10:05:00Z',
    decided_at: '2026-12-20T10:07:00Z',
    plan: PLAN.plan,
    stages: ['Persistence'],
    dispatch_state: 'executed',
    action_id: 'act-1',
    action_status: results ? 'completed' : 'running',
    vendor_id: 'velociraptor',
    results,
  };
}

const RESULTS = {
  read_at: '2026-12-20T10:20:00Z',
  action_status: 'completed',
  read_status: 'succeeded',
  summary: 'FINISHED: 2 rows and 1 files across 1 artifacts',
  error: '',
  collection: {
    state: 'FINISHED',
    artifacts: [
      {
        artifact: 'Windows.System.TaskScheduler',
        rows: [{ Name: '\\Microsoft\\Windows\\Updater', Command: 'C:\\Users\\Public\\upd.exe' }, { Name: '\\GoogleUpdate' }],
        truncated: false,
      },
    ],
  },
};

async function mockBackend(page: Page) {
  const state: { requested: unknown[]; read: boolean } = { requested: [], read: false };
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === `/api/v1/cases/${CASE_ID}/forensics/collections` && request.method() === 'POST') {
      state.requested.push(request.postDataJSON());
      await route.fulfill({ status: 201, json: { ...collection(null), status: 'pending', dispatch_state: null, action_id: null } });
      return;
    }
    if (path === `/api/v1/cases/${CASE_ID}/forensics/collections`) {
      await route.fulfill({ json: { collections: state.requested.length || state.read ? [collection(state.read ? RESULTS : null)] : [] } });
      return;
    }
    if (path === `/api/v1/forensics/collections/${APPROVAL_ID}`) {
      state.read = true;
      await route.fulfill({ json: collection(RESULTS) });
      return;
    }
    const fixtures: Record<string, unknown> = {
      '/api/v1/auth/me': { id: 'fx-user', email: 'analyst@example.com', role: 'admin', tenant_id: 'fx-tenant', preferences: {} },
      [`/api/v1/cases/${CASE_ID}`]: CASE,
      [`/api/v1/cases/${CASE_ID}/forensics/plan`]: PLAN,
      [`/api/v1/cases/${CASE_ID}/related`]: { related: [], limit: 20, has_more: false },
      [`/api/v1/cases/${CASE_ID}/timeline`]: { events: [] },
      [`/api/v1/cases/${CASE_ID}/investigations`]: { runs: [] },
      [`/api/v1/war-rooms/cases/${CASE_ID}`]: [],
      '/api/v1/contextual/actions': { actions: [] },
    };
    if (Object.hasOwn(fixtures, path)) {
      await route.fulfill({ json: fixtures[path] });
    } else {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in browser test' } });
    }
  });
  return state;
}

test('a collection is planned from the case, requested for approval, and its results read back', async ({ page }, testInfo) => {
  const state = await mockBackend(page);
  await page.goto(`/cases/${CASE_ID}`);
  const panel = page.getByRole('region', { name: 'Forensic collection' });
  await expect(panel.getByText('Windows.System.TaskScheduler', { exact: true })).toBeVisible();
  await expect(panel.getByText(/runs once another analyst approves it/)).toBeVisible();

  await panel.getByPlaceholder('Hostname').fill('WS-4471');
  await panel.getByRole('button', { name: 'Request collection' }).click();
  await expect.poll(() => state.requested).toEqual([{ hostname: 'WS-4471', os: 'windows' }]);

  await panel.getByRole('button', { name: 'Read results' }).click();
  await expect(panel.getByText('velociraptor · FINISHED')).toBeVisible();
  await panel.getByText('Windows.System.TaskScheduler', { exact: true }).last().click();
  await expect(panel.getByText(/upd\.exe/)).toBeVisible();
  await testInfo.attach('forensic-collection-synthetic-fixture', { body: await panel.screenshot(), contentType: 'image/png' });
});
