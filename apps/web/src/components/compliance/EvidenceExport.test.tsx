import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import toast from 'react-hot-toast';
import { SWRConfig } from 'swr';
import { afterEach, expect, it, vi } from 'vitest';
import { FrameworkView } from './FrameworkView';
import { SOC2View } from './SOC2View';

vi.mock('react-hot-toast', () => ({ default: { error: vi.fn() } }));

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

async function exportFrom(framework: string, response: Response) {
  const report = document.implementation.createHTMLDocument();
  const popup = { document: report, focus: vi.fn(), print: vi.fn(), close: vi.fn() };
  vi.spyOn(window, 'open').mockReturnValue(popup as unknown as Window);
  const path = `/api/v1/compliance/${framework}`;
  const fetcher = vi.fn(async (url: string) => {
    if (url === path) {
      return Response.json({
        framework: framework.toUpperCase(),
        framework_name: framework.toUpperCase(),
        summary: { total: 9, approved: 3, collected: 0, review: 0, rejected: 0, missing: 6, pct: 33.3 },
        controls: [],
        generated_at: '2026-01-01T00:00:00Z',
      });
    }
    // The export defaults to CSV. Its JSON form contains evidence records, not dashboard controls.
    if (url === path + '/export') return new Response('control_id,control_title');
    if (url === path + '/export?fmt=json') return response;
    throw new Error(`Unexpected request ${url}`);
  });
  vi.stubGlobal('fetch', fetcher);
  render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      {framework === 'soc2' ? <SOC2View /> : <FrameworkView framework={framework} />}
    </SWRConfig>,
  );
  const button = await screen.findByRole('button', { name: /Export PDF/ });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
  return { report, popup, button };
}

it.each(['soc2', 'iso27001'])('prints every %s evidence record from the JSON export', async (framework) => {
  const item = {
    control_id: 'C1', control_title: 'Records & retention', evidence_kind: 'attestation',
    collected_at: '2026-02-01T00:00:00Z', status: 'pending', summary: 'Items < 5 days old',
  };
  const { report, popup } = await exportFrom(framework, Response.json({
    framework: framework.toUpperCase(),
    exported_at: '2026-03-01T00:00:00Z',
    evidence: [item, { ...item, status: 'accepted', summary: 'Review complete' }],
  }));
  await waitFor(() => expect(popup.print).toHaveBeenCalledTimes(1));
  const rows = report.querySelectorAll('tbody tr');
  expect(rows).toHaveLength(2);
  expect(rows[0].textContent).toContain(item.summary);
  expect(rows[0].textContent).toContain(item.control_title);
  expect(rows[1].textContent).toContain('Review complete');
  expect(rows[1].textContent).toContain('accepted');
  expect(report.body.textContent).toContain('2026-03-01T00:00:00Z');
  expect(report.body.textContent).not.toMatch(/undefined|33\.3%|2026-01-01/);
});

it('prints an explicit empty result without inventing a readiness score', async () => {
  const { report, popup } = await exportFrom('soc2', Response.json({
    framework: 'SOC2', exported_at: '2026-03-01T00:00:00Z', evidence: [],
  }));
  await waitFor(() => expect(popup.print).toHaveBeenCalledTimes(1));
  expect(report.body.textContent).toContain('No evidence');
  expect(report.body.textContent).not.toContain('%');
});

it('closes the print window and allows retry when the export fails', async () => {
  const { popup, button } = await exportFrom('iso27001', new Response(null, { status: 503 }));
  await waitFor(() => expect(toast.error).toHaveBeenCalled());
  expect(popup.print).not.toHaveBeenCalled();
  expect(popup.close).toHaveBeenCalled();
  expect(button).toBeEnabled();
});
