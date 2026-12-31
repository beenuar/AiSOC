import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ComponentVersions } from './ComponentVersions';

function serve(components: unknown[], bundleStatus = 200) {
  const calls: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname } = new URL(url, window.location.origin);
    calls.push(pathname);
    if (pathname === '/api/v1/system/components') return Response.json({ components });
    if (pathname === '/api/v1/system/usage-report') {
      return new Response('{"version":"25.3.0"}', {
        headers: { 'content-disposition': 'attachment; filename="aisoc-usage-report-20261231.json"' },
      });
    }
    if (pathname === '/api/v1/system/support-bundle') {
      return bundleStatus === 200
        ? new Response('{"generated_at":"x"}', {
            headers: { 'content-disposition': 'attachment; filename="aisoc-support-bundle-20261231T080000Z.json"' },
          })
        : Response.json({ detail: 'Not allowed' }, { status: bundleStatus });
    }
    return Response.json({});
  });
  return calls;
}

function mount() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      <ComponentVersions consoleVersion="25.3.0" />
    </SWRConfig>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('ComponentVersions', () => {
  it('lists each component with what it reported, and never invents a version', async () => {
    serve([
      { name: 'api', state: 'running', version: '25.3.0', detail: 'revision abc123' },
      { name: 'connectors', state: 'reachable', version: null, detail: 'answered /health' },
      { name: 'threatintel', state: 'unreachable', version: null, detail: 'ConnectError: refused' },
    ]);
    mount();
    const api = await screen.findByRole('row', { name: /api/ });
    expect(api).toHaveTextContent('25.3.0');
    expect(screen.getByRole('row', { name: /console/ })).toHaveTextContent('25.3.0');
    expect(screen.getByRole('row', { name: /connectors/ })).toHaveTextContent('Not reported');
    const ti = screen.getByRole('row', { name: /threatintel/ });
    expect(ti).toHaveTextContent('Unreachable');
    expect(ti).toHaveTextContent('ConnectError: refused');
  });

  it('downloads the support bundle and names the file it saved', async () => {
    const calls = serve([]);
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    mount();
    await userEvent.click(screen.getByRole('button', { name: 'Download support bundle' }));
    await waitFor(() => expect(calls).toContain('/api/v1/system/support-bundle'));
    expect(click).toHaveBeenCalled();
    expect(await screen.findByText(/aisoc-support-bundle-20261231T080000Z\.json/)).toBeInTheDocument();
  });

  it('saves the usage report locally and says nothing was sent', async () => {
    const calls = serve([]);
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    mount();
    expect(screen.getByText(/Nothing is sent/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Download usage report' }));
    await waitFor(() => expect(calls).toContain('/api/v1/system/usage-report'));
    expect(await screen.findByText(/aisoc-usage-report-20261231\.json/)).toBeInTheDocument();
  });

  it('says why a bundle could not be made', async () => {
    serve([], 403);
    mount();
    await userEvent.click(screen.getByRole('button', { name: 'Download support bundle' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Not allowed');
  });
});
