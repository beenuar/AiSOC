/**
 * While services start, the console says so instead of failing page by page.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { StartupBanner } from './StartupBanner';

const fresh = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
);

function answer(body: unknown) {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })));
}

beforeEach(() => vi.unstubAllGlobals());

describe('StartupBanner', () => {
  it('names the services that are not answering yet', async () => {
    answer({ ready: false, services: [{ name: 'api', ready: false }, { name: 'agents', ready: true }, { name: 'ingest', ready: false }] });
    render(<StartupBanner />, { wrapper: fresh });
    expect(await screen.findByText('AiSOC is still starting')).toBeInTheDocument();
    expect(screen.getByTestId('startup-banner')).toHaveTextContent('api, ingest');
    expect(screen.getByTestId('startup-banner')).not.toHaveTextContent('agents');
  });

  it('shows nothing once everything is up', async () => {
    answer({ ready: true, services: [{ name: 'api', ready: true }] });
    const { container } = render(<StartupBanner />, { wrapper: fresh });
    await new Promise((r) => setTimeout(r, 50));
    expect(container).toBeEmptyDOMElement();
  });

  it('shows nothing when the answer is not the startup check', async () => {
    // A test double or proxy that answers every URL with something else.
    answer({});
    const { container } = render(<StartupBanner />, { wrapper: fresh });
    await new Promise((r) => setTimeout(r, 50));
    expect(container).toBeEmptyDOMElement();
  });

  it('adds no second status region to the page', async () => {
    answer({ ready: false, services: [{ name: 'api', ready: false }] });
    render(<StartupBanner />, { wrapper: fresh });
    await screen.findByText('AiSOC is still starting');
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('shows nothing when the startup check itself cannot be reached', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('network'); }));
    const { container } = render(<StartupBanner />, { wrapper: fresh });
    await new Promise((r) => setTimeout(r, 50));
    expect(container).toBeEmptyDOMElement();
  });
});
