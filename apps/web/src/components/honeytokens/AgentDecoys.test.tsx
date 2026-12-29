import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const apiFetch = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, apiFetch: (url: string, init?: RequestInit) => apiFetch(url, init), apiHeaders: () => ({}) };
});

import { AgentDecoys } from './AgentDecoys';

const TENANT = '11111111-1111-1111-1111-1111111111bb';
const KINDS = [
  { kind: 'env_file', path: '/.env', description: 'An environment file at the site root.' },
  { kind: 'admin_panel', path: '{prefix}/admin', description: 'An admin login that accepts any password.' },
];

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
}

function routes(list: unknown[], plant?: (init?: RequestInit) => Promise<Response>) {
  apiFetch.mockImplementation((url: string, init?: RequestInit) => {
    if (url === '/api/v1/honeytokens/decoys/kinds') return json(KINDS);
    if (url.startsWith('/api/v1/honeytokens?')) return json(list);
    if (url === '/api/v1/honeytokens/decoys' && plant) return plant(init);
    return json({ detail: 'unexpected' }, 500);
  });
}

function renderIt(onShowTouches = vi.fn()) {
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AgentDecoys tenantId={TENANT} onShowTouches={onShowTouches} />
    </SWRConfig>,
  );
  return onShowTouches;
}

describe('AgentDecoys', () => {
  // A block body: a returned function is run as teardown, with no arguments.
  beforeEach(() => {
    apiFetch.mockReset();
  });

  it('reads only this tenant\'s decoys and says what to do when there are none', async () => {
    routes([]);
    renderIt();
    expect(await screen.findByText(/No decoys yet/)).toBeInTheDocument();
    expect(apiFetch).toHaveBeenCalledWith(`/api/v1/honeytokens?tenant_id=${TENANT}&token_type=decoy`, expect.anything());
  });

  it('plants a decoy and shows exactly what to route to the responder', async () => {
    let sent: Record<string, unknown> | null = null;
    routes([], (init) => {
      sent = JSON.parse(String(init?.body));
      return json(
        {
          token: { id: 'd1' },
          deployment: {
            host: 'shop.example.com',
            paths: ['/.env'],
            nginx: 'location = /.env {\n    proxy_pass http://honeytokens-decoys:8015;\n}',
            robots_lines: ['Disallow: /.env'],
            note: 'Route only this path to the responder.',
          },
        },
        201,
      );
    });
    renderIt();
    await screen.findByRole('option', { name: 'env file' });
    fireEvent.change(screen.getByLabelText('Site host'), { target: { value: 'shop.example.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Plant decoy' }));
    const note = await screen.findByRole('status');
    expect(sent).toEqual({ tenant_id: TENANT, kind: 'env_file', host: 'shop.example.com' });
    expect(note).toHaveTextContent('proxy_pass http://honeytokens-decoys:8015');
    expect(note).toHaveTextContent('Disallow: /.env');
  });

  it('says why a decoy was not planted', async () => {
    routes([], () => json({ detail: 'A decoy already answers on that host and path.' }, 409));
    renderIt();
    await screen.findByRole('option', { name: 'env file' });
    fireEvent.change(screen.getByLabelText('Site host'), { target: { value: 'shop.example.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Plant decoy' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Not planted: A decoy already answers on that host and path.');
  });

  it('marks a touched decoy and opens its touches', async () => {
    routes([
      {
        id: 'd1',
        name: 'env_file on shop.example.com',
        status: 'triggered',
        token_value: 'shop.example.com/.env',
        created_at: '2026-12-28T10:00:00Z',
        metadata: { decoy: { kind: 'env_file', host: 'shop.example.com', path: '/.env', prefix: null } },
      },
    ]);
    const onShowTouches = renderIt();
    expect(await screen.findByText('Touched')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Touches' }));
    expect(onShowTouches).toHaveBeenCalledWith('d1');
  });

  it('says so when the decoys cannot be listed rather than showing none', async () => {
    apiFetch.mockImplementation((url: string) =>
      url === '/api/v1/honeytokens/decoys/kinds' ? json(KINDS) : json({ detail: 'down' }, 503),
    );
    renderIt();
    expect(await screen.findByText(/Could not load decoys/)).toBeInTheDocument();
  });
});
