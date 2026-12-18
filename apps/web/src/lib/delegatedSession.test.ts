import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  ACTIVE_TENANT_KEY,
  AUTH_REFRESH_KEY,
  AUTH_TOKEN_KEY,
  AUTH_USER_KEY,
  DELEGATED_TENANT_KEY,
  HOME_SESSION_KEY,
  authApi,
  delegatedTenant,
  switchTenant,
} from './api';

const HOME = { id: 'parent-t', name: 'MSSP Holdings', role: 'parent' as const };
const PORTFOLIO = [HOME, { id: 'child-t', name: 'Customer A', role: 'child' as const }];

function token(label: string): string {
  const encode = (value: unknown) =>
    btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${encode({ alg: 'HS256' })}.${encode({ sub: 'u1', jti: label, exp: Math.floor(Date.now() / 1000) + 600 })}.sig`;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const homeAccess = token('home-access');
const homeRefresh = token('home-refresh');
const childAccess = token('child-access');
const childRefresh = token('child-refresh');

beforeEach(() => {
  window.localStorage.clear();
  window.localStorage.setItem(AUTH_TOKEN_KEY, homeAccess);
  window.localStorage.setItem(AUTH_REFRESH_KEY, homeRefresh);
  window.localStorage.setItem(AUTH_USER_KEY, JSON.stringify({ id: 'u1', tenant_id: 'parent-t', role: 'soc_analyst', email: 'a@b' }));
});

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

describe('delegated MSSP sessions', () => {
  it('switching to a child swaps the credential and keeps the home one aside', async () => {
    const fetchMock = vi.fn(async () =>
      json({
        access_token: childAccess,
        refresh_token: childRefresh,
        tenant_id: 'child-t',
        tenant_name: 'Customer A',
        role: 'soc_analyst',
        delegation_id: 'd1',
        expires_at: null,
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    await switchTenant('child-t', HOME, PORTFOLIO);

    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain('/api/v1/mssp/children/child-t/session');
    expect(new Headers(init.headers).get('Authorization')).toBe(`Bearer ${homeAccess}`);
    expect(window.localStorage.getItem(AUTH_TOKEN_KEY)).toBe(childAccess);
    expect(window.localStorage.getItem(AUTH_REFRESH_KEY)).toBe(childRefresh);
    expect(window.localStorage.getItem(ACTIVE_TENANT_KEY)).toBe('child-t');
    expect(JSON.parse(window.localStorage.getItem(HOME_SESSION_KEY) ?? '{}').access).toBe(homeAccess);
    expect(delegatedTenant()).toMatchObject({ tenant_id: 'child-t', tenant_name: 'Customer A', home: HOME });
  });

  it('switching home restores the person\'s own credential', async () => {
    vi.stubGlobal('fetch', vi.fn(async () =>
      json({ access_token: childAccess, refresh_token: childRefresh, tenant_id: 'child-t', tenant_name: 'Customer A', role: 'soc_analyst', delegation_id: 'd1', expires_at: null }),
    ));
    await switchTenant('child-t', HOME, PORTFOLIO);

    await switchTenant('parent-t', HOME, PORTFOLIO);

    expect(window.localStorage.getItem(AUTH_TOKEN_KEY)).toBe(homeAccess);
    expect(window.localStorage.getItem(AUTH_REFRESH_KEY)).toBe(homeRefresh);
    expect(window.localStorage.getItem(HOME_SESSION_KEY)).toBeNull();
    expect(window.localStorage.getItem(DELEGATED_TENANT_KEY)).toBeNull();
    expect(delegatedTenant()).toBeNull();
  });

  it('a refused switch leaves the session exactly as it was', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ detail: 'no active delegation to that tenant' }, 404)));

    await expect(switchTenant('child-t', HOME, PORTFOLIO)).rejects.toMatchObject({ status: 404 });

    expect(window.localStorage.getItem(AUTH_TOKEN_KEY)).toBe(homeAccess);
    expect(window.localStorage.getItem(HOME_SESSION_KEY)).toBeNull();
    expect(delegatedTenant()).toBeNull();
  });

  it('signing out from a child revokes with the home credential and forgets both', async () => {
    vi.stubGlobal('fetch', vi.fn(async () =>
      json({ access_token: childAccess, refresh_token: childRefresh, tenant_id: 'child-t', tenant_name: 'Customer A', role: 'soc_analyst', delegation_id: 'd1', expires_at: null }),
    ));
    await switchTenant('child-t', HOME, PORTFOLIO);
    const logoutFetch = vi.fn(async () => new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', logoutFetch);

    await authApi.logout();

    const [, init] = logoutFetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(new Headers(init.headers).get('Authorization')).toBe(`Bearer ${homeAccess}`);
    for (const key of [AUTH_TOKEN_KEY, AUTH_REFRESH_KEY, HOME_SESSION_KEY, DELEGATED_TENANT_KEY]) {
      expect(window.localStorage.getItem(key)).toBeNull();
    }
  });
});
