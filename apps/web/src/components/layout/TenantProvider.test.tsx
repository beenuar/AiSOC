import { describe, expect, it, beforeEach, vi } from 'vitest';
import { act, render, renderHook, screen, waitFor } from '@testing-library/react';
import { TenantProvider, useTenant } from './TenantProvider';

// `@/lib/api` is mocked end-to-end so the provider can be exercised in isolation
// from the real network + localStorage helpers. Each mocked function is a
// `vi.fn` we can program per test.
const currentUserMock = vi.fn();
const isAuthenticatedMock = vi.fn();
const tenantsMeMock = vi.fn();
const msspChildrenMock = vi.fn();
const delegatedTenantMock = vi.fn(() => null as unknown);
const switchTenantMock = vi.fn();

vi.mock('@/lib/api', () => ({
  authApi: {
    currentUser: () => currentUserMock(),
    isAuthenticated: () => isAuthenticatedMock(),
  },
  tenantsApi: {
    me: () => tenantsMeMock(),
  },
  msspApi: {
    listChildren: () => msspChildrenMock(),
  },
  delegatedTenant: () => delegatedTenantMock(),
  switchTenant: (...args: unknown[]) => switchTenantMock(...args),
}));

function wrapper({ children }: { children: React.ReactNode }) {
  return <TenantProvider>{children}</TenantProvider>;
}

beforeEach(() => {
  currentUserMock.mockReset();
  isAuthenticatedMock.mockReset();
  tenantsMeMock.mockReset();
  msspChildrenMock.mockReset();
  delegatedTenantMock.mockReset();
  delegatedTenantMock.mockReturnValue(null);
  switchTenantMock.mockReset();
  switchTenantMock.mockResolvedValue(undefined);
});

describe('TenantProvider', () => {
  it('exits loading=false when the user is not authenticated', async () => {
    currentUserMock.mockReturnValue(null);
    isAuthenticatedMock.mockReturnValue(false);

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.current).toBeNull();
    expect(result.current.available).toEqual([]);
    expect(tenantsMeMock).not.toHaveBeenCalled();
  });

  it('loads the current tenant for a standalone (non-MSSP) user', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@b.com',
      role: 'analyst',
      tenant_id: 't1',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({
      id: 't1',
      name: 'Acme Corp',
      mssp_role: null,
      parent_tenant_id: null,
    });

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.userRole).toBe('analyst');
    expect(result.current.current).toEqual({
      id: 't1',
      name: 'Acme Corp',
      role: 'standalone',
    });
    expect(result.current.available).toHaveLength(1);
    // Standalone users should never trigger the /mssp/children call.
    expect(msspChildrenMock).not.toHaveBeenCalled();
  });

  it('lists [parent, ...children] for an MSSP parent operator', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@mssp.com',
      role: 'mssp-admin',
      tenant_id: 'parent-t',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({
      id: 'parent-t',
      name: 'MSSP Holdings',
      mssp_role: 'parent',
      parent_tenant_id: null,
    });
    msspChildrenMock.mockResolvedValue([
      { id: 'c1', name: 'Customer A', mssp_role: 'child' },
      { id: 'c2', name: 'Customer B', mssp_role: 'child' },
    ]);

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.available.map((t) => t.id)).toEqual(['parent-t', 'c1', 'c2']);
    expect(result.current.available[0].role).toBe('parent');
    expect(result.current.available[1].role).toBe('child');
    expect(result.current.current?.id).toBe('parent-t');
  });

  it('shows the child and the recorded portfolio while a delegated session is active', async () => {
    currentUserMock.mockReturnValue({ id: 'u1', email: 'a@mssp.com', role: 'soc_analyst', tenant_id: 'parent-t' });
    isAuthenticatedMock.mockReturnValue(true);
    delegatedTenantMock.mockReturnValue({
      tenant_id: 'c2',
      tenant_name: 'Customer B',
      role: 'soc_analyst',
      delegation_id: 'd1',
      expires_at: null,
      home: { id: 'parent-t', name: 'MSSP Holdings', role: 'parent' },
      portfolio: [
        { id: 'parent-t', name: 'MSSP Holdings', role: 'parent' },
        { id: 'c2', name: 'Customer B', role: 'child' },
      ],
    });

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.current).toEqual({ id: 'c2', name: 'Customer B', role: 'child' });
    expect(result.current.available.map((t) => t.id)).toEqual(['parent-t', 'c2']);
    // The delegated credential reads the child, so the parent's list is not re-read with it.
    expect(tenantsMeMock).not.toHaveBeenCalled();
    expect(msspChildrenMock).not.toHaveBeenCalled();
  });

  it('at home the active tenant is always the credential\'s own', async () => {
    currentUserMock.mockReturnValue({ id: 'u1', email: 'a@mssp.com', role: 'mssp-admin', tenant_id: 'parent-t' });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({ id: 'parent-t', name: 'MSSP Holdings', mssp_role: 'parent', parent_tenant_id: null });
    msspChildrenMock.mockResolvedValue([{ id: 'c1', name: 'Customer A', mssp_role: 'child' }]);

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.current?.id).toBe('parent-t');
  });

  it('still renders a fallback tenant when /tenants/me errors', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@b.com',
      role: 'analyst',
      tenant_id: 't1',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockRejectedValue(new Error('boom'));

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.error).toBe('boom');
    expect(result.current.current).toEqual({
      id: 't1',
      name: 'My tenant',
      role: 'standalone',
    });
    expect(result.current.available).toHaveLength(1);
  });

  it('tolerates a 403 on /mssp/children for an otherwise-healthy parent', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@mssp.com',
      role: 'mssp-admin',
      tenant_id: 'parent-t',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({
      id: 'parent-t',
      name: 'MSSP Holdings',
      mssp_role: 'parent',
      parent_tenant_id: null,
    });
    // An `ApiError`-shaped 403, which is what `msspApi.listChildren` really
    // throws when the caller lacks `mssp:read`. The old fixture was a plain
    // `Error('403')` — a message, not a status — so the test passed on a
    // `catch {}` that also swallowed 500s and network failures.
    msspChildrenMock.mockRejectedValue(Object.assign(new Error('Forbidden'), { name: 'ApiError', status: 403 }));

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.error).toBeNull();
    expect(result.current.current?.id).toBe('parent-t');
    // No children → switcher will render as a read-only badge upstream.
    expect(result.current.available).toHaveLength(1);
  });

  it('surfaces a server failure on /mssp/children rather than showing an empty portfolio', async () => {
    // An MSSP parent whose child-tenant endpoint is down must not be shown a
    // switcher that says they manage nobody. That is the reassuring reading
    // of a broken read, and it is indistinguishable from having offboarded
    // every customer.
    currentUserMock.mockReturnValue({ id: 'u1', email: 'a@mssp.com', role: 'mssp-admin', tenant_id: 'parent-t' });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({ id: 'parent-t', name: 'MSSP Holdings', mssp_role: 'parent', parent_tenant_id: null });
    msspChildrenMock.mockRejectedValue(Object.assign(new Error('Internal Server Error'), { name: 'ApiError', status: 500 }));

    const { result } = renderHook(() => useTenant(), { wrapper });

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.error).not.toBeNull();
  });

  it('throws when useTenant() is called outside the provider', () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => renderHook(() => useTenant())).toThrow(
      /useTenant\(\) must be used inside <TenantProvider>/,
    );
    err.mockRestore();
  });

  it('setTenant() starts a delegated session, then reloads', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@mssp.com',
      role: 'mssp-admin',
      tenant_id: 'parent-t',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({
      id: 'parent-t',
      name: 'MSSP Holdings',
      mssp_role: 'parent',
      parent_tenant_id: null,
    });
    msspChildrenMock.mockResolvedValue([
      { id: 'c1', name: 'Customer A', mssp_role: 'child' },
    ]);

    // Suppress JSDOM's "not implemented: navigation" noise from
    // `window.location.reload()` — the call is intentional and we just
    // need it to no-op.
    const reloadSpy = vi.fn();
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...window.location, reload: reloadSpy },
    });

    const switchedEvents: CustomEvent[] = [];
    const handler = (e: Event) => switchedEvents.push(e as CustomEvent);
    window.addEventListener('aisoc:tenant-switched', handler as EventListener);

    const { result } = renderHook(() => useTenant(), { wrapper });
    await waitFor(() => expect(result.current.loading).toBe(false));

    await act(async () => {
      await result.current.setTenant('c1');
    });

    expect(switchTenantMock).toHaveBeenCalledWith(
      'c1',
      { id: 'parent-t', name: 'MSSP Holdings', role: 'parent' },
      [
        { id: 'parent-t', name: 'MSSP Holdings', role: 'parent' },
        { id: 'c1', name: 'Customer A', role: 'child' },
      ],
    );
    expect(reloadSpy).toHaveBeenCalledTimes(1);
    expect(switchedEvents).toHaveLength(1);
    expect((switchedEvents[0].detail as { tenantId: string }).tenantId).toBe('c1');

    window.removeEventListener('aisoc:tenant-switched', handler as EventListener);
  });

  it('setTenant() keeps the session and explains a refusal', async () => {
    currentUserMock.mockReturnValue({ id: 'u1', email: 'a@mssp.com', role: 'mssp-admin', tenant_id: 'parent-t' });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({ id: 'parent-t', name: 'MSSP Holdings', mssp_role: 'parent', parent_tenant_id: null });
    msspChildrenMock.mockResolvedValue([{ id: 'c1', name: 'Customer A', mssp_role: 'child' }]);
    switchTenantMock.mockRejectedValue(Object.assign(new Error('Not Found'), { status: 404 }));
    const reloadSpy = vi.fn();
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload: reloadSpy } });

    const { result } = renderHook(() => useTenant(), { wrapper });
    await waitFor(() => expect(result.current.loading).toBe(false));
    await act(async () => {
      await result.current.setTenant('c1');
    });

    expect(reloadSpy).not.toHaveBeenCalled();
    expect(result.current.current?.id).toBe('parent-t');
    expect(result.current.error).toMatch(/No active delegation/);
  });
});

describe('TenantProvider integration with consumers', () => {
  it('exposes current/available/userRole to nested consumers', async () => {
    currentUserMock.mockReturnValue({
      id: 'u1',
      email: 'a@b.com',
      role: 'analyst-lead',
      tenant_id: 't1',
    });
    isAuthenticatedMock.mockReturnValue(true);
    tenantsMeMock.mockResolvedValue({
      id: 't1',
      name: 'Acme',
      mssp_role: null,
      parent_tenant_id: null,
    });

    function Probe() {
      const { current, available, userRole } = useTenant();
      return (
        <ul>
          <li data-testid="role">{userRole ?? ''}</li>
          <li data-testid="current">{current?.name ?? ''}</li>
          <li data-testid="count">{available.length}</li>
        </ul>
      );
    }

    render(
      <TenantProvider>
        <Probe />
      </TenantProvider>,
    );

    expect(screen.getByTestId('role')).toHaveTextContent('analyst-lead');
    await waitFor(() => {
      expect(screen.getByTestId('current')).toHaveTextContent('Acme');
      expect(screen.getByTestId('count')).toHaveTextContent('1');
    });
  });
});
