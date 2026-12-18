'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  authApi,
  delegatedTenant,
  msspApi,
  switchTenant,
  tenantsApi,
  type AuthUser,
  type ChildTenant,
  type MyTenant,
} from '@/lib/api';

export interface TenantOption {
  /** Stable tenant UUID — matches the `X-Tenant-Id` header value. */
  id: string;
  /** Human-readable display name. */
  name: string;
  /** What kind of tenant this is (parent / child / standalone). */
  role: 'parent' | 'child' | 'standalone';
}

interface TenantContextValue {
  /** Tenant the active session is currently operating against. */
  current: TenantOption | null;
  /** Every tenant the operator can flip to (incl. `current`). */
  available: TenantOption[];
  /** The signed-in user's *org-level* role (analyst / responder / admin / …). */
  userRole: string | null;
  /**
   * Switch tenant. A child needs a delegated session the API grants under an
   * active MSSP delegation; on refusal the session is unchanged and `error`
   * says why. Resolves after the page starts reloading.
   */
  setTenant: (tenantId: string) => Promise<void>;
  /** True while we're loading the tenant list (e.g. on first paint). */
  loading: boolean;
  /** Last error, if any — surfaced through the TopBar role badge tooltip. */
  error: string | null;
}

const TenantContext = createContext<TenantContextValue | null>(null);

function toOption(t: MyTenant | (ChildTenant & { domain?: string | null })): TenantOption {
  // Normalise the two API response shapes (MyTenant vs ChildTenant) into one
  // dropdown-friendly type. ChildTenant.mssp_role is always 'child' (by the
  // /mssp/children query filter) but we coerce defensively.
  const role: TenantOption['role'] =
    t.mssp_role === 'parent' || t.mssp_role === 'child'
      ? t.mssp_role
      : 'standalone';
  return { id: t.id, name: t.name, role };
}

/**
 * Tracks the active tenant + every tenant the user can flip to (W5).
 *
 * For a standalone tenant user, `available` is `[current]` and the
 * TenantSwitcher renders as a read-only RoleBadge. For an MSSP parent
 * operator, `available` lists `[parent, ...children]` and the switcher
 * actually opens.
 *
 * Switching to a child asks the API for a delegated session, which it grants
 * only under an active `mssp_delegations` row, and swaps the credential (see
 * `switchTenant` in `lib/api.ts`). It used to write a tenant id that went out
 * as an `X-Tenant-Id` header the API never reads, so the badge showed the
 * customer while every request ran in the parent. The page reloads after a
 * switch because every SWR key holds the previous tenant's data.
 */
export function TenantProvider({ children }: { children: ReactNode }) {
  const [current, setCurrent] = useState<TenantOption | null>(null);
  const [available, setAvailable] = useState<TenantOption[]>([]);
  const [userRole, setUserRole] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      // The user record is in localStorage (post-login) so we can populate
      // `userRole` and a fallback `current` synchronously without waiting on
      // the network. This avoids a flicker of "loading…" in the TopBar for
      // returning users.
      const user: AuthUser | null = authApi.currentUser();
      if (!cancelled) setUserRole(user?.role ?? null);

      // No bearer token → don't bother hitting protected endpoints; the
      // TopBar will simply render without the badge. This is the demo-page /
      // logged-out fallback.
      if (!authApi.isAuthenticated()) {
        if (!cancelled) {
          setLoading(false);
        }
        return;
      }

      // Acting in a child under a delegated session: the portfolio and the
      // person's own tenant were recorded when the session started, because
      // the delegated credential reads the child, not the parent.
      const delegated = delegatedTenant();
      if (delegated) {
        if (!cancelled) {
          setAvailable(delegated.portfolio);
          setCurrent({ id: delegated.tenant_id, name: delegated.tenant_name, role: 'child' });
          setError(null);
          setLoading(false);
        }
        return;
      }

      try {
        // Fetch the canonical tenant record first; this is the only one we
        // truly need to render the badge. Children come second and any
        // failure there is non-fatal (e.g. /mssp/children 403 for a
        // tenant-level user).
        const me = await tenantsApi.me();
        if (cancelled) return;
        const meOption = toOption(me);

        // At home the credential's own tenant is the active one: a choice
        // stored locally is not a session in that tenant.
        const activeOption = meOption;

        let children: ChildTenant[] = [];
        if (me.mssp_role === 'parent') {
          try {
            children = await msspApi.listChildren();
          } catch (err) {
            // The comment justified only the 403. A bare catch also absorbed
            // 500s and network failures, so an MSSP parent whose child-tenant
            // endpoint was down saw an empty portfolio in the switcher rather
            // than an error — the reassuring reading of a broken read.
            const status = (err as { status?: number } | null)?.status;
            if (status === 403 || status === 404) {
              children = [];
            } else {
              throw err;
            }
          }
        }
        if (cancelled) return;

        const childOptions = children.map(toOption);
        const list: TenantOption[] = [meOption, ...childOptions];

        setAvailable(list);
        setCurrent(activeOption);
        setError(null);
      } catch (err) {
        if (cancelled) return;
        const message = err instanceof Error ? err.message : 'Failed to load tenant';
        setError(message);
        // We still want a usable badge — synthesise a `current` from the
        // cached auth user so the TopBar isn't blank.
        if (user) {
          const fallback: TenantOption = {
            id: user.tenant_id,
            name: 'My tenant',
            role: 'standalone',
          };
          setCurrent(fallback);
          setAvailable([fallback]);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const setTenant = useCallback(
    async (tenantId: string) => {
      const delegated = delegatedTenant();
      const home = delegated?.home ?? available.find((t) => t.role !== 'child') ?? current;
      if (!home || tenantId === current?.id) return;
      try {
        await switchTenant(tenantId, home, delegated?.portfolio ?? available);
      } catch (err) {
        const status = (err as { status?: number } | null)?.status;
        setError(
          status === 404
            ? 'No active delegation lets you act in that tenant. Ask an administrator of your MSSP tenant to grant one.'
            : err instanceof Error
              ? err.message
              : 'Could not switch tenant',
        );
        return;
      }
      if (typeof window !== 'undefined') {
        // Every SWR key carries the old tenant's data, so start clean.
        window.dispatchEvent(new CustomEvent('aisoc:tenant-switched', { detail: { tenantId } }));
        window.location.reload();
      }
    },
    [available, current],
  );

  const value = useMemo<TenantContextValue>(
    () => ({ current, available, userRole, setTenant, loading, error }),
    [current, available, userRole, setTenant, loading, error],
  );

  return <TenantContext.Provider value={value}>{children}</TenantContext.Provider>;
}

export function useTenant(): TenantContextValue {
  const ctx = useContext(TenantContext);
  if (!ctx) {
    throw new Error('useTenant() must be used inside <TenantProvider>');
  }
  return ctx;
}

/**
 * The active tenant's UUID, or `null` when it is not resolved yet.
 *
 * For surfaces that pass `tenant_id` explicitly in a query string rather than
 * relying on the `X-Tenant-Id` header that `lib/api.ts` attaches. Two of them
 * had `const TENANT_ID = '00000000-0000-0000-0000-000000000001'` hardcoded at
 * module scope, which on any deployment with more than one tenant asks for
 * somebody else's data and renders whatever comes back as the operator's own.
 *
 * `null` is load-bearing: SWR treats a null key as "do not fetch", so a
 * tenant-scoped request waits for the tenant instead of guessing one. Guessing
 * is the failure being removed — note that the literal string `'default'` is
 * not a safe guess either, since the demo seed renames that slug to `demo` and
 * it then matches neither a UUID nor a slug, silently returning nothing.
 */
export function useTenantId(): string | null {
  return useTenant().current?.id ?? null;
}
