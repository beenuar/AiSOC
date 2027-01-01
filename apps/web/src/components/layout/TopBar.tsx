'use client';

import Link from 'next/link';

import { useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import { ThemeToggle } from '@/components/theme/ThemeToggle';
import { authApi, type AuthUser } from '@/lib/api';
import { TimeWindowSelector } from './TimeWindowSelector';
import { TenantSwitcher } from './TenantSwitcher';
import { RoleBadge } from './RoleBadge';
import { useTenant } from './TenantProvider';

/** Two uppercase initials from whatever identity fields the account has. */
function initialsFor(user: AuthUser | null): string {
  const source = user?.username?.trim() || user?.email?.split('@')[0] || '';
  if (!source) return '·';
  const parts = source.split(/[.\s_-]+/).filter(Boolean);
  const letters = parts.length >= 2 ? parts[0][0] + parts[1][0] : source.slice(0, 2);
  return letters.toUpperCase();
}

// Order matters: longer/more specific paths first so startsWith() picks
// the right label for nested routes (e.g. /detection/catalog before /detection).
const routeLabels: Record<string, { title: string; description: string }> = {
  '/detection/catalog': { title: 'Detection Catalog', description: 'Curated rule packs and templates' },
  '/settings/rbac': { title: 'Roles & Permissions', description: 'Access control and team management' },
  '/settings/mfa': { title: 'Two-factor authentication', description: 'Your second factor, and whether this tenant requires one' },
  '/settings/users': { title: 'Users', description: 'Member and role management' },
  '/settings/expected-activity': { title: 'Expected activity', description: 'Who is expected to do what, and how triage uses it' },
  '/dashboards/soc-insights': { title: 'SOC Insights', description: 'Operational performance and trends' },
  '/dashboards/operations': { title: 'SOC operations', description: 'Detection pipeline health and throughput' },
  '/dashboard': { title: 'Dashboard', description: 'SOC overview and metrics' },
  '/alerts': { title: 'Alerts', description: 'Security alerts and incidents' },
  '/cases': { title: 'Cases', description: 'Incident case management' },
  '/campaigns': { title: 'Campaigns', description: 'Attack stories that span alerts, hosts and days' },
  '/agentic': { title: 'AI Attack Agents', description: 'Sources whose requests show the loop an AI attack agent runs' },
  '/hunt': { title: 'Threat Hunting', description: 'Proactive threat hunts and queries' },
  '/detection': { title: 'Detection Rules', description: 'SIEM detection rules and tuning' },
  '/threat-intel': { title: 'Threat Intelligence', description: 'IOC lookup and threat feeds' },
  '/threat-informed': { title: 'Threat-Informed Gaps', description: 'Coverage gaps ranked by who targets you' },
  '/graph': { title: 'Attack Graph', description: 'Visualize relationships across alerts and assets' },
  '/copilot': { title: 'AI Copilot', description: 'AI-assisted investigation and triage' },
  '/playbooks': { title: 'Playbooks', description: 'Automated response and SOAR workflows' },
  '/response/cloud': { title: 'Cloud Containment', description: 'The same response verbs on AWS, Azure and GCP' },
  '/marketplace': { title: 'Marketplace', description: 'Plugins, integrations, and content packs' },
  '/honeytokens': { title: 'Honeytokens', description: 'Deception assets and trip-wire alerts' },
  '/a2a': { title: 'Agent-to-Agent', description: 'AiSOC as an A2A agent, and the outside agents it delegates to' },
  '/ai-estate': { title: 'AI Estate', description: 'Observed AI apps, agents, MCP servers, keys and grants' },
  '/training': { title: 'Training', description: 'Work closed incidents again, blind, and see how you did' },
  '/purple-team': { title: 'Purple Team', description: 'Adversary emulation and detection coverage' },
  '/connectors': { title: 'Connectors', description: 'Security tool integrations' },
  '/compliance': { title: 'Compliance', description: 'Frameworks, controls, and evidence' },
  '/sla': { title: 'SLA Tracking', description: 'Response time targets and breach risk' },
  '/audit': { title: 'Audit Log', description: 'Platform activity and security events' },
  '/settings': { title: 'Settings', description: 'Platform configuration' },
  '/': { title: 'Dashboard', description: 'SOC overview and metrics' },
};

interface TopBarProps {
  /**
   * When true, the demo banner is rendered above this bar so we shift the
   * fixed-position TopBar down by its height (h-9 = 36px). Driven by
   * `AppShell` which reads `isDemoMode()` once at render.
   */
  demoOffset?: boolean;
}

export function TopBar({ demoOffset = false }: TopBarProps) {
  const pathname = usePathname();
  const [now, setNow] = useState<Date | null>(null);
  const [shortcut, setShortcut] = useState<'⌘K' | 'Ctrl K'>('⌘K');
  const { userRole } = useTenant();
  // Read client-side only (same pattern as the clock): the stored identity
  // lives in localStorage, which the server render cannot see.
  const [user, setUser] = useState<AuthUser | null>(null);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const accountMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setUser(authApi.currentUser());
  }, []);

  useEffect(() => {
    if (!accountMenuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (accountMenuRef.current && !accountMenuRef.current.contains(event.target as Node)) {
        setAccountMenuOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setAccountMenuOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [accountMenuOpen]);

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await authApi.logout();
    } catch {
      /* best-effort revocation — never trap the operator in a session */
    } finally {
      // A full navigation, deliberately: it tears down every provider's
      // in-memory state along with the cleared storage.
      window.location.assign('/login');
    }
  };

  // Update the clock every second on the client only (avoids hydration drift).
  useEffect(() => {
    setNow(new Date());
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Show the right OS-specific shortcut hint without breaking SSR.
  useEffect(() => {
    if (typeof navigator === 'undefined') return;
    const isMac = /Mac|iPod|iPhone|iPad/.test(navigator.platform);
    setShortcut(isMac ? '⌘K' : 'Ctrl K');
  }, []);

  // Match the most specific path first. Object insertion order is preserved
  // and routeLabels lists nested routes (e.g. /detection/catalog) before
  // their parents so startsWith() picks the deepest match.
  const routeKey = Object.keys(routeLabels).find(
    (key) => key !== '/' && (pathname === key || pathname.startsWith(`${key}/`))
  ) || (pathname === '/' ? '/' : null);

  // Derive a sensible title for unknown routes from the URL itself instead
  // of silently falling back to "Alerts", which used to make every page
  // look like the alerts page.
  const fallbackFromPath = (() => {
    const segment = pathname.split('/').filter(Boolean)[0] ?? '';
    const title = segment
      ? segment
          .split('-')
          .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
          .join(' ')
      : 'AiSOC';
    return { title, description: '' };
  })();

  const routeInfo = routeKey ? routeLabels[routeKey] : fallbackFromPath;

  const openPalette = () => {
    // Synthesize the same keystroke the palette listens for. Keeps a single
    // source of truth — the palette itself owns the open/close logic.
    const event = new KeyboardEvent('keydown', {
      key: 'k',
      metaKey: true,
      ctrlKey: true,
      bubbles: true,
    });
    window.dispatchEvent(event);
  };

  const timeStr = now
    ? now.toLocaleTimeString('en-US', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      })
    : '—';
  const dateStr = now
    ? now.toLocaleDateString('en-US', {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        year: 'numeric',
      })
    : '';

  return (
    <header
      className={`fixed left-60 right-0 h-16 flex items-center justify-between px-6 bg-surface-raised/90 backdrop-blur-sm border-b border-surface-border z-20 ${
        demoOffset ? 'top-9' : 'top-0'
      }`}
    >
      {/* Page title. One line each, truncated rather than wrapped: as a plain
          flex item it shrank to its longest word when the right-hand group
          grew, and a five-line title in a 64px bar was clipped off the top. */}
      <div className="min-w-[7rem] max-w-[18rem] shrink">
        <h1 className="truncate text-base font-semibold text-fg-primary leading-tight" title={routeInfo.title}>
          {routeInfo.title}
        </h1>
        <p className="truncate text-xs text-fg-subtle" title={routeInfo.description}>
          {routeInfo.description}
        </p>
      </div>

      {/* Center: command palette launcher. Below xl it is the icon alone, so
          the title keeps room to be read. */}
      <div className="flex-1 min-w-[2.75rem] max-w-lg mx-4 xl:mx-8">
        <button
          type="button"
          onClick={openPalette}
          aria-label="Open command palette"
          className="group relative flex w-full items-center gap-3 rounded-lg border border-surface-border bg-surface-card/60 px-3 py-2 text-left text-sm text-fg-muted transition-all hover:border-brand-500/40 hover:bg-surface-card focus:border-brand-500/60 focus:outline-none focus:ring-2 focus:ring-brand-500/30"
        >
          <svg
            className="h-4 w-4 text-fg-subtle transition-colors group-hover:text-fg-secondary"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
            />
          </svg>
          <span className="hidden flex-1 truncate text-fg-muted group-hover:text-fg-secondary xl:inline">
            Search alerts, cases, rules, or run a command…
          </span>
          <kbd className="pointer-events-none hidden rounded bg-surface-hover px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-fg-secondary xl:inline">
            {shortcut}
          </kbd>
        </button>
      </div>

      {/* Right: time window, tenant, role badge, clock, theme toggle, notifications, user */}
      <div className="flex shrink-0 items-center gap-3">
        {/*
          v1.5 W4: Global time-window selector. Lives next to the tenant
          switcher in the TopBar so every page reads from the same context.
          Hidden on small screens to keep the bar from wrapping.
        */}
        <div className="hidden md:block">
          <TimeWindowSelector />
        </div>

        {/*
          v1.5 W5: Tenant switcher. For MSSP parents this is a dropdown of
          tenants they can pivot into; for standalone tenants this collapses
          into a read-only badge.
        */}
        <div className="hidden md:block">
          <TenantSwitcher />
        </div>

        {/*
          v1.5 W5: Role badge — surfaces the operator's effective role
          (analyst / analyst-lead / admin / viewer / mssp-admin) so
          permission boundaries are visible at a glance. The badge intentionally
          renders even when userRole is null so the slot doesn't reflow as it
          resolves.
        */}
        <div className="hidden lg:block">
          <RoleBadge role={userRole} />
        </div>

        {/* Divider between v1.5 console context and existing top-bar chrome. */}
        <div className="hidden xl:block h-6 w-px bg-surface-border" aria-hidden />

        {/* Clock. xl and up only: below that the bar cannot hold it and the
            page title both. */}
        <div className="text-right hidden xl:block">
          <p className="text-sm font-mono text-fg-secondary" suppressHydrationWarning>{timeStr}</p>
          <p className="text-xs text-fg-subtle" suppressHydrationWarning>{dateStr}</p>
        </div>

        {/* Theme toggle (WS-F1) */}
        <ThemeToggle />

        {/* Notifications — the alert inbox is the notification surface;
            the bell deep-links there instead of opening a dead dropdown. */}
        <Link
          href="/alerts"
          aria-label="Open notifications"
          className="relative p-1.5 text-fg-muted hover:text-fg-primary transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/50 rounded"
        >
          <svg
            className="w-5 h-5"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            aria-hidden
          >
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M14.857 17.082a23.848 23.848 0 005.454-1.31A8.967 8.967 0 0118 9.75v-.7V9A6 6 0 006 9v.75a8.967 8.967 0 01-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 01-5.714 0m5.714 0a3 3 0 11-5.714 0" />
          </svg>
          <span
            aria-hidden
            className="absolute top-1 right-1 w-2 h-2 bg-red-500 rounded-full ring-2 ring-surface-raised"
          />
        </Link>

        {/*
          Account menu. This block used to be a styled <div> with a
          cursor-pointer and a hardcoded "SO / SOC Analyst / Admin" — a dead
          control wearing an invented identity (#2150), the same class the
          bell above was cured of. It now renders the signed-in account and
          opens a real menu whose Sign out revokes the session server-side
          before clearing the client.
        */}
        <div className="relative" ref={accountMenuRef}>
          <button
            type="button"
            onClick={() => setAccountMenuOpen((v) => !v)}
            aria-haspopup="menu"
            aria-expanded={accountMenuOpen}
            aria-label={user ? `Account menu for ${user.email}` : 'Account menu'}
            className="flex items-center gap-2 rounded p-1 -m-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/50"
          >
            <span className="w-8 h-8 rounded-full bg-brand-600 flex items-center justify-center text-xs font-bold text-white">
              {initialsFor(user)}
            </span>
            <span className="hidden lg:block text-left">
              <span className="block text-xs font-medium text-fg-secondary">
                {user ? user.username || user.email.split('@')[0] : 'Account'}
              </span>
              {user && <span className="block text-xs text-fg-subtle">{userRole ?? user.role}</span>}
            </span>
          </button>

          {accountMenuOpen && (
            <div
              role="menu"
              aria-label="Account"
              className="absolute right-0 top-full mt-2 w-64 rounded-lg border border-surface-border bg-surface-raised shadow-xl z-50 py-1"
            >
              <div className="px-3 py-2 border-b border-surface-border">
                <p className="text-sm font-medium text-fg-primary truncate">{user?.email ?? 'Not signed in'}</p>
                {user && <p className="text-xs text-fg-subtle">{userRole ?? user.role}</p>}
              </div>
              <Link
                href="/settings"
                role="menuitem"
                onClick={() => setAccountMenuOpen(false)}
                className="block px-3 py-2 text-sm text-fg-secondary hover:bg-surface-hover hover:text-fg-primary"
              >
                Settings
              </Link>
              <button
                type="button"
                role="menuitem"
                onClick={handleSignOut}
                disabled={signingOut}
                className="block w-full text-left px-3 py-2 text-sm text-fg-secondary hover:bg-surface-hover hover:text-fg-primary disabled:opacity-60"
              >
                {signingOut ? 'Signing out…' : 'Sign out'}
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
