/**
 * The MSSP portfolio dashboard renders through the i18n catalogue.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';

const swrData = vi.hoisted(() => new Map<string, unknown>());

vi.mock('swr', () => ({
  __esModule: true,
  default: (key: unknown) => {
    const k = typeof key === 'string' ? key : JSON.stringify(key);
    return { data: swrData.get(k), error: undefined, isLoading: !swrData.has(k), mutate: vi.fn() };
  },
}));

vi.mock('@/lib/api', () => ({
  __esModule: true,
  ApiError: class ApiError extends Error {},
  msspApi: { getPortfolio: vi.fn(), listPortfolioAlerts: vi.fn() },
  authApi: { currentUser: () => null, updateUserPreferences: () => Promise.resolve({}) },
}));

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}));

import { LOCALE_STORAGE_KEY, type LocaleCode } from '@/lib/i18n';
import { LocaleProvider } from '@/components/i18n/LocaleProvider';
import MSSPDashboardView from './MSSPDashboardView';

const TENANT = {
  tenant_id: '11111111-1111-1111-1111-111111111111',
  name: 'Northwind Manufacturing',
  slug: 'northwind',
  relationship: 'owner',
  is_active: false,
  open_alerts: 7,
  critical_alerts: 2,
  high_alerts: 3,
  untriaged_alerts: 4,
  synthetic_alerts: 0,
  open_cases: 3,
  sla_breached_cases: 1,
  mttr_minutes: 45,
  connectors: { total: 0, healthy: 0, stale: 0, error: 0 },
  last_event_at: null,
  limits: [],
  limits_exhausted: 0,
  limits_warning: 0,
};

const SUMMARY = {
  tenants: 1,
  tenants_active: 0,
  open_alerts: 7,
  critical_alerts: 2,
  high_alerts: 3,
  untriaged_alerts: 4,
  synthetic_alerts: 0,
  open_cases: 3,
  sla_breached_cases: 1,
  mttr_minutes: 45,
  connectors_total: 0,
  connectors_healthy: 0,
  connectors_stale: 0,
  connectors_error: 0,
  tenants_with_exhausted_limits: 0,
  tenants_with_limit_warnings: 0,
  tenants_without_connectors: 1,
};

function renderIn(locale: LocaleCode) {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  return render(
    <LocaleProvider>
      <MSSPDashboardView />
    </LocaleProvider>
  );
}

beforeEach(() => {
  swrData.clear();
  window.localStorage.clear();
  swrData.set('mssp-portfolio', {
    org_id: '22222222-2222-2222-2222-222222222222',
    org_slug: 'example-operator',
    org_name: 'Example Operator',
    org_role: 'owner',
    portfolio_wide: true,
    scoped_tenants: 1,
    summary: SUMMARY,
    tenants: [TENANT],
  });
  swrData.set('mssp-portfolio-alerts', [
    {
      alert_id: 'a1',
      title: 'Suspicious sign-in',
      severity: 'critical',
      tenant_id: TENANT.tenant_id,
      tenant_name: TENANT.name,
      event_time: '2026-09-20T10:00:00Z',
      created_at: '2026-09-20T10:00:00Z',
    },
  ]);
});

afterEach(() => cleanup());

describe('the MSSP dashboard in French', () => {
  it('renders its headings, filters, cards and states in French', () => {
    renderIn('fr');

    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Portefeuille géré');
    expect(screen.getByText("Alertes ouvertes sur l'ensemble du portefeuille")).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Sans connecteur' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Exporter en CSV' })).toBeTruthy();
    expect(screen.getByText("En attente d'un premier verdict")).toBeTruthy();
    expect(screen.getByText('(inactif)')).toBeTruthy();
    expect(screen.getByText('Hôtes envoyant de la télémétrie, par client')).toBeTruthy();
    expect(screen.getByRole('heading', { name: "Agents d'attaque IA chez vos clients" })).toBeTruthy();
    expect(screen.getByText('Critique')).toBeTruthy();
    // The data is the tenant's own and stays as it is.
    expect(screen.getAllByText('Northwind Manufacturing').length).toBeGreaterThan(0);
    expect(screen.getByText('Suspicious sign-in')).toBeTruthy();
    // The English it replaced is gone.
    expect(screen.queryByText('Managed portfolio')).toBeNull();
    expect(screen.queryByText('Export CSV')).toBeNull();
  });
});

describe('the MSSP dashboard in English', () => {
  it('still reads as it did', () => {
    renderIn('en');

    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Managed portfolio');
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeTruthy();
    expect(screen.getByText('Awaiting a first verdict')).toBeTruthy();
  });
});
