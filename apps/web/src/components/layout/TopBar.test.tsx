import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const pathnameMock = vi.fn(() => '/cases');

vi.mock('next/navigation', () => ({
  usePathname: () => pathnameMock(),
}));

import { authApi } from '@/lib/api';
import { TopBar } from './TopBar';
import { ThemeProvider } from '../theme/ThemeProvider';
import { TimeWindowProvider } from './TimeWindowProvider';
import { TenantProvider } from './TenantProvider';

// TopBar depends on three React contexts:
//  - <ThemeProvider/>      for the WS-F1 theme toggle (`useTheme`)
//  - <TimeWindowProvider/> for the v1.5 W4 global time-window selector
//  - <TenantProvider/>     for the v1.5 W5 tenant switcher + role badge
// Wrap all three here so each test reads naturally without re-stating the
// provider scaffolding.
function renderTopBar() {
  return render(
    <ThemeProvider>
      <TimeWindowProvider>
        <TenantProvider>
          <TopBar />
        </TenantProvider>
      </TimeWindowProvider>
    </ThemeProvider>,
  );
}

describe('TopBar', () => {
  it('shows the per-route title and description for known paths', () => {
    pathnameMock.mockReturnValue('/cases');
    renderTopBar();

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Cases');
    expect(screen.getByText('Incident case management')).toBeInTheDocument();
  });

  it('matches the most specific nested route first', () => {
    // /detection/catalog must win over /detection.
    pathnameMock.mockReturnValue('/detection/catalog');
    renderTopBar();

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Detection Catalog');
  });

  it.each([
    ['/dashboards/soc-insights', 'SOC Insights'],
    ['/dashboards/operations', 'SOC operations'],
    ['/dashboard-archive', 'Dashboard Archive'],
    ['/cases/INC-123', 'Cases'],
  ])('labels %s at route segment boundaries', (pathname, title) => {
    pathnameMock.mockReturnValue(pathname);
    renderTopBar();
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
  });

  it('derives a sensible title for unknown routes from the path itself', () => {
    // Regression: previously fell back to "Alerts" for everything unmapped.
    pathnameMock.mockReturnValue('/some-new-page');
    renderTopBar();

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Some New Page');
  });

  it('dispatches a Cmd-K keyboard event when the palette button is clicked', async () => {
    pathnameMock.mockReturnValue('/dashboard');
    renderTopBar();

    const listener = vi.fn();
    window.addEventListener('keydown', listener);

    await userEvent.click(screen.getByRole('button', { name: /open command palette/i }));

    expect(listener).toHaveBeenCalled();
    const event = listener.mock.calls[0][0] as KeyboardEvent;
    expect(event.key).toBe('k');
    expect(event.metaKey).toBe(true);

    window.removeEventListener('keydown', listener);
  });
});

describe('account menu (#2150)', () => {
  // This block replaced a styled, clickable <div> that did nothing and
  // rendered a hardcoded "SO / SOC Analyst / Admin" regardless of who was
  // signed in. Every assertion here fails against that implementation.
  const ACCOUNT = {
    id: 'u-1',
    email: 'dana.hale@example.com',
    username: 'dana.hale',
    role: 'analyst',
    tenant_id: 't-1',
  };

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('renders the signed-in account, not an invented identity', async () => {
    vi.spyOn(authApi, 'currentUser').mockReturnValue(ACCOUNT);
    renderTopBar();

    expect(await screen.findByRole('button', { name: `Account menu for ${ACCOUNT.email}` })).toBeInTheDocument();
    expect(screen.getByText('DH')).toBeInTheDocument();
    expect(screen.queryByText('SOC Analyst')).not.toBeInTheDocument();
    expect(screen.queryByText('SO')).not.toBeInTheDocument();
  });

  it('opens a real menu with the account identity and closes on Escape', async () => {
    vi.spyOn(authApi, 'currentUser').mockReturnValue(ACCOUNT);
    renderTopBar();

    const trigger = await screen.findByRole('button', { name: `Account menu for ${ACCOUNT.email}` });
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    await userEvent.click(trigger);
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('menu', { name: 'Account' })).toBeInTheDocument();
    expect(screen.getByText(ACCOUNT.email)).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Settings' })).toHaveAttribute('href', '/settings');

    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('menu', { name: 'Account' })).not.toBeInTheDocument();
  });

  it('signs out: server revocation first, then a full navigation to /login', async () => {
    vi.spyOn(authApi, 'currentUser').mockReturnValue(ACCOUNT);
    const logout = vi.spyOn(authApi, 'logout').mockResolvedValue(undefined);
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign });
    renderTopBar();

    await userEvent.click(await screen.findByRole('button', { name: `Account menu for ${ACCOUNT.email}` }));
    await userEvent.click(screen.getByRole('menuitem', { name: 'Sign out' }));

    await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'));
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('still navigates to /login when the revocation call itself fails', async () => {
    // An unreachable API must never trap the operator in a signed-in console.
    vi.spyOn(authApi, 'currentUser').mockReturnValue(ACCOUNT);
    vi.spyOn(authApi, 'logout').mockRejectedValue(new Error('api down'));
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign });
    renderTopBar();

    await userEvent.click(await screen.findByRole('button', { name: `Account menu for ${ACCOUNT.email}` }));
    await userEvent.click(screen.getByRole('menuitem', { name: 'Sign out' }));

    await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'));
  });

  it('renders an honest fallback when nobody is stored', async () => {
    vi.spyOn(authApi, 'currentUser').mockReturnValue(null);
    renderTopBar();

    expect(await screen.findByRole('button', { name: 'Account menu' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Account menu' }));
    expect(screen.getByText('Not signed in')).toBeInTheDocument();
  });
});
