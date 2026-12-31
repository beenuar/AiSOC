import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NavigationTestProvider } from '@/test/NavigationTestProvider';
import { ThemeProvider } from '@/components/theme/ThemeProvider';
import { SettingsView } from './SettingsView';

const gateway = vi.hoisted(() => ({ subscribe: vi.fn() }));
const notices = vi.hoisted(() => ({ info: vi.fn(), success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({
  default: Object.assign(notices.info, { success: notices.success, error: notices.error }),
}));
vi.mock('swr', () => ({
  default: () => ({ data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, responderApi: { ...actual.responderApi, subscribe: gateway.subscribe } };
});

const subscription = {
  toJSON: () => ({ endpoint: 'https://push.example/console', keys: { p256dh: 'key', auth: 'auth' } }),
};
const getSubscription = vi.fn();

function renderNotifications() {
  return render(<ThemeProvider><SettingsView /></ThemeProvider>, { wrapper: NavigationTestProvider });
}

function blockLocalSave() {
  vi.spyOn(window.localStorage, 'setItem').mockImplementation(() => { throw new Error('Storage full'); });
}

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, '', '/settings?tab=notifications');
  gateway.subscribe.mockReset().mockResolvedValue({});
  Object.values(notices).forEach((notice) => notice.mockReset());
  getSubscription.mockReset().mockResolvedValue(subscription);
  const registration = { pushManager: { getSubscription } };
  vi.stubGlobal('navigator', {
    userAgent: 'console-regression',
    serviceWorker: {
      getRegistration: vi.fn().mockResolvedValue(registration),
      register: vi.fn().mockResolvedValue(registration),
      ready: Promise.resolve(registration),
    },
  });
  vi.stubGlobal('Notification', { permission: 'granted' });
  vi.stubGlobal('PushManager', class {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('notification settings persistence and gateway outcomes', () => {
  it('applies the selected risk and warns when it cannot be saved locally', async () => {
    renderNotifications();
    blockLocalSave();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Minimum alert risk to notify' }), 'medium');

    await waitFor(() => expect(gateway.subscribe).toHaveBeenCalledWith(expect.objectContaining({
      minimum_alert_severity: 'medium', alert_notifications_enabled: true,
    })));
    expect(notices.info).toHaveBeenCalledWith(expect.stringMatching(/applied.*could not be saved locally/i));
    expect(notices.success).not.toHaveBeenCalled();
  });

  it('sends the disabled alert preference even when the browser cannot persist it', async () => {
    renderNotifications();
    blockLocalSave();
    await userEvent.click(screen.getByRole('switch', { name: 'Desktop notifications' }));

    await waitFor(() => expect(gateway.subscribe).toHaveBeenCalledWith(expect.objectContaining({
      alert_notifications_enabled: false,
    })));
    expect(notices.info).toHaveBeenCalledWith(expect.stringMatching(/could not be saved locally/i));
    expect(notices.success).not.toHaveBeenCalled();
  });

  it('does not claim a save or applied change when neither storage nor a subscription is available', async () => {
    getSubscription.mockResolvedValue(null);
    renderNotifications();
    blockLocalSave();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Minimum alert risk to notify' }), 'low');

    await waitFor(() => expect(notices.error).toHaveBeenCalledWith(expect.stringMatching(/could not save.*no.*subscription/i)));
    expect(gateway.subscribe).not.toHaveBeenCalled();
    expect(notices.success).not.toHaveBeenCalled();
    expect(notices.info).not.toHaveBeenCalled();
  });

  it.each([true, false])('distinguishes a gateway failure from local persistence (saved: %s)', async (saved) => {
    gateway.subscribe.mockRejectedValue(new Error('Gateway unavailable'));
    renderNotifications();
    if (!saved) blockLocalSave();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Minimum alert risk to notify' }), 'medium');

    await waitFor(() => expect(notices.error).toHaveBeenCalledWith(expect.stringContaining('Gateway unavailable')));
    const message = notices.error.mock.calls[0][0] as string;
    expect(message.startsWith('Saved locally')).toBe(saved);
    expect(notices.success).not.toHaveBeenCalled();
  });

  it('enrolls the explicit current preference and reports the local persistence failure', async () => {
    window.localStorage.setItem('aisoc:settings:preferences', JSON.stringify({
      minimumAlertSeverity: 'critical', desktopNotifications: false,
    }));
    renderNotifications();
    blockLocalSave();
    await userEvent.click(screen.getByRole('button', { name: 'Enable / refresh Web Push on this device' }));

    await waitFor(() => expect(gateway.subscribe).toHaveBeenCalledWith(expect.objectContaining({
      minimum_alert_severity: 'critical', alert_notifications_enabled: true,
    })));
    expect(notices.info).toHaveBeenCalledWith(expect.stringMatching(/enabled.*could not be saved locally/i));
    expect(notices.success).not.toHaveBeenCalled();
  });
});

/**
 * Answers each notification settings path from its own queue, so the Slack
 * and Teams panels, which both load on this tab, cannot take each other's
 * responses. Calls are recorded in order per path.
 */
function routeSettings(routes: Record<'slack' | 'teams', unknown[]>) {
  const calls: Record<'slack' | 'teams', [string, RequestInit][]> = { slack: [], teams: [] };
  const fetchSettings = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const path = String(input);
    const key = path.includes('/notifications/teams') ? 'teams' : 'slack';
    calls[key].push([path, init]);
    const next = routes[key].shift();
    return next instanceof Response ? next : Response.json(next ?? routes[key].at(-1) ?? {});
  });
  vi.stubGlobal('fetch', fetchSettings);
  return calls;
}

const teamsDefaults = {
  enabled: false, minimum_severity: 'critical', rule_ids: [], connector_types: [],
  webhook_configured: false, webhook_host: null, last_attempt_at: null, last_outcome: null,
  last_status_code: null, last_error: '', pending: 0,
};

describe('workspace Slack notifications', () => {
  const webhook = 'https://hooks.slack.com/services/TTEST/BTEST/test-placeholder';
  const emptySettings = { enabled: false, minimum_severity: 'high', webhook_configured: false };
  const configuredSettings = { enabled: true, minimum_severity: 'medium', webhook_configured: true };

  it('saves an enabled webhook and severity to the API, not browser storage', async () => {
    const calls = routeSettings({ slack: [emptySettings, configuredSettings], teams: [teamsDefaults] });
    const user = userEvent.setup();
    renderNotifications();

    const toggle = await screen.findByRole('switch', { name: 'Enable Slack alert notifications' });
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    await user.click(toggle);
    await user.click(screen.getByRole('button', { name: 'Save Slack settings' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Add a Slack webhook URL');
    expect(calls.slack).toHaveLength(1);
    const field = screen.getByLabelText('Slack webhook URL');
    expect(field).toHaveAttribute('type', 'password');
    await user.type(field, webhook);
    await user.selectOptions(screen.getByRole('combobox', { name: 'Minimum Slack alert severity' }), 'medium');
    await user.click(screen.getByRole('button', { name: 'Save Slack settings' }));

    await waitFor(() => expect(notices.success).toHaveBeenCalledWith('Slack notification settings saved'));
    const [path, options] = calls.slack[1];
    expect(path).toMatch(/\/api\/v1\/settings\/notifications\/slack$/);
    expect(options.method).toBe('PUT');
    expect(JSON.parse(String(options.body))).toEqual({ enabled: true, minimum_severity: 'medium', webhook_url: webhook });
    expect(field).toHaveValue('');
    expect(JSON.stringify(window.localStorage)).not.toContain(webhook);
  });

  it('loads saved settings without the URL and can turn Slack off without re-entering it', async () => {
    const calls = routeSettings({ slack: [configuredSettings, { ...configuredSettings, enabled: false }], teams: [teamsDefaults] });
    const user = userEvent.setup();
    renderNotifications();

    const toggle = await screen.findByRole('switch', { name: 'Enable Slack alert notifications' });
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByLabelText('Slack webhook URL')).toHaveValue('');
    await user.click(toggle);
    await user.click(screen.getByRole('button', { name: 'Save Slack settings' }));
    await waitFor(() => expect(notices.success).toHaveBeenCalledWith('Slack notification settings saved'));
    expect(JSON.parse(String(calls.slack[1][1].body))).toEqual({ enabled: false, minimum_severity: 'medium' });
  });
});

describe('workspace Microsoft Teams notifications', () => {
  const webhook = 'https://default0000.00.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/0/triggers/manual/paths/invoke?sig=test-placeholder';
  const saved = {
    ...teamsDefaults, enabled: true, rule_ids: ['fw-admin-login'], connector_types: ['fortigate'],
    webhook_configured: true, webhook_host: 'default0000.00.environment.api.powerplatform.com',
  };

  it('saves the webhook, severity and filters to the API and never shows the URL again', async () => {
    const calls = routeSettings({ slack: [{ enabled: false, minimum_severity: 'high', webhook_configured: false }], teams: [teamsDefaults, saved] });
    const user = userEvent.setup();
    renderNotifications();

    const toggle = await screen.findByRole('switch', { name: 'Enable Teams alert notifications' });
    await user.click(toggle);
    await user.click(screen.getByRole('button', { name: 'Save Teams settings' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Add a Teams webhook URL');
    expect(calls.teams).toHaveLength(1);

    const field = screen.getByLabelText('Teams webhook URL');
    expect(field).toHaveAttribute('type', 'password');
    await user.type(field, webhook);
    await user.type(screen.getByLabelText('Teams detection rules'), 'fw-admin-login, fw-admin-login');
    await user.type(screen.getByLabelText('Teams connector types'), 'fortigate');
    await user.click(screen.getByRole('button', { name: 'Save Teams settings' }));

    await waitFor(() => expect(notices.success).toHaveBeenCalledWith('Teams notification settings saved'));
    const [path, options] = calls.teams[1];
    expect(path).toMatch(/\/api\/v1\/settings\/notifications\/teams$/);
    expect(options.method).toBe('PUT');
    expect(JSON.parse(String(options.body))).toEqual({
      enabled: true, minimum_severity: 'critical', rule_ids: ['fw-admin-login'], connector_types: ['fortigate'], webhook_url: webhook,
    });
    expect(field).toHaveValue('');
    expect(document.body.textContent).not.toContain('test-placeholder');
    expect(screen.getByText(/Webhook saved \(default0000\.00\.environment\.api\.powerplatform\.com\)/)).toBeInTheDocument();
  });

  it('sends a test notification and reports a refusal', async () => {
    const calls = routeSettings({
      slack: [{ enabled: false, minimum_severity: 'high', webhook_configured: false }],
      teams: [saved, { delivered: true, status_code: 202, error: '' }, { delivered: false, status_code: 400, error: 'HTTP 400' }],
    });
    const user = userEvent.setup();
    renderNotifications();

    const button = await screen.findByRole('button', { name: 'Send test notification' });
    await user.click(button);
    await waitFor(() => expect(notices.success).toHaveBeenCalledWith('Test notification sent to Teams'));
    expect(calls.teams[1][0]).toMatch(/\/notifications\/teams\/test$/);
    expect(calls.teams[1][1].method).toBe('POST');

    await user.click(button);
    expect(await screen.findByRole('alert')).toHaveTextContent('Teams did not accept the test notification (HTTP 400)');
  });

  it('shows the last delivery outcome and what is waiting', async () => {
    routeSettings({
      slack: [{ enabled: false, minimum_severity: 'high', webhook_configured: false }],
      teams: [{ ...saved, last_attempt_at: '2026-12-30T12:00:00Z', last_outcome: 'retrying', last_status_code: 503, last_error: 'HTTP 503', pending: 2 }],
    });
    renderNotifications();
    expect(await screen.findByText(/failed with HTTP 503; it will be retried\. 2 waiting to be sent\./)).toBeInTheDocument();
  });

  it('cannot send a test before a webhook is saved', async () => {
    routeSettings({ slack: [{ enabled: false, minimum_severity: 'high', webhook_configured: false }], teams: [teamsDefaults] });
    renderNotifications();
    expect(await screen.findByRole('button', { name: 'Send test notification' })).toBeDisabled();
  });
});
