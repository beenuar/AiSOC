'use client';

import { useEffect, useState, type FormEvent } from 'react';
import toast from 'react-hot-toast';

import { ApiError, teamsNotificationsApi, type AlertSeverity, type TeamsNotificationSettings } from '@/lib/api';
import { Field, Toggle, inputClass } from './formPrimitives';

const LIST_SPLIT = /[\s,]+/;

function toList(value: string): string[] {
  return Array.from(new Set(value.split(LIST_SPLIT).map((item) => item.trim()).filter(Boolean)));
}

function describeLastAttempt(settings: TeamsNotificationSettings): string {
  if (!settings.last_attempt_at || !settings.last_outcome) return 'Nothing has been sent to this webhook yet.';
  const when = new Date(settings.last_attempt_at).toLocaleString();
  if (settings.last_outcome === 'delivered') return `Last notification delivered ${when}.`;
  const reason = settings.last_error || (settings.last_status_code ? `HTTP ${settings.last_status_code}` : 'an error');
  return settings.last_outcome === 'retrying'
    ? `Last attempt ${when} failed with ${reason}; it will be retried.`
    : `Last attempt ${when} failed with ${reason} and was not retried.`;
}

export function TeamsNotificationsPanel() {
  const [settings, setSettings] = useState<TeamsNotificationSettings>();
  const [url, setUrl] = useState('');
  const [rules, setRules] = useState('');
  const [sources, setSources] = useState('');
  const [remove, setRemove] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState('');

  function load(next: TeamsNotificationSettings) {
    setSettings(next);
    setRules(next.rule_ids.join(', '));
    setSources(next.connector_types.join(', '));
  }

  useEffect(() => {
    const controller = new AbortController();
    teamsNotificationsApi.get(controller.signal).then(load, (err: unknown) => {
      if (controller.signal.aborted) return;
      setError(err instanceof ApiError && err.status === 403
        ? 'You do not have permission to view Teams notification settings.'
        : 'Could not load Teams notification settings.');
    });
    return () => controller.abort();
  }, []);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings) return;
    if (settings.enabled && !settings.webhook_configured && !url.trim()) {
      setError('Add a Teams webhook URL before enabling notifications.');
      return;
    }
    setSaving(true);
    setError('');
    try {
      const replacement = url.trim();
      const saved = await teamsNotificationsApi.save({
        enabled: settings.enabled,
        minimum_severity: settings.minimum_severity,
        rule_ids: toList(rules),
        connector_types: toList(sources),
        ...(remove ? { webhook_url: null } : replacement ? { webhook_url: replacement } : {}),
      });
      load(saved);
      setUrl('');
      setRemove(false);
      toast.success('Teams notification settings saved');
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403
        ? 'You do not have permission to change Teams notification settings.'
        : err instanceof ApiError && err.status === 422
          ? 'Check the Teams webhook URL, rule IDs and connector types.'
          : 'Could not save Teams notification settings.');
    } finally {
      setSaving(false);
    }
  }

  async function sendTest() {
    setTesting(true);
    setError('');
    try {
      const result = await teamsNotificationsApi.test();
      if (result.delivered) {
        toast.success('Test notification sent to Teams');
      } else {
        setError(`Teams did not accept the test notification (${result.error || 'no response'}).`);
      }
    } catch (err) {
      setError(err instanceof ApiError && err.status === 409
        ? 'Save a Teams webhook URL before sending a test.'
        : err instanceof ApiError && err.status === 403
          ? 'You do not have permission to send a Teams test notification.'
          : 'Could not send the test notification.');
    } finally {
      setTesting(false);
    }
  }

  return (
    <section aria-labelledby="teams-notifications-title" className="space-y-3 rounded-lg border border-gray-800 bg-gray-950/40 p-4">
      <h2 id="teams-notifications-title" className="text-sm font-medium text-gray-200">Microsoft Teams notifications</h2>
      <p className="text-xs text-gray-500">
        Post matching alerts to a Teams channel as soon as they are raised, whether or not a case is opened.
        Create a Workflows webhook in the channel and paste its URL here. Notifications never change an alert or a case.
      </p>
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {settings ? (
        <form onSubmit={save}>
          <fieldset disabled={saving || testing} className="space-y-3">
            <Toggle
              label="Enable Teams alert notifications"
              checked={settings.enabled}
              onChange={(enabled) => {
                if (enabled) setRemove(false);
                setSettings({ ...settings, enabled });
              }}
            />
            <Field label="Minimum Teams alert severity" hint="Alerts at or above this severity notify Teams, including an alert raised to it later.">
              <select
                aria-label="Minimum Teams alert severity"
                className={inputClass()}
                value={settings.minimum_severity}
                onChange={(e) => setSettings({ ...settings, minimum_severity: e.target.value as AlertSeverity })}
              >
                <option value="critical">Critical only</option>
                <option value="high">High and above</option>
                <option value="medium">Medium and above</option>
                <option value="low">Low and above</option>
                <option value="info">All severities</option>
              </select>
            </Field>
            <Field label="Detection rules" hint="Rule IDs, separated by commas. Leave blank for any rule.">
              <input
                aria-label="Teams detection rules"
                className={inputClass()}
                value={rules}
                onChange={(e) => setRules(e.target.value)}
              />
            </Field>
            <Field label="Connector types" hint="Source connector types, such as fortigate, separated by commas. Leave blank for any source.">
              <input
                aria-label="Teams connector types"
                className={inputClass()}
                value={sources}
                onChange={(e) => setSources(e.target.value)}
              />
            </Field>
            <Field
              label="Teams webhook URL"
              hint={settings.webhook_configured
                ? `Webhook saved${settings.webhook_host ? ` (${settings.webhook_host})` : ''}. Leave blank to keep it.`
                : 'No webhook saved.'}
            >
              <input
                aria-label="Teams webhook URL"
                className={inputClass()}
                type="password"
                autoComplete="off"
                maxLength={2048}
                disabled={remove}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </Field>
            {settings.webhook_configured && (
              <label className="flex items-center gap-2 text-sm text-gray-300">
                <input
                  type="checkbox"
                  checked={remove}
                  onChange={(e) => {
                    setRemove(e.target.checked);
                    if (e.target.checked) {
                      setUrl('');
                      setSettings({ ...settings, enabled: false });
                    }
                  }}
                />
                Remove saved webhook
              </label>
            )}
            {settings.webhook_configured && (
              <p role="status" className="text-xs text-gray-500">
                {describeLastAttempt(settings)}
                {settings.pending > 0 ? ` ${settings.pending} waiting to be sent.` : ''}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <button type="submit" className="rounded-lg border border-gray-700 px-3 py-2 text-sm text-gray-200 hover:bg-gray-800 disabled:opacity-50">
                {saving ? 'Saving Teams settings…' : 'Save Teams settings'}
              </button>
              <button
                type="button"
                onClick={() => void sendTest()}
                disabled={!settings.webhook_configured}
                title={settings.webhook_configured ? undefined : 'Save a webhook URL first'}
                className="rounded-lg border border-gray-700 px-3 py-2 text-sm text-gray-200 hover:bg-gray-800 disabled:opacity-50"
              >
                {testing ? 'Sending test…' : 'Send test notification'}
              </button>
            </div>
          </fieldset>
        </form>
      ) : !error && <p role="status" className="text-sm text-gray-500">Loading Teams settings…</p>}
    </section>
  );
}
