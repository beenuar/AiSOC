'use client';

import { useEffect, useState, type FormEvent } from 'react';
import toast from 'react-hot-toast';

import { ApiError, slackNotificationsApi, type AlertSeverity, type SlackNotificationSettings } from '@/lib/api';
import { Field, Toggle, inputClass } from './formPrimitives';

export function SlackNotificationsPanel() {
  const [settings, setSettings] = useState<SlackNotificationSettings>();
  const [url, setUrl] = useState('');
  const [remove, setRemove] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    slackNotificationsApi.get(controller.signal).then(setSettings, (err: unknown) => {
      if (controller.signal.aborted) return;
      setError(err instanceof ApiError && err.status === 403
        ? 'You do not have permission to view Slack notification settings.'
        : 'Could not load Slack notification settings.');
    });
    return () => controller.abort();
  }, []);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings) return;
    if (settings.enabled && !settings.webhook_configured && !url.trim()) {
      setError('Add a Slack webhook URL before enabling notifications.');
      return;
    }
    setSaving(true);
    setError('');
    try {
      const replacement = url.trim();
      const saved = await slackNotificationsApi.save({
        enabled: settings.enabled,
        minimum_severity: settings.minimum_severity,
        ...(remove ? { webhook_url: null } : replacement ? { webhook_url: replacement } : {}),
      });
      setSettings(saved);
      setUrl('');
      setRemove(false);
      toast.success('Slack notification settings saved');
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403
        ? 'You do not have permission to change Slack notification settings.'
        : err instanceof ApiError && err.status === 422
          ? 'Check the Slack incoming webhook URL and settings.'
          : 'Could not save Slack notification settings.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <section aria-labelledby="slack-notifications-title" className="space-y-3 rounded-lg border border-gray-800 bg-gray-950/40 p-4">
      <h2 id="slack-notifications-title" className="text-sm font-medium text-gray-200">Slack notifications</h2>
      <p className="text-xs text-gray-500">
        Send workspace alerts to the channel selected when you created the Slack incoming webhook.
        These settings are separate from per-device Web Push.
      </p>
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {settings ? (
        <form onSubmit={save}>
          <fieldset disabled={saving} className="space-y-3">
            <Toggle
              label="Enable Slack alert notifications"
              checked={settings.enabled}
              onChange={(enabled) => {
                if (enabled) setRemove(false);
                setSettings({ ...settings, enabled });
              }}
            />
            <Field label="Minimum Slack alert severity" hint="Alerts at or above this severity notify Slack.">
              <select
                aria-label="Minimum Slack alert severity"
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
            <Field label="Slack webhook URL" hint={settings.webhook_configured ? 'Webhook saved. Leave blank to keep it.' : 'No webhook saved.'}>
              <input
                aria-label="Slack webhook URL"
                className={inputClass()}
                type="password"
                autoComplete="off"
                maxLength={512}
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
            <button type="submit" className="rounded-lg border border-gray-700 px-3 py-2 text-sm text-gray-200 hover:bg-gray-800 disabled:opacity-50">
              {saving ? 'Saving Slack settings…' : 'Save Slack settings'}
            </button>
          </fieldset>
        </form>
      ) : !error && <p role="status" className="text-sm text-gray-500">Loading Slack settings…</p>}
    </section>
  );
}
