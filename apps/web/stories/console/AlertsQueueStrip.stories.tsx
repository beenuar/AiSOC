/**
 * Alerts queue row strip — the second Phase 0.5 preview surface, kept as
 * the Phase 4 baseline for the queue's visual contract.
 *
 * Real AlertRow components in the four states that matter on a triage
 * surface: selected (rail-bound left border), newly-arrived (severity
 * pulse — frozen at rest by the visual suite), bulk-checked, and idle.
 * Deterministic timestamps; framer entrances resolve to their visible
 * state before capture.
 */

import type { Meta, StoryObj } from '@storybook/react-vite';
import { AlertRow } from '@/components/alerts/AlertsView';
import type { Alert } from '@/lib/api';

/**
 * Rows render relative time (`formatDistanceToNow`), so a fixed ISO date
 * would make the captured baseline rot by one day every day. Offsets from
 * *now*, chosen mid-range (nowhere near a date-fns phrasing boundary),
 * render the same words on every run.
 */
function minutesAgo(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

function makeAlert(
  overrides: Partial<Alert> & { id: string; title: string; ageMinutes: number },
): Alert {
  const { ageMinutes, ...rest } = overrides;
  return {
    description: 'Automated detection based on behavioral analytics.',
    severity: 'medium',
    status: 'new',
    source: 'CrowdStrike',
    createdAt: minutesAgo(ageMinutes),
    updatedAt: minutesAgo(ageMinutes),
    tenantId: 'story',
    tags: [],
    iocs: [],
    mitreAttack: [],
    ...rest,
  } as Alert;
}

const ROWS: Array<{ alert: Alert; selected: boolean; checked: boolean; justChanged: boolean }> = [
  {
    alert: makeAlert({
      id: 'ALT-9001',
      ageMinutes: 5,
      title: 'Credential Dumping Detected: LSASS Access',
      severity: 'critical',
      status: 'new',
      source: 'CrowdStrike',
      confidenceLabel: 'high',
      confidenceScore: 91,
      mitreAttack: [{ tactic: 'Credential Access', technique: 'LSASS Memory', techniqueId: 'T1003.001' }],
    }),
    selected: false,
    checked: false,
    justChanged: true,
  },
  {
    alert: makeAlert({
      id: 'ALT-9002',
      ageMinutes: 170,
      title: 'Lateral Movement via WMI Remote Execution',
      severity: 'high',
      status: 'investigating',
      source: 'Microsoft Sentinel',
      confidenceLabel: 'medium',
      confidenceScore: 64,
      assignee: 'analyst@example.com',
    }),
    selected: true,
    checked: false,
    justChanged: false,
  },
  {
    alert: makeAlert({
      id: 'ALT-9003',
      ageMinutes: 35,
      title: 'New Admin Account Created Outside Business Hours',
      severity: 'medium',
      status: 'triaged',
      source: 'Okta',
      confidenceLabel: 'medium',
      confidenceScore: 55,
    }),
    selected: false,
    checked: true,
    justChanged: false,
  },
  {
    alert: makeAlert({
      id: 'ALT-9004',
      ageMinutes: 2900,
      title: 'DNS Tunneling Activity Detected',
      severity: 'low',
      status: 'resolved',
      source: 'Splunk',
      confidenceLabel: 'low',
      confidenceScore: 22,
    }),
    selected: false,
    checked: false,
    justChanged: false,
  },
];

const meta: Meta = {
  title: 'Console/Alerts Queue Strip',
  parameters: { layout: 'padded' },
};

export default meta;

export const RowStates: StoryObj = {
  render: () => (
    <div className="max-w-3xl overflow-hidden rounded-xl border border-gray-800/60 bg-gray-900/60">
      <div className="flex items-center gap-4 border-b border-gray-800/60 bg-gray-900/80 px-4 py-2">
        <input type="checkbox" aria-label="Select all alerts on this page" readOnly checked={false} className="accent-blue-500" />
        <span className="flex-1 text-xs text-gray-500">ALERT</span>
        <span className="w-20 text-xs uppercase text-gray-500">Severity</span>
        <span className="w-24 text-xs uppercase text-gray-500">Status</span>
        <span className="w-24 text-end text-xs text-gray-500">TIME</span>
      </div>
      {ROWS.map((row, index) => (
        <AlertRow
          key={row.alert.id}
          alert={row.alert}
          index={index}
          selected={row.selected}
          onSelect={() => {}}
          checked={row.checked}
          onToggleChecked={() => {}}
          justChanged={row.justChanged}
        />
      ))}
    </div>
  ),
};
