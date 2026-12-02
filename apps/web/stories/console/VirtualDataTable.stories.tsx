/**
 * VirtualDataTable — Phase 4 state baselines for the Phase 0 primitive
 * the long-tail views standardize on. Three stories: the populated grid
 * (sticky header, density toggle, keyboard-walkable rows), the skeleton
 * loading state, and the honest empty state.
 */

import type { Meta, StoryObj } from '@storybook/react-vite';
import { VirtualDataTable, type VirtualColumn } from '@aisoc/ui';

interface FindingRow {
  id: string;
  asset: string;
  finding: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  age: string;
}

const SEVERITY_TONE: Record<FindingRow['severity'], string> = {
  critical: 'text-red-400 bg-red-500/10 border-red-500/20',
  high: 'text-orange-400 bg-orange-500/10 border-orange-500/20',
  medium: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  low: 'text-blue-400 bg-blue-500/10 border-blue-500/20',
};

const SEVERITY_RANK: Record<FindingRow['severity'], number> = {
  critical: 3,
  high: 2,
  medium: 1,
  low: 0,
};

const ROWS: FindingRow[] = Array.from({ length: 200 }, (_, i) => ({
  id: `f-${i}`,
  asset: ['edge-fw-01', 'vpn-gw-02', 'web-prod-03', 's3-archive', 'k8s-ingress'][i % 5],
  finding: [
    'TLS certificate expires within 14 days',
    'Admin panel reachable from the internet',
    'Deprecated cipher suite offered',
    'Directory listing enabled',
    'Default credentials accepted',
  ][i % 5],
  severity: (['critical', 'high', 'medium', 'low'] as const)[i % 4],
  age: `${(i % 28) + 1}d`,
}));

const COLUMNS: VirtualColumn<FindingRow>[] = [
  {
    key: 'asset',
    header: 'Asset',
    width: '160px',
    sortValue: (r) => r.asset,
    accessor: (r) => <span className="font-mono text-xs text-gray-200">{r.asset}</span>,
  },
  { key: 'finding', header: 'Finding', accessor: (r) => r.finding },
  {
    key: 'severity',
    header: 'Severity',
    width: '120px',
    sortValue: (r) => SEVERITY_RANK[r.severity],
    accessor: (r) => (
      <span className={`rounded border px-2 py-0.5 text-xs font-medium ${SEVERITY_TONE[r.severity]}`}>
        {r.severity}
      </span>
    ),
  },
  {
    key: 'age',
    header: 'Age',
    width: '80px',
    align: 'right',
    sortValue: (r) => parseInt(r.age, 10),
    accessor: (r) => <span className="text-xs text-gray-500">{r.age}</span>,
  },
];

const meta: Meta = {
  title: 'Console/VirtualDataTable',
  parameters: { layout: 'padded' },
};

export default meta;

export const TwoHundredRows: StoryObj = {
  render: () => (
    <VirtualDataTable<FindingRow>
      ariaLabel="Findings"
      columns={COLUMNS}
      data={ROWS}
      rowKey={(r) => r.id}
      height={480}
      showDensityToggle
      onRowClick={() => {}}
    />
  ),
};

export const Loading: StoryObj = {
  render: () => (
    <VirtualDataTable<FindingRow>
      ariaLabel="Findings"
      columns={COLUMNS}
      data={[]}
      rowKey={(r) => r.id}
      height={320}
      loading
    />
  ),
};

export const Empty: StoryObj = {
  render: () => (
    <VirtualDataTable<FindingRow>
      ariaLabel="Findings"
      columns={COLUMNS}
      data={[]}
      rowKey={(r) => r.id}
      height={200}
      emptyMessage="No findings match these filters"
    />
  ),
};
