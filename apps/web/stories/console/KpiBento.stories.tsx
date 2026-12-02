/**
 * Dashboard KPI bento — the Phase 0.5 design-preview surface, kept as the
 * Phase 4 screenshot baseline for the dashboard's visual contract.
 *
 * Composes the real MetricCard (hero + beam + sparkline, ticker numerals,
 * glow accents) and the severity TrendStrip exactly as DashboardView lays
 * them out, with deterministic numbers. The visual suite freezes CSS
 * animation, so the beam sweep snapshots at rest and diffs stay stable.
 */

import type { Meta, StoryObj } from '@storybook/react-vite';
import { MetricCard } from '@/components/dashboard/DashboardView';
import { TrendStrip } from '@/components/viz';

const TREND = [24, 31, 28, 42, 39, 55, 48, 61, 58, 72, 66, 80, 74, 69, 77, 85, 79, 92, 88, 95, 90, 84, 97, 91];

const meta: Meta = {
  title: 'Console/KPI Bento',
  parameters: { layout: 'padded' },
};

export default meta;

export const CommandGlow: StoryObj = {
  render: () => (
    <div className="console-aurora console-grid p-2">
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 xl:grid-cols-6">
        <div className="col-span-2 row-span-2">
          <MetricCard
            label="Active Alerts"
            value={128}
            sub="1,247 in last 24h"
            color="blue"
            hero
            sparkline={TREND}
          />
        </div>
        <MetricCard label="Critical Active" value={12} sub="67 resolved" color="red" />
        <MetricCard
          label="Open Cases"
          value={23}
          sub="15 in progress · 4 opened / 6 closed (7d)"
          color="orange"
        />
        <MetricCard label="MTTR" value="4.2h" sub="Mean time to resolve" color="green" />
        <MetricCard label="Total Connectors" value={9} sub="CrowdStrike, Sentinel, CloudTrail +6 more" color="purple" />
        <div className="col-span-2 rounded-xl border border-gray-800/60 bg-gray-900/60 p-4 sm:col-span-4">
          <p className="mb-2 text-xs font-medium uppercase tracking-wider text-gray-500">
            Severity distribution (24h)
          </p>
          <TrendStrip
            ariaLabel="Alert severity distribution"
            segments={[
              { key: 'critical', label: 'Critical', value: 12, colorClass: 'bg-severity-critical' },
              { key: 'high', label: 'High', value: 43, colorClass: 'bg-severity-high' },
              { key: 'medium', label: 'Medium', value: 156, colorClass: 'bg-severity-medium' },
              { key: 'low', label: 'Low', value: 289, colorClass: 'bg-severity-low' },
              { key: 'info', label: 'Info', value: 0, colorClass: 'bg-gray-500' },
            ]}
          />
        </div>
      </div>
    </div>
  ),
};
