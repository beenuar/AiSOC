/**
 * Console viz primitives — Phase 4 baseline for the Phase 0 set.
 * One composed panel: sparkline (line + area), the severity TrendStrip in
 * its measured and all-zero states, DeltaBadge's four semantic states,
 * and the honest-first NumberTicker (renders its value immediately; the
 * count-up is an in-view enhancement the frozen capture never sees).
 */

import type { Meta, StoryObj } from '@storybook/react-vite';
import { DeltaBadge, NumberTicker, Sparkline, TrendStrip } from '@/components/viz';

const POINTS = [12, 18, 15, 24, 22, 31, 28, 40, 36, 45, 41, 52, 48, 58, 54, 66, 61, 72, 68, 80];

const meta: Meta = {
  title: 'Console/Viz Primitives',
  parameters: { layout: 'padded' },
};

export default meta;

export const Primitives: StoryObj = {
  render: () => (
    <div className="max-w-2xl space-y-8">
      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-gray-500">
          Sparkline — line and area
        </h3>
        <div className="flex items-end gap-8">
          <span className="text-brand-400">
            <Sparkline points={POINTS} width={160} height={40} />
          </span>
          <span className="text-severity-high">
            <Sparkline points={POINTS} width={160} height={40} fill />
          </span>
          <span className="text-gray-500">
            <Sparkline points={[]} width={160} height={40} ariaLabel="No data" />
          </span>
        </div>
      </section>

      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-gray-500">
          TrendStrip — measured and all-zero
        </h3>
        <div className="space-y-4">
          <TrendStrip
            ariaLabel="Severity distribution"
            segments={[
              { key: 'critical', label: 'Critical', value: 8, colorClass: 'bg-severity-critical' },
              { key: 'high', label: 'High', value: 27, colorClass: 'bg-severity-high' },
              { key: 'medium', label: 'Medium', value: 64, colorClass: 'bg-severity-medium' },
              { key: 'low', label: 'Low', value: 0, colorClass: 'bg-severity-low' },
            ]}
          />
          <TrendStrip
            ariaLabel="Severity distribution"
            emptyMessage="No alerts in this window"
            segments={[
              { key: 'critical', label: 'Critical', value: 0, colorClass: 'bg-severity-critical' },
            ]}
          />
        </div>
      </section>

      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-gray-500">
          DeltaBadge — direction semantics
        </h3>
        <div className="flex flex-wrap items-center gap-3">
          <DeltaBadge value={12} goodWhen="down" label="vs prior window" />
          <DeltaBadge value={-8} goodWhen="down" label="vs prior window" />
          <DeltaBadge value={5} goodWhen="up" />
          <DeltaBadge value={0} goodWhen="down" label="no change" />
          <DeltaBadge value={1400} format="count" goodWhen="up" label="events" />
        </div>
      </section>

      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-gray-500">
          NumberTicker — honest-first numerals
        </h3>
        <div className="flex items-baseline gap-8">
          <span className="text-4xl font-bold text-blue-400">
            <NumberTicker value={1247} />
          </span>
          <span className="text-4xl font-bold text-red-400">
            <NumberTicker value={12} />
          </span>
          <span className="text-4xl font-bold text-green-400">
            <NumberTicker value={99.98} decimalPlaces={2} />
          </span>
        </div>
      </section>
    </div>
  ),
};
