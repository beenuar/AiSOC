'use client';

/**
 * DeltaBadge (UI program Phase 0).
 *
 * A signed period-over-period movement chip. Only ever rendered for a
 * *measured* delta — consumers with no comparison data render nothing
 * (the dashboard learned this the hard way when literal "+12%" trends
 * shipped on tiles whose API had no period comparison; see the comment
 * in DashboardView's top-metrics widget).
 *
 * Direction semantics are the consumer's to declare: on a SOC surface a
 * rising alert count is bad (`goodWhen="down"`), a rising resolution
 * count is good (`goodWhen="up"`). Zero renders neutrally — "no change"
 * is a result, not a direction.
 */

import { clsx } from 'clsx';

interface DeltaBadgeProps {
  /** Signed movement. Percent points when `format="percent"`. */
  value: number;
  format?: 'percent' | 'count';
  /** Which direction is the healthy one. */
  goodWhen: 'up' | 'down';
  /** Visible context suffix, e.g. "vs prior window". */
  label?: string;
  className?: string;
}

export function DeltaBadge({
  value,
  format = 'percent',
  goodWhen,
  label,
  className,
}: DeltaBadgeProps) {
  const isZero = value === 0;
  const isGood = !isZero && (value > 0 ? goodWhen === 'up' : goodWhen === 'down');
  const magnitude = Math.abs(value);
  const rendered =
    format === 'percent' ? `${magnitude}%` : magnitude.toLocaleString('en-US');
  const arrow = isZero ? '—' : value > 0 ? '↑' : '↓';
  const direction = isZero ? 'unchanged' : value > 0 ? 'up' : 'down';

  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium',
        isZero
          ? 'border-gray-700/60 bg-gray-800/40 text-gray-400'
          : isGood
            ? 'border-green-500/30 bg-green-500/10 text-green-400'
            : 'border-red-500/30 bg-red-500/10 text-red-400',
        className,
      )}
      aria-label={`${direction}${isZero ? '' : ` ${rendered}`}${label ? ` ${label}` : ''}`}
    >
      <span aria-hidden="true">{arrow}</span>
      {!isZero && <span>{rendered}</span>}
      {label && <span className="font-normal text-gray-500">{label}</span>}
    </span>
  );
}
