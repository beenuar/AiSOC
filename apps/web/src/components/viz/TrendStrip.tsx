'use client';

/**
 * TrendStrip (UI program Phase 0).
 *
 * A proportional segmented bar — the dashboard uses it as the severity
 * trend strip (what share of the window's alerts sits at each tier), and
 * any view with a categorical breakdown can reuse it. SVG-free: plain
 * flex divs sized by percentage, colors from token classes only.
 *
 * Honesty rules: segments with value 0 render no bar (a zero is shown in
 * the legend, never as a sliver that implies presence), and a total of 0
 * renders the strip's empty message instead of an empty gray bar that
 * could read as "loading".
 */

import { clsx } from 'clsx';

export interface TrendSegment {
  key: string;
  label: string;
  value: number;
  /** Token background class, e.g. `bg-severity-critical`. */
  colorClass: string;
}

interface TrendStripProps {
  segments: TrendSegment[];
  /** Accessible name for the strip, e.g. "Severity distribution". */
  ariaLabel: string;
  /** Shown when every segment is zero. */
  emptyMessage?: string;
  className?: string;
  /** Render the per-segment legend under the bar. Default true. */
  showLegend?: boolean;
}

export function TrendStrip({
  segments,
  ariaLabel,
  emptyMessage = 'Nothing in this window',
  className,
  showLegend = true,
}: TrendStripProps) {
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);

  if (total === 0) {
    return (
      <p className={clsx('text-xs text-gray-500', className)} role="status">
        {emptyMessage}
      </p>
    );
  }

  return (
    <div className={className}>
      <div
        role="img"
        aria-label={`${ariaLabel}: ${segments
          .map((segment) => `${segment.label} ${segment.value}`)
          .join(', ')}`}
        className="flex h-2 w-full overflow-hidden rounded-full bg-gray-800/60"
      >
        {segments
          .filter((segment) => segment.value > 0)
          .map((segment) => (
            <div
              key={segment.key}
              className={clsx('h-full', segment.colorClass)}
              style={{ width: `${(segment.value / total) * 100}%` }}
            />
          ))}
      </div>
      {showLegend && (
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1">
          {segments.map((segment) => (
            <span
              key={segment.key}
              className="inline-flex items-center gap-1.5 text-xs text-gray-400"
            >
              <span
                aria-hidden="true"
                className={clsx('h-2 w-2 rounded-full', segment.colorClass)}
              />
              {segment.label}
              <span className="font-medium text-gray-300">{segment.value}</span>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
