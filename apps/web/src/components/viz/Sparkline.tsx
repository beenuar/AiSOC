/**
 * Inline-SVG sparkline (UI program Phase 0 — promoted from soc-insights,
 * where it started life as T3.1; `soc-insights/Sparkline.tsx` re-exports
 * from here so existing imports and the math-locking test keep working).
 *
 * Deliberately dependency-free — a single polyline normalised into a
 * fixed 100×30 viewbox so the SVG is responsive without a chart library.
 * Color comes from `currentColor`, so consumers set a token text class
 * (`text-brand-400`, `text-severity-critical`) and never a raw hex.
 *
 * The optional `fill` mode closes the polyline into a soft area — the
 * dashboard KPI tiles use it. Zero or one points renders a flat baseline
 * so a brand-new tenant's tile reads as "no data" rather than broken.
 */
'use client';

interface SparklineProps {
  points: number[];
  /** Width in px when rendered inline. The viewbox stays fixed at 100×30. */
  width?: number;
  height?: number;
  className?: string;
  /** Soft area fill under the line (dashboard tiles). */
  fill?: boolean;
  /** Accessible description; defaults to the generic trend label. */
  ariaLabel?: string;
}

const VIEWBOX_WIDTH = 100;
const VIEWBOX_HEIGHT = 30;

export function Sparkline({
  points,
  width = 96,
  height = 28,
  className,
  fill = false,
  ariaLabel = 'Trend over the selected window',
}: SparklineProps) {
  const path = pointsToPath(points);

  return (
    <svg
      viewBox={`0 0 ${VIEWBOX_WIDTH} ${VIEWBOX_HEIGHT}`}
      width={width}
      height={height}
      role="img"
      aria-label={ariaLabel}
      className={className}
      preserveAspectRatio="none"
    >
      {fill && (
        <polygon
          points={`0,${VIEWBOX_HEIGHT} ${path} ${VIEWBOX_WIDTH},${VIEWBOX_HEIGHT}`}
          fill="currentColor"
          opacity={0.12}
          stroke="none"
        />
      )}
      <polyline
        points={path}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.4}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

// ---------------------------------------------------------------------------
// Helpers (exported so the smoke test can lock the math)
// ---------------------------------------------------------------------------

export function pointsToPath(points: number[]): string {
  if (!points || points.length === 0) {
    // Centre a flat baseline so the tile reads as "no data" rather
    // than broken.
    return `0,${VIEWBOX_HEIGHT / 2} ${VIEWBOX_WIDTH},${VIEWBOX_HEIGHT / 2}`;
  }
  if (points.length === 1) {
    return `0,${VIEWBOX_HEIGHT / 2} ${VIEWBOX_WIDTH},${VIEWBOX_HEIGHT / 2}`;
  }

  const min = Math.min(...points);
  const max = Math.max(...points);
  const range = max - min || 1;

  const stepX = VIEWBOX_WIDTH / (points.length - 1);
  // 10% padding top + bottom so peaks/troughs don't kiss the edge.
  const yScale = VIEWBOX_HEIGHT * 0.8;
  const yOffset = VIEWBOX_HEIGHT * 0.1;

  return points
    .map((value, i) => {
      const x = i * stepX;
      // SVG y axis grows downwards; we want the chart to grow up so
      // higher values render higher.
      const y = VIEWBOX_HEIGHT - (((value - min) / range) * yScale + yOffset);
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(' ');
}
