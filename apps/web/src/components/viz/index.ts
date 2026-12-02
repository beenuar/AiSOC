/**
 * Console data-viz primitives (UI program Phase 0).
 *
 * Small, dependency-free, token-colored. `NumberTicker` here is the
 * console-safe promotion of the magicui ticker: same framer primitives,
 * inverted contract — the measured value renders first and the count-up
 * is an in-view enhancement, because a measurement surface must never
 * display a number the API didn't return (see NumberTicker.tsx). The
 * marketing pages keep the magicui original and its scroll theater.
 */

export { Sparkline, pointsToPath } from './Sparkline';
export { TrendStrip, type TrendSegment } from './TrendStrip';
export { DeltaBadge } from './DeltaBadge';
export { NumberTicker } from './NumberTicker';
