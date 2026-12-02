/**
 * Console data-viz primitives (UI program Phase 0).
 *
 * Small, dependency-free, token-colored. `NumberTicker` is the magicui
 * implementation promoted to shared console use — it was already
 * SSR-safe, locale-aware and reduced-motion-correct, so promotion is a
 * re-export rather than a fork; one implementation serves both the
 * marketing pages and the console.
 */

export { Sparkline, pointsToPath } from './Sparkline';
export { TrendStrip, type TrendSegment } from './TrendStrip';
export { DeltaBadge } from './DeltaBadge';
export { NumberTicker } from '@/components/magicui/NumberTicker';
