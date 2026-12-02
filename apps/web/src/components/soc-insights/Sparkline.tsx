/**
 * Re-export shim — the sparkline now lives with the other console viz
 * primitives (UI program Phase 0). The implementation and its exported
 * math helper moved verbatim to `@/components/viz/Sparkline`; this file
 * keeps the original import path (and the SOCInsightsView test that
 * locks `pointsToPath`) working without a duplicate implementation.
 */

export { Sparkline, pointsToPath } from '@/components/viz/Sparkline';
