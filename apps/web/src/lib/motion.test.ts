/**
 * Console motion system — token + collapse math (UI program Phase 0).
 *
 * The axe suite (`src/test/a11y.test.tsx`) asserts the reduced-motion
 * hard rule across every shared variant; this file locks the mechanics
 * the rule rides on: dynamic variants resolve with their stagger intact,
 * the stagger cap actually caps, and the duration scale stays ordered so
 * "fast" can never quietly become slower than "slow".
 */

import { describe, expect, it, vi } from 'vitest';

vi.mock('framer-motion', () => ({
  useReducedMotion: () => false,
}));

import {
  collapseToOpacity,
  DURATION,
  rowEnter,
  ROW_STAGGER_MAX_S,
  ROW_STAGGER_S,
  severityPulse,
} from './motion';

describe('motion tokens', () => {
  it('keeps the duration scale ordered instant < fast < base < slow', () => {
    expect(DURATION.instant).toBeLessThan(DURATION.fast);
    expect(DURATION.fast).toBeLessThan(DURATION.base);
    expect(DURATION.base).toBeLessThan(DURATION.slow);
  });

  it('caps the row stagger so deep rows land together', () => {
    const resolve = rowEnter.visible as (index: number) => {
      transition: { delay: number };
    };
    expect(resolve(1).transition.delay).toBeCloseTo(ROW_STAGGER_S);
    expect(resolve(500).transition.delay).toBe(ROW_STAGGER_MAX_S);
  });
});

describe('collapseToOpacity', () => {
  it('resolves dynamic variants and keeps their pacing while stripping movement', () => {
    const collapsed = collapseToOpacity(rowEnter);
    const resolve = collapsed.visible as (index: number) => Record<string, unknown>;
    const state = resolve(4);
    expect(state).not.toHaveProperty('y');
    expect(state).toHaveProperty('opacity', 1);
    // The stagger (an opacity fade delay) survives — reduced motion removes
    // movement, not sequencing.
    expect((state.transition as { delay: number }).delay).toBeCloseTo(
      4 * ROW_STAGGER_S,
    );
  });

  it('turns the severity pulse into an opacity blink', () => {
    const collapsed = collapseToOpacity(severityPulse);
    const pulse = collapsed.pulse as Record<string, unknown>;
    expect(pulse).not.toHaveProperty('scale');
    expect(pulse).toHaveProperty('opacity');
  });
});
