'use client';

/**
 * Console motion system (UI program Phase 0).
 *
 * One vocabulary for every console transition: duration/easing/spring
 * tokens plus the shared variants the flagship views compose
 * (`railSlide`, `tabFade`, `rowEnter`, `severityPulse`, `beamSweep`).
 * Components never hand-roll a `transition={{ ... }}` literal — they pick
 * a token here, so pacing stays coherent across the app and a future
 * retune is one file.
 *
 * Hard rule — reduced motion collapses to opacity-only. `prefers-reduced-
 * motion` must strip every positional/scale channel, not merely shorten
 * it: a 0.01 ms slide still *jumps*, and WCAG 2.3.3 is about removing the
 * movement, not accelerating it. `collapseToOpacity()` is the single
 * implementation of that rule and `src/test/a11y.test.tsx` asserts its
 * output carries no transform channels, so a variant added with a sneaky
 * `x` fails CI rather than shipping motion to someone who opted out.
 *
 * The glow/aurora/beam layer of the Command-glow art direction is plain
 * CSS by design (see `src/app/globals.css`); this module only exports the
 * class names + durations for those so stories and tests reference one
 * constant instead of retyping magic strings.
 */

import { useReducedMotion } from 'framer-motion';
import type { Transition, Variants } from 'framer-motion';

// ─── Tokens ──────────────────────────────────────────────────────────────────

/** Durations in seconds (framer-motion's unit). */
export const DURATION = {
  /** Hover/press feedback. */
  instant: 0.08,
  /** Small fades: tab panes, chips, tooltips. */
  fast: 0.14,
  /** Default enter/exit for rows and panels. */
  base: 0.22,
  /** Large surface slides: rails, drawers. */
  slow: 0.32,
} as const;

/** Easing curves. `out` is the console default — settles fast, no bounce. */
export const EASING = {
  out: [0.16, 1, 0.3, 1],
  inOut: [0.45, 0, 0.55, 1],
} as const;

/** Spring presets for surfaces that should feel physical, not timed. */
export const SPRING = {
  /** Investigation rail / side panels: firm, one slight overshoot. */
  rail: { type: 'spring', stiffness: 380, damping: 32, mass: 0.9 } as Transition,
  /** Command palette / dialogs: quicker, critically damped. */
  dialog: { type: 'spring', stiffness: 460, damping: 38, mass: 0.8 } as Transition,
} as const;

/**
 * Stagger cap for list entrances. Row N delays `N * ROW_STAGGER_S` up to
 * `ROW_STAGGER_MAX_S`, so a 200-row page doesn't make the analyst watch a
 * four-second waterfall — everything past the first screenful lands
 * together.
 */
export const ROW_STAGGER_S = 0.02;
export const ROW_STAGGER_MAX_S = 0.2;

// ─── Shared variants ─────────────────────────────────────────────────────────

/** Rail/drawer slide-in from the right, spring-settled. */
export const railSlide: Variants = {
  hidden: { x: 24, opacity: 0 },
  visible: { x: 0, opacity: 1, transition: SPRING.rail },
  exit: { x: 24, opacity: 0, transition: { duration: DURATION.fast, ease: EASING.out } },
};

/** Tab-pane crossfade with a 4px settle. */
export const tabFade: Variants = {
  hidden: { opacity: 0, y: 4 },
  visible: { opacity: 1, y: 0, transition: { duration: DURATION.base, ease: EASING.out } },
  exit: { opacity: 0, y: -4, transition: { duration: DURATION.fast, ease: EASING.out } },
};

/** Row entrance, index-staggered via `custom={rowIndex}`. */
export const rowEnter: Variants = {
  hidden: { opacity: 0, y: -6 },
  visible: (index: number = 0) => ({
    opacity: 1,
    y: 0,
    transition: {
      duration: DURATION.base,
      ease: EASING.out,
      delay: Math.min(index * ROW_STAGGER_S, ROW_STAGGER_MAX_S),
    },
  }),
  exit: { opacity: 0, transition: { duration: DURATION.fast } },
};

/**
 * One-shot attention pulse for a severity indicator whose value just
 * changed (or just arrived). Scale is intentional here and intentionally
 * absent under reduced motion — `collapseToOpacity` turns this into a
 * plain opacity blink.
 */
export const severityPulse: Variants = {
  idle: { scale: 1, opacity: 1 },
  pulse: {
    scale: [1, 1.45, 1],
    opacity: [1, 0.55, 1],
    transition: { duration: 0.9, ease: EASING.inOut },
  },
};

/**
 * Beam sweep across the dashboard hero tile. The running animation is the
 * CSS keyframe `beam-sweep` (globals.css) so screenshot suites can freeze
 * it; these constants are the one place its name and pacing live.
 */
export const beamSweep = {
  className: 'animate-beam-sweep',
  durationS: 2.6,
} as const;

// ─── Reduced-motion collapse ─────────────────────────────────────────────────

/** Transform channels that read as movement. Opacity is the only survivor. */
const MOTION_CHANNELS = [
  'x',
  'y',
  'scale',
  'scaleX',
  'scaleY',
  'rotate',
  'rotateX',
  'rotateY',
  'skew',
  'skewX',
  'skewY',
] as const;

type VariantState = Record<string, unknown>;

function stripMotionChannels(state: VariantState): VariantState {
  const next: VariantState = {};
  for (const [key, value] of Object.entries(state)) {
    if ((MOTION_CHANNELS as readonly string[]).includes(key)) continue;
    if (key === 'transition') {
      // Keep the author's pacing for the opacity fade but drop per-channel
      // transition overrides for channels that no longer exist.
      next.transition = value;
      continue;
    }
    next[key] = value;
  }
  return next;
}

/**
 * The reduced-motion projection of a variants object: every state keeps
 * its opacity story and loses every transform channel. Dynamic variants
 * (functions, like `rowEnter.visible`) are resolved with their argument
 * and collapsed the same way — stagger delays survive, movement does not.
 */
export function collapseToOpacity(variants: Variants): Variants {
  const collapsed: Variants = {};
  for (const [name, state] of Object.entries(variants)) {
    if (typeof state === 'function') {
      const resolver = state as (custom: unknown) => VariantState;
      collapsed[name] = ((custom: unknown) =>
        stripMotionChannels(resolver(custom))) as unknown as Variants[string];
    } else if (state && typeof state === 'object') {
      collapsed[name] = stripMotionChannels(
        state as VariantState,
      ) as unknown as Variants[string];
    }
  }
  return collapsed;
}

/**
 * The variants a component should actually hand to framer-motion:
 * the author's intent normally, the opacity-only projection when the
 * user asked for reduced motion.
 */
export function useConsoleVariants(variants: Variants): Variants {
  const prefersReduced = useReducedMotion();
  // `useReducedMotion` returns null during SSR; treat unknown as full
  // motion so hydration matches the server render, then the client value
  // takes over on the next paint.
  return prefersReduced ? collapseToOpacity(variants) : variants;
}
