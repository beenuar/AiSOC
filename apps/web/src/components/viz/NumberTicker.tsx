'use client';

/**
 * Console NumberTicker (UI program Phase 0/1).
 *
 * The marketing NumberTicker (magicui) starts at zero and counts up when
 * scrolled into view — correct theater for a landing page, wrong default
 * for a measurement surface: until the intersection observer fires, the
 * tile is *displaying a number the API did not return*. The dashboard's
 * honesty suite rightly fails on that.
 *
 * The console version inverts the contract: the real value renders
 * immediately (SSR, jsdom, reduced motion, IO-less browsers all see the
 * measurement), and the count-up plays only as an enhancement once the
 * element is actually in view with motion allowed — by briefly jumping to
 * the start and springing back to the value it was already showing.
 */

import { motion, useInView, useMotionValue, useReducedMotion, useSpring, useTransform } from 'framer-motion';
import { useEffect, useRef } from 'react';
import { cn } from '@/lib/utils';

interface NumberTickerProps {
  value: number;
  className?: string;
  /** Number of decimal places to render. Default 0. */
  decimalPlaces?: number;
  /** Locale used to format the rendered number. */
  locale?: string;
}

export function NumberTicker({
  value,
  className,
  decimalPlaces = 0,
  locale = 'en-US',
}: NumberTickerProps) {
  const ref = useRef<HTMLSpanElement | null>(null);
  const isInView = useInView(ref, { once: true, margin: '0px' });
  const prefersReducedMotion = useReducedMotion();
  // Honest-first: the motion value *starts at the measurement*.
  const motionValue = useMotionValue(value);
  const spring = useSpring(motionValue, { damping: 28, stiffness: 90 });
  const formatted = useTransform(spring, (latest: number) =>
    Number(latest).toLocaleString(locale, {
      minimumFractionDigits: decimalPlaces,
      maximumFractionDigits: decimalPlaces,
    }),
  );

  // Enhancement only: once visible (and motion is welcome), replay the
  // arrival by jumping to zero and springing back up to the value.
  const playedRef = useRef(false);
  useEffect(() => {
    if (!isInView || prefersReducedMotion || playedRef.current) {
      motionValue.set(value);
      return;
    }
    playedRef.current = true;
    motionValue.jump(0);
    const frame = window.requestAnimationFrame(() => {
      motionValue.set(value);
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isInView, motionValue, prefersReducedMotion, value]);

  return (
    <motion.span
      ref={ref}
      className={cn('tabular-nums', className)}
      aria-label={value.toLocaleString(locale, {
        minimumFractionDigits: decimalPlaces,
        maximumFractionDigits: decimalPlaces,
      })}
    >
      {formatted}
    </motion.span>
  );
}
