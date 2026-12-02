'use client';

/**
 * Thin motion wrappers over framer-motion (UI program Phase 0).
 *
 * `MotionRail` and `MotionList`/`MotionListItem` are the only two shapes
 * the console repeats enough to deserve components: a side surface that
 * slides in, and a list whose rows cascade on first paint. Each one runs
 * its variants through `useConsoleVariants`, so the reduced-motion
 * collapse from `src/lib/motion.ts` is applied at the wrapper and no
 * consumer can forget it.
 *
 * `MotionList` animates its rows once per mount, then stops: a
 * virtualized queue mounts and unmounts rows on every scroll tick, and
 * replaying the entrance each time turns scrolling into a strobe. After
 * the first cascade settles, newly mounted rows render in place.
 */

import { createContext, useContext, useEffect, useRef, type ReactNode } from 'react';
import { motion, type HTMLMotionProps } from 'framer-motion';
import {
  railSlide,
  rowEnter,
  useConsoleVariants,
  ROW_STAGGER_S,
  ROW_STAGGER_MAX_S,
} from '@/lib/motion';

// ─── MotionRail ──────────────────────────────────────────────────────────────

type MotionRailProps = HTMLMotionProps<'aside'> & { children?: ReactNode };

/** A side rail that spring-slides in from the right. Renders an <aside>. */
export function MotionRail({ children, ...rest }: MotionRailProps) {
  const variants = useConsoleVariants(railSlide);
  return (
    <motion.aside
      variants={variants}
      initial="hidden"
      animate="visible"
      exit="exit"
      {...rest}
    >
      {children}
    </motion.aside>
  );
}

// ─── MotionList / MotionListItem ─────────────────────────────────────────────

const ListEntranceContext = createContext<{ settled: () => boolean }>({
  settled: () => true,
});

type MotionListProps = HTMLMotionProps<'div'> & { children?: ReactNode };

/**
 * Container for a cascading list. Rows inside it use `MotionListItem`
 * with their index; after the first cascade finishes, later mounts (from
 * virtualization or pagination) skip the entrance.
 */
export function MotionList({ children, ...rest }: MotionListProps) {
  const settledRef = useRef(false);
  useEffect(() => {
    const totalMs = (ROW_STAGGER_MAX_S + 0.4) * 1000;
    const timer = window.setTimeout(() => {
      settledRef.current = true;
    }, totalMs);
    return () => window.clearTimeout(timer);
  }, []);
  return (
    <ListEntranceContext.Provider value={{ settled: () => settledRef.current }}>
      <motion.div {...rest}>{children}</motion.div>
    </ListEntranceContext.Provider>
  );
}

type MotionListItemProps = HTMLMotionProps<'div'> & {
  /** Index within the currently visible window; drives the stagger. */
  index?: number;
  children?: ReactNode;
};

/** A row that fades/settles in, staggered by index, once per list mount. */
export function MotionListItem({ index = 0, children, ...rest }: MotionListItemProps) {
  const variants = useConsoleVariants(rowEnter);
  const { settled } = useContext(ListEntranceContext);
  // Rows mounted after the initial cascade (scroll-ins) appear in place.
  const skipEntrance = settled();
  return (
    <motion.div
      variants={variants}
      custom={index}
      initial={skipEntrance ? false : 'hidden'}
      animate="visible"
      {...rest}
    >
      {children}
    </motion.div>
  );
}

/**
 * Whether the surrounding MotionList's first cascade already settled.
 * Rows that are themselves motion components (e.g. a motion(Link) row that
 * can't nest inside MotionListItem without breaking its own styling) read
 * this to decide their `initial` — same rule, same single source.
 */
export function useListEntranceSettled(): boolean {
  const { settled } = useContext(ListEntranceContext);
  return settled();
}

/** Exported for tests: the cascade is considered settled after this long. */
export const LIST_ENTRANCE_SETTLE_S = ROW_STAGGER_MAX_S + 0.4;
/** Re-export so list consumers can compute their own delay math if needed. */
export { ROW_STAGGER_S };
