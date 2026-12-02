import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import type { Column } from './DataTable';

/**
 * VirtualDataTable (UI program Phase 0).
 *
 * The density-grade sibling of {@link DataTable}: same column contract,
 * but rows render through `@tanstack/react-virtual`, so a 10k-row result
 * set scrolls at sixty frames instead of mounting ten thousand DOM rows.
 * Adds the three things a pro-tool grid needs that the plain table never
 * had:
 *
 *   - **Sticky header** (always) and an optional **sticky first column**
 *     for wide, scannable result sets.
 *   - A **density toggle** — comfortable (44px rows) or compact (32px) —
 *     controllable or uncontrolled.
 *   - **Keyboard row navigation**: the grid region is focusable; ArrowUp/
 *     ArrowDown and J/K move the active row (scrolling it into view),
 *     Home/End jump, Enter/Space activate via `onRowClick`.
 *
 * Semantics: a `role="table"` tree with `aria-rowcount`/`aria-rowindex`,
 * because virtualization removes rows from the DOM and assistive tech
 * needs the true geometry. Sorting is opt-in per column via `sortValue`
 * (the display `accessor` returns ReactNode, which cannot be compared).
 */

export type VirtualDensity = 'comfortable' | 'compact';

export interface VirtualColumn<T> extends Column<T> {
  /**
   * Comparable projection of the cell for client-side sorting. Columns
   * without it render no sort affordance even if `sortable` is set —
   * a sort control that cannot sort is worse than none.
   */
  sortValue?: (row: T) => string | number;
}

export interface VirtualDataTableProps<T> {
  columns: VirtualColumn<T>[];
  data: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedRowKey?: string;
  loading?: boolean;
  emptyMessage?: string;
  className?: string;
  /** Pixel height of the scroll viewport. Default 560. */
  height?: number;
  /** Row density; uncontrolled default is `comfortable`. */
  density?: VirtualDensity;
  onDensityChange?: (density: VirtualDensity) => void;
  /** Render the built-in density toggle in the toolbar row. */
  showDensityToggle?: boolean;
  /** Keep the first column visible under horizontal scroll. */
  stickyFirstColumn?: boolean;
  /** Accessible name for the grid region (required for the keyboard affordance). */
  ariaLabel: string;
  /** Rows rendered beyond the viewport on each side. */
  overscan?: number;
}

const ROW_HEIGHT: Record<VirtualDensity, number> = {
  comfortable: 44,
  compact: 32,
};

/**
 * Rows rendered when no measured viewport exists (SSR, jsdom, a hidden
 * tab): the grid degrades to a plain capped list instead of rendering
 * nothing. Server-rendered HTML carries real rows for the first paint,
 * and DOM-level tests see real content without faking layout. The cap
 * keeps a 10k-row set from flattening the environments that exist
 * precisely because they skip layout work.
 */
const STATIC_FALLBACK_CAP = 100;

const CELL_PAD: Record<VirtualDensity, string> = {
  comfortable: 'px-4 py-2.5',
  compact: 'px-3 py-1',
};

function alignClass(align?: 'left' | 'center' | 'right'): string {
  if (align === 'center') return 'text-center justify-center';
  if (align === 'right') return 'text-right justify-end';
  return 'text-left justify-start';
}

export function VirtualDataTable<T>({
  columns,
  data,
  rowKey,
  onRowClick,
  selectedRowKey,
  loading = false,
  emptyMessage = 'No data',
  className = '',
  height = 560,
  density: densityProp,
  onDensityChange,
  showDensityToggle = false,
  stickyFirstColumn = false,
  ariaLabel,
  overscan = 12,
}: VirtualDataTableProps<T>) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [densityState, setDensityState] = useState<VirtualDensity>('comfortable');
  const density = densityProp ?? densityState;
  const setDensity = useCallback(
    (next: VirtualDensity) => {
      setDensityState(next);
      onDensityChange?.(next);
    },
    [onDensityChange],
  );

  const [sort, setSort] = useState<{ key: string; dir: 'asc' | 'desc' } | null>(null);
  const [activeIndex, setActiveIndex] = useState<number>(-1);

  const sorted = useMemo(() => {
    if (!sort) return data;
    const column = columns.find((c) => c.key === sort.key);
    const project = column?.sortValue;
    if (!project) return data;
    const factor = sort.dir === 'asc' ? 1 : -1;
    return [...data].sort((a, b) => {
      const va = project(a);
      const vb = project(b);
      if (va < vb) return -1 * factor;
      if (va > vb) return 1 * factor;
      return 0;
    });
  }, [columns, data, sort]);

  // Layout detection: virtualization only engages once the scroll element
  // reports a real height. Until then (SSR, jsdom, display:none) the grid
  // renders the static fallback below.
  const [layoutReady, setLayoutReady] = useState(false);
  useEffect(() => {
    if (scrollRef.current && scrollRef.current.clientHeight > 0) {
      setLayoutReady(true);
    }
  }, []);

  const rowHeight = ROW_HEIGHT[density];
  const virtualizer = useVirtualizer({
    count: sorted.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan,
    enabled: layoutReady,
    initialRect: { width: 1200, height },
  });

  // Density changes resize every row; the virtualizer must re-measure.
  useEffect(() => {
    virtualizer.measure();
  }, [rowHeight, virtualizer]);

  const activate = useCallback(
    (index: number) => {
      const row = sorted[index];
      if (row && onRowClick) onRowClick(row);
    },
    [onRowClick, sorted],
  );

  const moveActive = useCallback(
    (delta: number | 'home' | 'end') => {
      setActiveIndex((previous) => {
        if (sorted.length === 0) return -1;
        let next: number;
        if (delta === 'home') next = 0;
        else if (delta === 'end') next = sorted.length - 1;
        else next = Math.min(Math.max(previous + delta, 0), sorted.length - 1);
        if (layoutReady) virtualizer.scrollToIndex(next, { align: 'auto' });
        return next;
      });
    },
    [layoutReady, sorted.length, virtualizer],
  );

  const onKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      switch (event.key) {
        case 'ArrowDown':
        case 'j':
        case 'J':
          event.preventDefault();
          moveActive(1);
          break;
        case 'ArrowUp':
        case 'k':
        case 'K':
          event.preventDefault();
          moveActive(-1);
          break;
        case 'Home':
          event.preventDefault();
          moveActive('home');
          break;
        case 'End':
          event.preventDefault();
          moveActive('end');
          break;
        case 'Enter':
        case ' ':
          if (activeIndex >= 0) {
            event.preventDefault();
            activate(activeIndex);
          }
          break;
        default:
          break;
      }
    },
    [activate, activeIndex, moveActive],
  );

  function handleSort(column: VirtualColumn<T>) {
    if (!column.sortValue) return;
    setSort((previous) => {
      if (previous?.key === column.key) {
        return { key: column.key, dir: previous.dir === 'asc' ? 'desc' : 'asc' };
      }
      return { key: column.key, dir: 'asc' };
    });
  }

  const gridTemplate = columns
    .map((c) => c.width ?? 'minmax(0, 1fr)')
    .join(' ');

  const items = virtualizer.getVirtualItems();

  return (
    <div className={`w-full ${className}`}>
      {showDensityToggle && (
        <div className="flex items-center justify-end gap-1 pb-2">
          <span className="text-[11px] uppercase tracking-wider text-gray-500">
            Density
          </span>
          {(['comfortable', 'compact'] as const).map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={density === option}
              onClick={() => setDensity(option)}
              className={[
                'rounded px-2 py-0.5 text-xs transition-colors',
                density === option
                  ? 'bg-gray-700 text-gray-100'
                  : 'text-gray-500 hover:bg-gray-800/60 hover:text-gray-300',
              ].join(' ')}
            >
              {option}
            </button>
          ))}
        </div>
      )}

      <div
        role="table"
        aria-label={ariaLabel}
        aria-rowcount={sorted.length + 1}
        className="rounded-xl border border-gray-800/60 bg-gray-900/60 overflow-hidden"
      >
        {/* Header row — outside the scroll body so it is always visible. */}
        <div role="rowgroup">
          <div
            role="row"
            aria-rowindex={1}
            className="grid border-b border-gray-700/50 bg-gray-900/80"
            style={{ gridTemplateColumns: gridTemplate }}
          >
            {columns.map((column, columnIndex) => {
              const sortable = Boolean(column.sortValue);
              const isSorted = sort?.key === column.key;
              return (
                <div
                  key={column.key}
                  role="columnheader"
                  aria-sort={
                    isSorted ? (sort?.dir === 'asc' ? 'ascending' : 'descending') : undefined
                  }
                  className={[
                    'flex items-center gap-1 text-xs font-medium uppercase tracking-wider text-gray-400',
                    CELL_PAD[density],
                    alignClass(column.align),
                    stickyFirstColumn && columnIndex === 0
                      ? 'sticky left-0 z-20 bg-gray-900/95'
                      : '',
                  ].join(' ')}
                >
                  {sortable ? (
                    <button
                      type="button"
                      onClick={() => handleSort(column)}
                      className="flex items-center gap-1 uppercase tracking-wider hover:text-gray-200 transition-colors"
                    >
                      {column.header}
                      <span aria-hidden="true" className="text-blue-400">
                        {isSorted ? (sort?.dir === 'asc' ? '↑' : '↓') : ''}
                      </span>
                    </button>
                  ) : (
                    column.header
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Body — the focusable, virtualized scroll viewport. */}
        <div
          ref={scrollRef}
          role="rowgroup"
          tabIndex={0}
          aria-label={`${ariaLabel} rows. Use arrow keys or J and K to move, Enter to open.`}
          onKeyDown={onKeyDown}
          className="overflow-auto outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
          style={{ height }}
        >
          {loading ? (
            <RowsSkeleton rowHeight={rowHeight} />
          ) : sorted.length === 0 ? (
            <div
              role="row"
              className="flex items-center justify-center px-4 text-sm text-gray-500"
              style={{ height: Math.min(height, 160) }}
            >
              <div role="cell">{emptyMessage}</div>
            </div>
          ) : layoutReady ? (
            <div
              className="relative w-full"
              style={{ height: virtualizer.getTotalSize() }}
            >
              {items.map((item) => {
                const row = sorted[item.index];
                const key = rowKey(row);
                const isSelected = key === selectedRowKey;
                const isActive = item.index === activeIndex;
                return (
                  <div
                    key={key}
                    role="row"
                    aria-rowindex={item.index + 2}
                    aria-selected={isSelected || undefined}
                    data-index={item.index}
                    ref={virtualizer.measureElement}
                    onClick={() => {
                      setActiveIndex(item.index);
                      onRowClick?.(row);
                    }}
                    className={[
                      'absolute left-0 top-0 grid w-full border-b border-gray-800/40 transition-colors',
                      onRowClick ? 'cursor-pointer' : '',
                      isSelected
                        ? 'bg-blue-500/10'
                        : isActive
                          ? 'bg-gray-800/70'
                          : 'hover:bg-gray-800/50',
                    ].join(' ')}
                    style={{
                      gridTemplateColumns: gridTemplate,
                      height: item.size,
                      transform: `translateY(${item.start}px)`,
                    }}
                  >
                    {columns.map((column, columnIndex) => (
                      <div
                        key={column.key}
                        role="cell"
                        className={[
                          'flex min-w-0 items-center text-sm text-gray-300',
                          CELL_PAD[density],
                          alignClass(column.align),
                          stickyFirstColumn && columnIndex === 0
                            ? 'sticky left-0 z-10 bg-inherit'
                            : '',
                        ].join(' ')}
                      >
                        {column.accessor(row)}
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          ) : (
            /* No measured layout (SSR / jsdom / hidden): plain capped rows. */
            <div className="w-full">
              {sorted.slice(0, STATIC_FALLBACK_CAP).map((row, index) => {
                const key = rowKey(row);
                const isSelected = key === selectedRowKey;
                const isActive = index === activeIndex;
                return (
                  <div
                    key={key}
                    role="row"
                    aria-rowindex={index + 2}
                    aria-selected={isSelected || undefined}
                    onClick={() => {
                      setActiveIndex(index);
                      onRowClick?.(row);
                    }}
                    className={[
                      'grid w-full border-b border-gray-800/40 transition-colors',
                      onRowClick ? 'cursor-pointer' : '',
                      isSelected
                        ? 'bg-blue-500/10'
                        : isActive
                          ? 'bg-gray-800/70'
                          : 'hover:bg-gray-800/50',
                    ].join(' ')}
                    style={{ gridTemplateColumns: gridTemplate, height: rowHeight }}
                  >
                    {columns.map((column, columnIndex) => (
                      <div
                        key={column.key}
                        role="cell"
                        className={[
                          'flex min-w-0 items-center text-sm text-gray-300',
                          CELL_PAD[density],
                          alignClass(column.align),
                          stickyFirstColumn && columnIndex === 0
                            ? 'sticky left-0 z-10 bg-inherit'
                            : '',
                        ].join(' ')}
                      >
                        {column.accessor(row)}
                      </div>
                    ))}
                  </div>
                );
              })}
              {sorted.length > STATIC_FALLBACK_CAP && (
                <p role="row" className="px-4 py-2 text-xs text-gray-500">
                  <span role="cell">
                    Showing the first {STATIC_FALLBACK_CAP} of {sorted.length} rows — the
                    full set renders once the grid has layout.
                  </span>
                </p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function RowsSkeleton({ rowHeight }: { rowHeight: number }) {
  return (
    <div role="row" aria-hidden="true" className="space-y-0">
      {Array.from({ length: 8 }, (_, index) => (
        <div
          key={index}
          className="flex items-center gap-4 border-b border-gray-800/40 px-4"
          style={{ height: rowHeight }}
        >
          <div className="h-3 w-1/3 animate-pulse rounded bg-gray-800" />
          <div className="h-3 w-1/5 animate-pulse rounded bg-gray-800/80" />
          <div className="h-3 w-1/6 animate-pulse rounded bg-gray-800/60" />
        </div>
      ))}
    </div>
  );
}

export type { Column as VirtualDataTableColumn } from './DataTable';
export { ROW_HEIGHT as VIRTUAL_ROW_HEIGHT };
