/**
 * VirtualDataTable behavioral contract (UI program Phase 0).
 *
 * The primitive the long-tail views standardize on. What matters:
 * virtualization keeps the DOM bounded while aria geometry reports the
 * truth, the keyboard contract (arrows / J / K / Enter) actually moves
 * and activates, density changes row height, sorting only exists where a
 * `sortValue` makes it honest, and empty/loading states say what they
 * are.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import { VirtualDataTable, type VirtualColumn } from '@aisoc/ui';

interface Row {
  id: string;
  name: string;
  count: number;
}

const ROWS: Row[] = Array.from({ length: 500 }, (_, i) => ({
  id: `row-${i}`,
  name: `Finding ${i}`,
  count: (i * 37) % 100,
}));

const COLUMNS: VirtualColumn<Row>[] = [
  {
    key: 'name',
    header: 'Name',
    accessor: (row) => row.name,
    sortValue: (row) => row.name,
  },
  { key: 'count', header: 'Count', accessor: (row) => String(row.count) },
];

// jsdom has no layout: every getBoundingClientRect returns 0×0, and the
// virtualizer reads the scroll element's rect immediately on mount (it
// overwrites `initialRect` with the measured one). Derive a rect from the
// inline style the component sets — the viewport div carries
// `style.height`, and so does each virtual row — so the virtualizer sees
// the same geometry a browser would. Scoped to this file and restored.
const realGetRect = Element.prototype.getBoundingClientRect;
const realScrollTo = Element.prototype.scrollTo;

beforeAll(() => {
  // The virtualizer sizes its viewport from clientWidth/clientHeight.
  Object.defineProperty(Element.prototype, 'clientHeight', {
    configurable: true,
    get(this: HTMLElement) {
      const inline = this.style?.height ?? '';
      return inline.endsWith('px') ? parseFloat(inline) : 0;
    },
  });
  Object.defineProperty(Element.prototype, 'clientWidth', {
    configurable: true,
    get() {
      return 1200;
    },
  });
  // Row re-measurement reads offsetHeight (the virtual-core default).
  Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
    configurable: true,
    get(this: HTMLElement) {
      const inline = this.style?.height ?? '';
      return inline.endsWith('px') ? parseFloat(inline) : 0;
    },
  });
  // Row re-measurement (measureElement) reads getBoundingClientRect.
  Element.prototype.getBoundingClientRect = function getRectFromStyle() {
    const inlineHeight = (this as HTMLElement).style?.height ?? '';
    const height = inlineHeight.endsWith('px') ? parseFloat(inlineHeight) : 0;
    const width = 1200;
    return {
      width,
      height,
      top: 0,
      left: 0,
      right: width,
      bottom: height,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect;
  };
  // jsdom has no element scrolling; the virtualizer calls scrollTo when
  // the keyboard moves the active row out of view.
  Object.defineProperty(Element.prototype, 'scrollTo', {
    configurable: true,
    writable: true,
    value: () => {},
  });
});

afterAll(() => {
  Element.prototype.getBoundingClientRect = realGetRect;
  delete (Element.prototype as { clientHeight?: unknown }).clientHeight;
  delete (Element.prototype as { clientWidth?: unknown }).clientWidth;
  delete (HTMLElement.prototype as { offsetHeight?: unknown }).offsetHeight;
  if (realScrollTo) {
    Element.prototype.scrollTo = realScrollTo;
  } else {
    delete (Element.prototype as { scrollTo?: unknown }).scrollTo;
  }
});

function renderTable(overrides: Partial<Parameters<typeof VirtualDataTable<Row>>[0]> = {}) {
  return render(
    <VirtualDataTable<Row>
      ariaLabel="Findings"
      columns={COLUMNS}
      data={ROWS}
      rowKey={(row) => row.id}
      height={400}
      {...overrides}
    />,
  );
}

describe('VirtualDataTable', () => {
  it('virtualizes: bounded DOM, truthful aria-rowcount', () => {
    renderTable();
    const table = screen.getByRole('table', { name: 'Findings' });
    expect(table).toHaveAttribute('aria-rowcount', String(ROWS.length + 1));
    const rows = screen.getAllByRole('row');
    // Header + the virtual window — nowhere near 500.
    expect(rows.length).toBeGreaterThan(3);
    expect(rows.length).toBeLessThan(80);
    expect(screen.getByText('Finding 0')).toBeInTheDocument();
    expect(screen.queryByText('Finding 499')).toBeNull();
  });

  it('moves the active row with arrows and J/K and activates with Enter', () => {
    const onRowClick = vi.fn();
    renderTable({ onRowClick });
    const body = screen.getByLabelText(/Findings rows/);
    body.focus();
    fireEvent.keyDown(body, { key: 'ArrowDown' });
    fireEvent.keyDown(body, { key: 'j' });
    fireEvent.keyDown(body, { key: 'ArrowDown' });
    fireEvent.keyDown(body, { key: 'k' });
    fireEvent.keyDown(body, { key: 'Enter' });
    expect(onRowClick).toHaveBeenCalledTimes(1);
    expect(onRowClick).toHaveBeenCalledWith(ROWS[1]);
  });

  it('jumps with Home and End', () => {
    const onRowClick = vi.fn();
    renderTable({ onRowClick });
    const body = screen.getByLabelText(/Findings rows/);
    fireEvent.keyDown(body, { key: 'End' });
    fireEvent.keyDown(body, { key: 'Enter' });
    expect(onRowClick).toHaveBeenCalledWith(ROWS[ROWS.length - 1]);
    fireEvent.keyDown(body, { key: 'Home' });
    fireEvent.keyDown(body, { key: 'Enter' });
    expect(onRowClick).toHaveBeenLastCalledWith(ROWS[0]);
  });

  it('changes row height with the density toggle', () => {
    renderTable({ showDensityToggle: true });
    const first = () => screen.getAllByRole('row')[1] as HTMLElement;
    expect(first().style.height).toBe('44px');
    fireEvent.click(screen.getByRole('button', { name: 'compact' }));
    expect(first().style.height).toBe('32px');
    expect(screen.getByRole('button', { name: 'compact' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });

  it('sorts only through a declared sortValue and announces direction', () => {
    renderTable({ data: ROWS.slice(0, 5) });
    // "Count" declares no sortValue — no sort button exists for it.
    expect(screen.queryByRole('button', { name: /count/i })).toBeNull();
    const nameHeader = screen.getByRole('button', { name: /name/i });
    fireEvent.click(nameHeader);
    const headerCell = screen.getByRole('columnheader', { name: /name/i });
    expect(headerCell).toHaveAttribute('aria-sort', 'ascending');
    fireEvent.click(nameHeader);
    expect(headerCell).toHaveAttribute('aria-sort', 'descending');
    const rows = screen.getAllByRole('row');
    // Descending by name: "Finding 4" sorts first among 0..4.
    expect(within(rows[1] as HTMLElement).getByText('Finding 4')).toBeInTheDocument();
  });

  it('says when it is empty rather than rendering a silent void', () => {
    renderTable({ data: [], emptyMessage: 'No findings match' });
    expect(screen.getByText('No findings match')).toBeInTheDocument();
  });

  it('keeps selection visible through aria-selected', () => {
    renderTable({ selectedRowKey: 'row-2', data: ROWS.slice(0, 5) });
    const selected = screen
      .getAllByRole('row')
      .find((row) => row.getAttribute('aria-selected') === 'true');
    expect(selected).toBeDefined();
    expect(within(selected as HTMLElement).getByText('Finding 2')).toBeInTheDocument();
  });
});
