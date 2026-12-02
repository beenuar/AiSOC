/**
 * VirtualDataTable static fallback (UI program Phase 2).
 *
 * In an environment with no layout — SSR output, jsdom, a hidden tab —
 * the grid must degrade to real rows rather than render nothing: the
 * long-tail views' behavioral tests read row text straight off the DOM,
 * and server-rendered HTML should carry content. This file deliberately
 * installs NO layout mocks; it is the jsdom-as-it-really-is contract.
 */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { VirtualDataTable, type VirtualColumn } from '@aisoc/ui';

interface Row {
  id: string;
  name: string;
}

const COLUMNS: VirtualColumn<Row>[] = [
  { key: 'name', header: 'Name', accessor: (row) => row.name },
];

function rows(count: number): Row[] {
  return Array.from({ length: count }, (_, i) => ({ id: `r${i}`, name: `Item ${i}` }));
}

describe('VirtualDataTable without layout', () => {
  it('renders real rows instead of an empty viewport', () => {
    render(
      <VirtualDataTable<Row>
        ariaLabel="Fallback grid"
        columns={COLUMNS}
        data={rows(5)}
        rowKey={(row) => row.id}
      />,
    );
    expect(screen.getByText('Item 0')).toBeInTheDocument();
    expect(screen.getByText('Item 4')).toBeInTheDocument();
  });

  it('caps the static render and says so, keeping aria geometry truthful', () => {
    render(
      <VirtualDataTable<Row>
        ariaLabel="Fallback grid"
        columns={COLUMNS}
        data={rows(500)}
        rowKey={(row) => row.id}
      />,
    );
    expect(screen.getByText('Item 99')).toBeInTheDocument();
    expect(screen.queryByText('Item 100')).toBeNull();
    expect(screen.getByText(/first 100 of 500 rows/)).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Fallback grid' })).toHaveAttribute(
      'aria-rowcount',
      '501',
    );
  });
});
