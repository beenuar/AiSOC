import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { copilotApi } from '@/lib/api';
import { CopilotView } from './CopilotView';

afterEach(() => {
  vi.restoreAllMocks();
});

async function renderTable(header: string, row: string) {
  vi.spyOn(copilotApi, 'listConversations').mockResolvedValue({ conversations: [] });
  vi.spyOn(copilotApi, 'chat').mockResolvedValue({
    conversationId: 'thread-1',
    reply: {
      id: 'reply-1',
      role: 'assistant',
      createdAt: '2026-01-01T00:00:00Z',
      content: [header, '--- | --- | ---', row].join('\n'),
    },
  });

  render(<CopilotView />);
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Show alerts' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send' }));
  return within(await screen.findByRole('table'));
}

describe('Copilot reply tables', () => {
  it.each([
    ['| A |   | High |', ['A', '', 'High']],
    ['  || Sam ||  ', ['', 'Sam', '']],
    ['A || High', ['A', '', 'High']],
    ['| A | Sam | **High** |', ['A', 'Sam', 'High']],
    ['A | Sam | High', ['A', 'Sam', 'High']],
  ] as const)('keeps values under their headings in %s', async (row, expected) => {
    const table = await renderTable('| Alert | Owner | Severity |', row);
    expect(table.getAllByRole('cell').map((cell) => cell.textContent)).toEqual(expected);
  });

  it('keeps empty headings aligned with the body', async () => {
    const table = await renderTable('| Alert || Severity |', '| A | Sam | High |');
    expect(table.getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual([
      'Alert', '', 'Severity',
    ]);
  });
});
