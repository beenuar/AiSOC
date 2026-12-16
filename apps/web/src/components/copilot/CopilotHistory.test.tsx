import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CopilotView } from './CopilotView';

const api = vi.hoisted(() => ({
  getConversation: vi.fn(),
  chat: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  copilotApi: api,
}));
vi.mock('@/lib/demoFallback', () => ({ canUseDemoData: () => false }));
vi.mock('swr', async (importOriginal) => ({
  ...(await importOriginal<typeof import('swr')>()),
  default: () => ({
    data: { conversations: [{ id: 'a', title: 'Morning triage' }, { id: 'b', title: 'Evening triage' }] },
  }),
}));

function detail(id: string, content: string) {
  return { id, messages: [{ id: id + '-reply', role: 'assistant', content, timestamp: '2026-12-16T00:00:00Z' }] };
}

describe('Copilot recent conversations', () => {
  beforeEach(() => vi.resetAllMocks());
  afterEach(cleanup);

  it('opens the selected transcript and sends the next turn to the same conversation', async () => {
    api.getConversation.mockResolvedValue({
      id: 'a',
      messages: [{ ...detail('a', 'Previous reply').messages[0], source: 'template' }],
    });
    api.chat.mockResolvedValue({
      conversationId: 'a', reply: { id: 'new', role: 'assistant', content: 'New answer' },
    });
    render(<CopilotView />);
    fireEvent.click(screen.getByRole('button', { name: 'Morning triage' }));
    await screen.findByText('Previous reply');
    expect(screen.getByText(/built-in template/)).toBeTruthy();
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Continue' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    expect(api.chat).toHaveBeenCalledWith({
      conversationId: 'a', message: 'Continue', context: { page: 'copilot' },
    });
    await screen.findByText('New answer');
  });

  it('ignores an earlier selection that resolves after the latest one', async () => {
    let finish!: (value: ReturnType<typeof detail>) => void;
    api.getConversation.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    api.getConversation.mockResolvedValueOnce(detail('b', 'Evening answer'));
    render(<CopilotView />);
    fireEvent.click(screen.getByRole('button', { name: 'Morning triage' }));
    fireEvent.click(screen.getByRole('button', { name: 'Evening triage' }));
    await screen.findByText('Evening answer');
    await act(async () => finish(detail('a', 'Obsolete morning answer')));
    expect(screen.queryByText('Obsolete morning answer')).toBeNull();
    expect(screen.getByRole('button', { name: 'Evening triage' }).getAttribute('aria-current')).toBe('true');
  });

  it('blocks sending on failure and allows retrying the selected transcript', async () => {
    api.getConversation.mockRejectedValueOnce(new Error('HTTP 404'));
    api.getConversation.mockResolvedValueOnce(detail('a', 'Restored answer'));
    render(<CopilotView />);
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Unsent draft' } });
    fireEvent.click(screen.getByRole('button', { name: 'Morning triage' }));
    const retry = await screen.findByRole('button', { name: 'Retry loading conversation' });
    expect(screen.getByRole('alert').textContent).toMatch(/no longer available/);
    expect((screen.getByRole('textbox') as HTMLTextAreaElement).disabled).toBe(true);
    expect((screen.getByRole('textbox') as HTMLTextAreaElement).value).toBe('Unsent draft');
    fireEvent.click(screen.getByRole('button', { name: 'Top critical alerts' }));
    expect(api.chat).not.toHaveBeenCalled();
    fireEvent.click(retry);
    await screen.findByText('Restored answer');
    expect(api.getConversation.mock.calls).toEqual([['a'], ['a']]);
  });

  it('does not restore a pending transcript after New chat', async () => {
    let finish!: (value: ReturnType<typeof detail>) => void;
    api.getConversation.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    render(<CopilotView />);
    fireEvent.click(screen.getByRole('button', { name: 'Morning triage' }));
    expect(screen.getByRole('status').textContent).toMatch(/Loading conversation/);
    fireEvent.click(screen.getByRole('button', { name: 'New chat' }));
    await act(async () => finish(detail('a', 'Obsolete morning answer')));
    expect(screen.queryByText('Obsolete morning answer')).toBeNull();
    expect((screen.getByRole('textbox') as HTMLTextAreaElement).disabled).toBe(false);
  });
});
