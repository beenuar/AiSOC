import { act, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/lib/api';
import { CopilotView } from './CopilotView';

const api = vi.hoisted(() => ({ chat: vi.fn(), listConversations: vi.fn(), getConversation: vi.fn() }));
vi.mock('@/lib/api', async (original) => ({
  ...await original<typeof import('@/lib/api')>(),
  copilotApi: api,
}));
vi.mock('@/lib/demoFallback', () => ({ canUseDemoData: () => false }));

const conversations = [
  { id: 'a', title: 'Conversation A' },
  { id: 'b', title: 'Conversation B' },
  { id: 'c', title: 'Conversation C' },
];
function detail(id: string, content: string) {
  return { id, messages: [{ id: id + '-reply', role: 'assistant', content, timestamp: '2026-12-16T00:00:00Z' }] };
}
function deferred<T>() {
  let resolve!: (item: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((r, j) => { resolve = r; reject = j; });
  return { promise, resolve, reject };
}
async function start() {
  render(<SWRConfig value={{ provider: () => new Map() }}><CopilotView /></SWRConfig>);
  fireEvent.click(await screen.findByRole('button', { name: 'Conversation A' }));
  await screen.findByText('Current answer.');
}

describe('Copilot returning from history navigation', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.listConversations.mockResolvedValue({ conversations });
    api.getConversation.mockImplementation(async (id: string) =>
      detail(id, id === 'a' ? 'Current answer.' : 'Answer from ' + id + '.'),
    );
  });

  it('returns immediately by keyboard to the confirmed chat and keeps the follow-up in that chat', async () => {
    const pending = deferred<ReturnType<typeof detail>>();
    const user = userEvent.setup();
    await start();
    const box = screen.getByRole('textbox');
    fireEvent.change(box, { target: { value: 'My unsent follow-up.' } });
    api.getConversation.mockReturnValueOnce(pending.promise);
    // The compact menu is mounted in the responsive version. The initial
    // view uses desktop Recent; both feed the same history transition.
    const select = screen.queryByRole('combobox', { name: 'Recent conversations' });
    if (select) {
      await user.selectOptions(select, 'b');
      expect(select).toHaveValue('b');
    } else {
      await user.click(screen.getByRole('button', { name: 'Conversation B' }));
    }
    await screen.findByText('Loading conversation…');
    expect(box).toBeDisabled();

    const back = screen.getByRole('button', { name: 'Back to chat' });
    back.focus();
    await user.keyboard('{Enter}');
    expect(screen.getByText('Current answer.')).toBeInTheDocument();
    expect(box).toBeEnabled();
    expect(box).toHaveValue('My unsent follow-up.');
    if (select) expect(select).toHaveValue('a');
    expect(api.getConversation.mock.calls).toEqual([['a'], ['b']]);

    api.chat.mockResolvedValueOnce({ conversationId: 'a', reply: detail('a-next', 'Follow-up answer.').messages[0] });
    await user.click(screen.getByRole('button', { name: 'Send' }));
    expect(await screen.findByText('Follow-up answer.')).toBeInTheDocument();
    expect(api.chat).toHaveBeenCalledWith({ conversationId: 'a', message: 'My unsent follow-up.', context: { page: 'copilot' } });
    await act(async () => pending.reject(new ApiError('late unavailable', 503, '')));
    expect(screen.queryByRole('button', { name: 'Retry loading conversation' })).toBeNull();
    expect(screen.getByText('Follow-up answer.')).toBeInTheDocument();
  });

  it('ignores a cancelled success while a later history request is loading', async () => {
    const pendingB = deferred<ReturnType<typeof detail>>();
    const pendingC = deferred<ReturnType<typeof detail>>();
    await start();
    api.getConversation.mockReturnValueOnce(pendingB.promise).mockReturnValueOnce(pendingC.promise);
    fireEvent.click(screen.getByRole('button', { name: 'Conversation B' }));
    await screen.findByText('Loading conversation…');
    fireEvent.click(screen.getByRole('button', { name: 'Back to chat' }));
    fireEvent.click(screen.getByRole('button', { name: 'Conversation C' }));
    await screen.findByText('Loading conversation…');

    await act(async () => pendingB.resolve(detail('b', 'Cancelled answer.')));
    expect(screen.queryByText('Cancelled answer.')).toBeNull();
    expect(screen.getByText('Loading conversation…')).toBeInTheDocument();
    expect(screen.getByRole('textbox')).toBeDisabled();
    await act(async () => pendingC.resolve(detail('c', 'New selection answer.')));
    expect(await screen.findByText('New selection answer.')).toBeInTheDocument();
    expect(api.getConversation.mock.calls).toEqual([['a'], ['b'], ['c']]);
    expect(api.chat).not.toHaveBeenCalled();
  });

  it('still offers Retry and Back after an actual history failure', async () => {
    await start();
    api.getConversation.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    fireEvent.click(screen.getByRole('button', { name: 'Conversation B' }));
    const retry = await screen.findByRole('button', { name: 'Retry loading conversation' });
    expect(screen.getByRole('button', { name: 'Back to chat' })).toBeInTheDocument();
    fireEvent.click(retry);
    expect(await screen.findByText('Answer from b.')).toBeInTheDocument();
    expect(api.getConversation.mock.calls).toEqual([['a'], ['b'], ['b']]);
  });
});
