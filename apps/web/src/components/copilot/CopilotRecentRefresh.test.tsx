import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CopilotView } from './CopilotView';

const api = vi.hoisted(() => ({ listConversations: vi.fn(), chat: vi.fn() }));
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  copilotApi: api,
}));
vi.mock('@/lib/demoFallback', () => ({ canUseDemoData: () => false }));

const response = {
  conversationId: 'a',
  reply: { id: 'answer', role: 'assistant', content: 'The answer' },
};

async function renderChat() {
  api.listConversations.mockResolvedValueOnce({ conversations: [] });
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <CopilotView />
    </SWRConfig>,
  );
  await screen.findByText('Past conversations will appear here.');
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Question' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send' }));
}

describe('Copilot Recent after a send', () => {
  beforeEach(() => vi.resetAllMocks());

  it('shows the reply without waiting for the updated server list', async () => {
    let finish!: () => void;
    const refresh = new Promise<void>((resolve) => { finish = resolve; });
    api.chat.mockResolvedValue(response);
    api.listConversations.mockImplementation(async () => {
      await refresh;
      return { conversations: [{ id: 'a', title: 'Saved by the server' }] };
    });

    await renderChat();
    await screen.findByText('The answer');
    expect(screen.getByRole('textbox')).toBeEnabled();
    expect(api.listConversations).toHaveBeenCalledTimes(2);
    await act(async () => finish());
    await screen.findByRole('button', { name: 'Saved by the server' });
    expect(api.chat).toHaveBeenCalledTimes(1);
  });

  it('also picks up new server ordering after a follow-up turn', async () => {
    api.chat.mockResolvedValueOnce(response).mockResolvedValueOnce({
      ...response, reply: { ...response.reply, id: 'next', content: 'Second answer' },
    });
    const earlier = { id: 'b', title: 'Another chat' };
    const active = { id: 'a', title: 'Active chat' };
    let conversations = [earlier, active];
    api.listConversations.mockImplementation(async () => ({ conversations }));
    await renderChat();
    const button = await screen.findByRole('button', { name: 'Active chat' });
    expect(button.closest('li')?.previousElementSibling).toBeTruthy();
    conversations = [active, earlier];
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Continue' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    await screen.findByText('Second answer');
    await waitFor(() => expect(button.closest('li')?.previousElementSibling).toBeNull());
    expect(api.listConversations).toHaveBeenCalledTimes(3);
  });

  it('does not refresh a failed send, but refreshes a successful retry', async () => {
    api.chat.mockRejectedValueOnce(new Error('HTTP 503')).mockResolvedValueOnce(response);
    api.listConversations.mockResolvedValue({ conversations: [{ id: 'a', title: 'Saved after retry' }] });
    await renderChat();
    const retry = await screen.findByRole('button', { name: 'Retry that question' });
    expect(api.listConversations).toHaveBeenCalledTimes(1);
    fireEvent.click(retry);
    await screen.findByRole('button', { name: 'Saved after retry' });
    expect(api.listConversations).toHaveBeenCalledTimes(2);
    expect(api.chat).toHaveBeenCalledTimes(2);
  });

  it('does not invite a duplicate send when only the list refresh fails', async () => {
    api.chat.mockResolvedValue(response);
    api.listConversations.mockRejectedValue(new Error('HTTP 503'));
    await renderChat();
    await screen.findByText('The answer');
    expect(api.listConversations).toHaveBeenCalledTimes(2);
    await screen.findAllByText('History unavailable');
    expect(screen.queryByText('Retry that question')).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(1);
  });
});
