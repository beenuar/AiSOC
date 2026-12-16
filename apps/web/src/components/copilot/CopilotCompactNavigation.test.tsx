import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CopilotView } from './CopilotView';

const api = vi.hoisted(() => ({
  getConversation: vi.fn(),
  listConversations: vi.fn(),
  chat: vi.fn(),
}));
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  copilotApi: api,
}));
vi.mock('@/lib/demoFallback', () => ({ canUseDemoData: () => false }));

async function renderChat() {
  api.listConversations.mockResolvedValue({
    conversations: [{ id: 'a', title: 'Morning triage' }, { id: 'b', title: 'Evening triage' }],
  });
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <CopilotView />
    </SWRConfig>,
  );
  const picker = screen.getByRole('combobox', { name: 'Recent conversations' });
  await within(picker).findByRole('option', { name: 'Morning triage' });
  return picker;
}

const detail = { id: 'a', messages: [{ id: 'm', role: 'assistant', content: 'Morning answer' }] };

describe('Copilot compact navigation', () => {
  beforeEach(() => vi.resetAllMocks());

  it('opens a saved chat and restores the unsent draft when starting a new chat', async () => {
    api.getConversation.mockResolvedValue(detail);
    const picker = await renderChat();
    const input = screen.getByRole('textbox');
    fireEvent.change(input, { target: { value: 'Unsent draft' } });
    fireEvent.change(picker, { target: { value: 'a' } });
    await screen.findByText('Morning answer');
    expect(api.getConversation).toHaveBeenCalledWith('a');
    expect(picker).toHaveValue('a');
    expect(input).toHaveValue('');
    fireEvent.click(screen.getByRole('button', { name: 'New chat' }));
    expect(input).toHaveValue('Unsent draft');
    expect(picker).toHaveValue('');
    expect(api.chat).not.toHaveBeenCalled();
  });

  it('does not select an unrelated chat while the new id is absent from Recent', async () => {
    const picker = await renderChat();
    api.chat.mockResolvedValue({
      conversationId: 'new', reply: { id: 'm', role: 'assistant', content: 'New answer' },
    });
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Question' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    await screen.findByText('New answer');
    expect(picker).toHaveValue('');
  });

  it('keeps both compact controls locked while sending', async () => {
    const picker = await renderChat();
    let finish!: () => void;
    const wait = new Promise<void>((resolve) => { finish = resolve; });
    api.chat.mockImplementation(async () => {
      await wait;
      return { conversationId: 'a', reply: { id: 'm', role: 'assistant', content: 'Sent' } };
    });
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Send once' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    expect(picker).toBeDisabled();
    const newChat = screen.getByRole('button', { name: 'New chat' });
    expect(newChat).toBeDisabled();
    await act(async () => finish());
    await screen.findByText('Sent');
    expect(picker).toBeEnabled();
    expect(newChat).toBeEnabled();
  });
});
