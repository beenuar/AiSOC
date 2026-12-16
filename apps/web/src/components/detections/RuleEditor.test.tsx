import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { RuleEditor } from './RuleEditor';

const { push, toastError } = vi.hoisted(() => ({
  push: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }));
vi.mock('next/dynamic', () => ({ default: () => () => null }));
vi.mock('react-hot-toast', () => ({ default: { error: toastError } }));
vi.mock('@/components/copilot/ContextualActions', () => ({
  ContextualActions: () => null,
}));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it('queues a proposal with integer confidence even if the benchmark is unavailable', async () => {
  const fetchMock = vi.fn(async (input: string, options: RequestInit) => {
    if (input.endsWith('/detection-proposals/run-eval')) {
      return Response.json({ detail: 'Eval runner missing' }, { status: 500 });
    }
    expect(input).toBe('/api/v1/detection-proposals');
    const { confidence } = JSON.parse(options.body as string);
    if (!Number.isInteger(confidence)) {
      return Response.json(
        { detail: [{ msg: 'Confidence must be an integer' }] },
        { status: 422 },
      );
    }
    return Response.json({ id: 'proposal-1' }, { status: 201 });
  });
  vi.stubGlobal('fetch', fetchMock);

  render(<RuleEditor mode="create" />);
  fireEvent.change(screen.getByPlaceholderText('Suspicious PowerShell Encoded Command'), {
    target: { value: 'Review test rule' },
  });
  fireEvent.click(screen.getByRole('button', { name: 'Propose for review' }));

  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  expect(JSON.parse(fetchMock.mock.calls[0][1].body as string).confidence).toBe(70);
  await waitFor(() => {
    expect(push).toHaveBeenCalledWith('/detection/proposals');
    expect(toastError).toHaveBeenCalledWith(expect.stringContaining('Proposal queued'));
  });
});
