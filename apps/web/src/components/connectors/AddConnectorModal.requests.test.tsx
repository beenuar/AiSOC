import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { connectorsApi, type Connector, type ConnectorTestResult } from '@/lib/api';
import { AddConnectorModal } from './AddConnectorModal';

vi.mock('@/lib/api', () => ({
  connectorsApi: { catalog: vi.fn(), testInline: vi.fn(), create: vi.fn(), lastEvent: vi.fn() },
}));
vi.mock('react-hot-toast', () => ({ default: { success: vi.fn(), error: vi.fn() } }));

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(connectorsApi.catalog).mockResolvedValue({
    connectors: ['Alpha', 'Bravo'].map((name) => ({
      connector_id: name.toLowerCase(),
      connector_name: name,
      category: 'other',
      description: name,
      fields: [{ name: 'region', type: 'string', label: 'Region', default: 'East' }],
    })),
  });
});

const button = (name: RegExp) => screen.getByRole('button', { name });
const testConnection = () => fireEvent.click(button(/Test connection/));

async function openWizard() {
  const onCreated = vi.fn();
  const modal = (open: boolean) => (
    <AddConnectorModal open={open} onClose={vi.fn()} onCreated={onCreated} />
  );
  const view = render(modal(true));
  fireEvent.click(await screen.findByRole('button', { name: /Alpha/ }));
  const reopen = async () => {
    view.rerender(modal(false));
    view.rerender(modal(true));
    fireEvent.click(await screen.findByRole('button', { name: /Bravo/ }));
  };
  return { onCreated, reopen };
}

it('does not show a previous connector’s test result after Back and a new selection', async () => {
  const pending = Promise.withResolvers<ConnectorTestResult>();
  vi.mocked(connectorsApi.testInline).mockReturnValueOnce(pending.promise);
  await openWizard();
  testConnection();
  fireEvent.click(button(/Back/));
  fireEvent.click(button(/Bravo/));
  await act(async () => pending.resolve({ success: true, message: 'Alpha passed' }));
  expect(screen.queryByText('Alpha passed')).toBeNull();
  expect(toast.success).not.toHaveBeenCalled();
});

it('keeps the new request pending when the previous dialog’s test fails', async () => {
  const first = Promise.withResolvers<ConnectorTestResult>();
  const second = Promise.withResolvers<ConnectorTestResult>();
  vi.mocked(connectorsApi.testInline)
    .mockReturnValueOnce(first.promise)
    .mockReturnValueOnce(second.promise);
  const { reopen } = await openWizard();
  testConnection();
  await reopen();
  expect(button(/Test connection/)).toBeEnabled();
  testConnection();
  await act(async () => first.reject(new Error('Alpha failed')));
  expect(button(/Test connection/)).toBeDisabled();
  expect(screen.queryByText('Ask AI to fix')).toBeNull();
  expect(toast.error).not.toHaveBeenCalled();
  await act(async () => second.resolve({ success: true, message: 'Bravo passed' }));
  expect(screen.getByText('Bravo passed')).toBeInTheDocument();
  expect(button(/Test connection/)).toBeEnabled();
});

it('invalidates both completed and in-flight tests when settings change', async () => {
  const pending = Promise.withResolvers<ConnectorTestResult>();
  vi.mocked(connectorsApi.testInline)
    .mockResolvedValueOnce({ success: true, message: 'East passed' })
    .mockReturnValueOnce(pending.promise);
  await openWizard();
  testConnection();
  await screen.findByText('East passed');
  const region = screen.getByDisplayValue('East');
  fireEvent.change(region, { target: { value: 'West' } });
  expect(screen.queryByText('East passed')).toBeNull();
  testConnection();
  fireEvent.change(region, { target: { value: 'South' } });
  await act(async () => pending.resolve({ success: false, error: 'West failed' }));
  expect(screen.queryByText('Ask AI to fix')).toBeNull();
  expect(button(/Test connection/)).toBeEnabled();
});

it('refreshes the list for a late save without replacing a reopened form', async () => {
  const pending = Promise.withResolvers<Connector>();
  vi.mocked(connectorsApi.create).mockReturnValueOnce(pending.promise);
  const { reopen, onCreated } = await openWizard();
  fireEvent.click(button(/Save connector/));
  await reopen();
  const created: Connector = { id: 'a', name: 'Alpha', type: 'alpha', status: 'active', config: {} };
  await act(async () => pending.resolve(created));
  expect(onCreated).toHaveBeenCalledWith(created);
  expect(screen.getByRole('heading', { name: 'Configure Bravo' })).toBeInTheDocument();
  expect(button(/Save connector/)).toBeEnabled();
  expect(connectorsApi.lastEvent).not.toHaveBeenCalled();
});
