import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from '../api';
import { render, screen, waitFor, within } from '../test/render';
import { FactoryResetPanel } from './FactoryResetPanel';

async function fill(current: string, confirmation: string) {
  await userEvent.click(screen.getByRole('button', { name: 'Factory reset…' }));
  const dialog = await screen.findByRole('dialog');
  if (current) await userEvent.type(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' }), current);
  await userEvent.type(within(dialog).getByLabelText(/^New password for admin/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(within(dialog).getByLabelText(/^Confirm the new password for admin/, { selector: 'input' }), confirmation);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Erase and reset' }));
  return dialog;
}

it('says what is lost and sends both passwords, then ends the session', async () => {
  const api = new ApiClient('csrf');
  const factoryReset = vi.spyOn(api, 'factoryReset').mockResolvedValue({ state: 'resetting' });
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(within(dialog).getByText(/Only the management interface's static IPv4 settings are kept/)).toBeInTheDocument();
  expect(factoryReset).toHaveBeenCalledWith('my-password', 'violet-lemur-session-key-2026');
  expect(onStarted).toHaveBeenCalledOnce();
});

it('refuses a mismatched new password on its field, focused, without sending it', async () => {
  const api = new ApiClient('csrf');
  const factoryReset = vi.spyOn(api, 'factoryReset');
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2025');
  const confirm = within(dialog).getByLabelText(/^Confirm the new password for admin/, { selector: 'input' });
  expect(confirm).toHaveFocus();
  expect(confirm).toHaveAccessibleDescription(/do not match/);
  expect(factoryReset).not.toHaveBeenCalled();
});

it('asks for the current password before sending', async () => {
  const api = new ApiClient('csrf');
  const factoryReset = vi.spyOn(api, 'factoryReset');
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('', 'violet-lemur-session-key-2026');
  expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveFocus();
  expect(factoryReset).not.toHaveBeenCalled();
});

it('shows the engine refusal, keeps the form, and keeps the session', async () => {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(409, 'FACTORY_RESET_BUSY', 'A connectivity apply is in progress.', []));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('A connectivity apply is in progress.');
  expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveValue('my-password');
  expect(onStarted).not.toHaveBeenCalled();
});

it('asks for a wrong current password again, focused', async () => {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(403, 'PASSWORD_INCORRECT', 'Your password is not correct.', []));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('Your password is not correct.');
  const current = within(dialog).getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('');
  await waitFor(() => expect(current).toHaveFocus());
});

it('takes a connection the reset cut short for a started reset', async () => {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(0, 'DISCONNECTED', 'The engine is unreachable.', []));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026');
  expect(onStarted).toHaveBeenCalledOnce();
});
