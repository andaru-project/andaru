import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from '../api';
import { render, screen, within } from '../test/render';
import type { User } from '../types';
import { PasswordDialog } from './PasswordDialog';

const user = { id: 'u1', login: 'ops', displayName: 'Ops', kind: 'human', enabled: true, roleIds: [], revision: 1, createdAt: 1, updatedAt: 1 } as unknown as User;

async function fill(confirmation: string) {
  await userEvent.type(await screen.findByLabelText(/^Your current password/, { selector: 'input' }), 'old-password');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), confirmation);
  await userEvent.click(screen.getByRole('button', { name: 'Reset password' }));
}

it('refuses a mismatched confirmation on its field, focused, without sending it', async () => {
  const onSave = vi.fn();
  render(<PasswordDialog api={new ApiClient('csrf')} user={user} selfAccountId="u1" onClose={vi.fn()} onSessionLost={vi.fn()} onSave={onSave} />);
  await fill('violet-lemur-session-key-2025');
  const confirm = screen.getByLabelText(/^Confirm new password/, { selector: 'input' });
  expect(confirm).toHaveFocus();
  expect(confirm).toHaveAccessibleDescription(/do not match/);
  expect(screen.getAllByText('The new passwords do not match.')).toHaveLength(1);
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(onSave).not.toHaveBeenCalled();
});

it('cannot be closed while the change runs', async () => {
  const onClose = vi.fn();
  render(<PasswordDialog api={new ApiClient('csrf')} user={user} selfAccountId="u1" onClose={onClose} onSessionLost={vi.fn()} onSave={() => new Promise(() => {})} />);
  await fill('violet-lemur-session-key-2026');
  const dialog = screen.getByRole('dialog');
  expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
  expect(within(dialog).getByRole('button', { name: 'Close' })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(onClose).not.toHaveBeenCalled();
});

it('says to wait after too many wrong passwords, and keeps the one given', async () => {
  const onSessionLost = vi.fn();
  const onSave = vi.fn().mockRejectedValue(new ApiError(429, 'AUTHENTICATION_FAILED', 'Too many wrong passwords.', []));
  render(<PasswordDialog api={new ApiClient('csrf')} user={user} selfAccountId="u1" onClose={vi.fn()} onSessionLost={onSessionLost} onSave={onSave} />);
  await fill('violet-lemur-session-key-2026');
  expect(await screen.findByRole('alert')).toHaveTextContent('Too many wrong passwords.');
  const current = screen.getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('old-password');
  expect(current).not.toHaveAttribute('aria-invalid', 'true');
  expect(onSessionLost).not.toHaveBeenCalled();
});

it.each([
  { whose: 'your own', self: 'u1', title: 'Your password may have been changed', text: 'try the new password. If that fails, try the old one.' },
  { whose: 'another user’s', self: 'u2', title: 'The password may have been changed', text: 'then reset the password again so you know which one works.' },
])('says that $whose password may have been changed when the answer was lost', async ({ self, title, text }) => {
  const onSave = vi.fn().mockRejectedValue(new ApiError(0, 'DISCONNECTED', 'No answer.', []));
  render(<PasswordDialog api={new ApiClient('csrf')} user={user} selfAccountId={self} onClose={vi.fn()} onSessionLost={vi.fn()} onSave={onSave} />);
  await fill('violet-lemur-session-key-2026');
  expect(await screen.findByRole('alert', { name: title })).toHaveTextContent(text);
});

it('says a refusal as one after an answer was lost', async () => {
  const onSave = vi.fn().mockRejectedValueOnce(new ApiError(0, 'DISCONNECTED', 'No answer.', [])).mockRejectedValue(new ApiError(422, 'VALIDATION_FAILED', 'Too common.', []));
  render(<PasswordDialog api={new ApiClient('csrf')} user={user} selfAccountId="u1" onClose={vi.fn()} onSessionLost={vi.fn()} onSave={onSave} />);
  await fill('violet-lemur-session-key-2026');
  await screen.findByRole('alert', { name: 'Your password may have been changed' });
  await userEvent.click(screen.getByRole('button', { name: 'Reset password' }));
  expect(await screen.findByText('Too common.')).toBeInTheDocument();
  expect(screen.queryByText('Your password may have been changed')).not.toBeInTheDocument();
});
