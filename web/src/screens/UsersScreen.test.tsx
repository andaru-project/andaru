import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { Session } from '../types';
import { render, screen, within } from '../test/render';
import { fetchQueue, jsonResponse } from '../test/fetch';
import { UsersScreen } from './UsersScreen';

const baseSession: Session = {
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities: ['users.read'], csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800
};
const userPage = { items: [{ id: baseSession.account.id, login: 'admin', displayName: 'Administrator', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 4, createdAt: 1, updatedAt: 1 }] };
const roles = { items: [{ id: 'administrator', name: 'Administrator', capabilities: ['users.read', 'users.manage'], builtIn: 'administrator' }] };

it('hides mutation controls when the session lacks users.manage', async () => {
  fetchQueue(jsonResponse(200, userPage), jsonResponse(200, roles));
  render(<UsersScreen api={new ApiClient()} session={baseSession} onSessionLost={vi.fn()} />);

  expect((await screen.findAllByText('Administrator')).length).toBeGreaterThan(0);
  expect(screen.queryByRole('button', { name: 'Create user' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /edit admin/i })).not.toBeInTheDocument();
});

it('shows server refusal for deleting the recovery administrator', async () => {
  fetchQueue(
    jsonResponse(200, userPage), jsonResponse(200, roles),
    jsonResponse(409, { error: { code: 'RECOVERY_ADMIN_REQUIRED', message: 'At least one enabled password-capable built-in administrator is required.', details: [] } }),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);

  await userEvent.click(await screen.findByRole('button', { name: /delete admin/i }));
  await userEvent.click(await screen.findByRole('button', { name: 'Delete user' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('At least one enabled password-capable built-in administrator is required.');
});

it('shows a server 403 even when the capability advertised a control', async () => {
  fetchQueue(
    jsonResponse(200, userPage), jsonResponse(200, roles),
    jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'The server denied this user change.', details: [] } }),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);

  await userEvent.click(await screen.findByRole('button', { name: /delete admin/i }));
  await userEvent.click(await screen.findByRole('button', { name: 'Delete user' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('The server denied this user change.');
});

it('lets an administrator change their own password and keeps another built-in reset console-only', async () => {
  const other = { id: '11111111-1111-4111-8111-111111111111', login: 'other', displayName: 'Other', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 2, createdAt: 1, updatedAt: 1 };
  fetchQueue(jsonResponse(200, { items: [...userPage.items, other] }), jsonResponse(200, roles));
  render(<UsersScreen api={new ApiClient()} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);

  await userEvent.click(await screen.findByRole('button', { name: /reset password for admin/i }));
  expect(screen.getByLabelText(/New password/)).toBeEnabled();
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await userEvent.click(screen.getByRole('button', { name: /reset password for other/i }));
  expect(screen.getByRole('dialog')).toHaveTextContent('Built-in administrator passwords can only be reset from the root console.');
  expect(screen.getByRole('dialog')).toHaveTextContent('8–128 Unicode characters');
  expect(screen.getByLabelText(/New password/)).toBeDisabled();
});

it('sends the edited user revision when updating a user', async () => {
  const other = { id: '11111111-1111-4111-8111-111111111111', login: 'other', displayName: 'Other', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 9, createdAt: 1, updatedAt: 1 };
  fetchQueue(
    jsonResponse(200, { items: [...userPage.items, other] }), jsonResponse(200, roles),
    jsonResponse(200, { ...other, displayName: 'Other Updated', revision: 10 }),
    jsonResponse(200, { items: [...userPage.items, { ...other, displayName: 'Other Updated', revision: 10 }] }), jsonResponse(200, roles),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);

  await userEvent.click(await screen.findByRole('button', { name: /edit other/i }));
  const displayName = screen.getByLabelText('Display name');
  await userEvent.clear(displayName);
  await userEvent.type(displayName, 'Other Updated');
  await userEvent.click(screen.getByRole('button', { name: 'Save user' }));

  const patchCall = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.find(([, init]) => init?.method === 'PATCH');
  expect(JSON.parse(String(patchCall?.[1]?.body))).toMatchObject({ displayName: 'Other Updated', expectedRevision: 9 });
});

it('keeps the password dialog open on a wrong current password', async () => {
  const onSessionLost = vi.fn();
  fetchQueue(
    jsonResponse(200, userPage), jsonResponse(200, roles),
    jsonResponse(401, { error: { code: 'AUTHENTICATION_FAILED', message: 'The current password is wrong.', details: [] } }),
    jsonResponse(200, { ...baseSession, csrfToken: 'csrf-2' }),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={onSessionLost} />);

  await userEvent.click(await screen.findByRole('button', { name: /reset password for admin/i }));
  await userEvent.type(screen.getByLabelText(/^Your current password/, { selector: 'input' }), 'admim');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset password' }));

  expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent('The current password is wrong.');
  expect(onSessionLost).not.toHaveBeenCalled();
  // Only the current password is typed again; the error is said once.
  const current = screen.getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('');
  await vi.waitFor(() => expect(current).toHaveFocus());
  expect(screen.getByLabelText(/^New password/, { selector: 'input' })).toHaveValue('violet-lemur-session-key-2026');
  expect(screen.getByLabelText(/^Confirm new password/, { selector: 'input' })).toHaveValue('violet-lemur-session-key-2026');
  expect(screen.getAllByText('The current password is wrong.')).toHaveLength(1);
});

it('allows SSH with keys on an existing account, and says only administrators sign in over SSH', async () => {
  const other = { id: '11111111-1111-4111-8111-111111111111', login: 'other', displayName: 'Other', kind: 'human', enabled: true, roleIds: [], revision: 9, createdAt: 1, updatedAt: 1, sshAllowed: false, sshKeys: [] };
  const keyed = { ...userPage.items[0], sshAllowed: true, sshKeys: ['ssh-ed25519 AAAA admin@laptop'] };
  fetchQueue(
    jsonResponse(200, { items: [keyed, other] }), jsonResponse(200, roles),
    jsonResponse(200, { operationId: 'op', result: 'success', target: other.id }),
    jsonResponse(200, { items: [keyed, other] }), jsonResponse(200, roles),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('SSH · 1 key')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: /edit other/i }));
  await userEvent.click(screen.getByLabelText(/Allow SSH/));
  expect(screen.getByText('Only enabled administrators sign in over SSH.')).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText(/SSH keys/), '# laptop{enter}ssh-ed25519 BBBB other@laptop{enter}{enter}');
  await userEvent.click(screen.getByRole('button', { name: 'Save user' }));

  const patchCall = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.find(([, init]) => init?.method === 'PATCH');
  expect(JSON.parse(String(patchCall?.[1]?.body))).toMatchObject({ sshAllowed: true, sshKeys: ['ssh-ed25519 BBBB other@laptop'], expectedRevision: 9 });
});

it('sets no SSH access when creating an account', async () => {
  fetchQueue(jsonResponse(200, userPage), jsonResponse(200, roles));
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Create user' }));
  expect(within(screen.getByRole('dialog')).queryByLabelText(/Allow SSH/)).not.toBeInTheDocument();
});
