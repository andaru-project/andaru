import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { Session } from '../types';
import { fetchQueue, jsonResponse } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import userEvent from '@testing-library/user-event';
import { RolesScreen } from './RolesScreen';

const session: Session = {
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities: ['users.read', 'users.manage', 'configuration.read', 'configuration.write', 'configuration.apply'],
  csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800
};
const saved = { state: 'saved', savedVersion: '8', items: [{ version: '8', value: { id: 'rol_one', name: 'Operator', description: '', capabilities: ['status.read'] } }] };
const live = { items: [{ id: 'rol_one', name: 'Operator', description: '', capabilities: ['status.read', 'configuration.read'] }] };
const capabilities = { items: ['status.read', 'configuration.read'] };

it('keeps saved role edits visibly separate from effective live permissions', async () => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities));
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('Saved roles are not live permissions')).toBeInTheDocument();
  expect(screen.getByText(/saving a role never activates it/i)).toBeInTheDocument();
  expect(screen.getAllByText('Saved draft')).toHaveLength(1);
  expect(screen.getAllByText('Effective live')).toHaveLength(1);
  expect(screen.getByText('status.read').closest('td')).toHaveAttribute('data-label', 'Saved draft');
  expect(screen.getByText('status.read, configuration.read').closest('td')).toHaveAttribute('data-label', 'Effective live');
});

it('says that a role may have been saved when the answer was lost', async () => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities), jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }));
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Create role' }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.type(within(dialog).getByLabelText(/^Role name/), 'Other');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Save role draft' }));
  expect(await within(dialog).findByRole('alert', { name: 'Your changes may have been saved' })).toBeInTheDocument();
});

it('says when an earlier save of yours may have changed the role, and shows what is saved behind the dialog', async () => {
  fetchQueue(
    jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities),
    jsonResponse(412, { error: { code: 'CONFLICT', message: 'The object has changed.' } }),
    jsonResponse(200, { ...saved, savedVersion: '9', items: [{ version: '9', value: { ...saved.items[0].value, name: 'Saved already' } }] }), jsonResponse(200, live), jsonResponse(200, capabilities),
  );
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Edit Operator' }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Save role draft' }));
  expect(await within(dialog).findByText(/This role was changed by someone else, or by an earlier save of yours/)).toBeInTheDocument();
  expect(await screen.findByText('Saved already')).toBeInTheDocument();
});

it('leaves applying to the Review and apply page', async () => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities));
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('Operator')).toBeInTheDocument();
  expect(screen.getByText(/review and apply activates the entire saved configuration/i)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /apply/i })).not.toBeInTheDocument();
  expect(globalThis.fetch).toHaveBeenCalledTimes(3);
});

it('does not offer the Administrator-only backup capabilities to a custom role', async () => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, { items: ['status.read', 'backups.create', 'backups.exportSecrets', 'backups.restore'] }));
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);

  await userEvent.click(await screen.findByRole('button', { name: 'Create role' }));
  expect(await screen.findByRole('checkbox', { name: 'status.read' })).toBeInTheDocument();
  expect(screen.getByText('Backup and restore capabilities belong to the built-in Administrator role only.')).toBeInTheDocument();
  for (const capability of ['backups.create', 'backups.exportSecrets', 'backups.restore']) expect(screen.queryByRole('checkbox', { name: capability })).not.toBeInTheDocument();
});

it.each([
  ['configuration.write', false],
  ['users.manage', false],
  ['configuration.write,users.manage', true],
])('offers to write roles only with both capabilities: %s', async (held, offered) => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities));
  render(<RolesScreen api={new ApiClient('csrf')} session={{ ...session, capabilities: ['users.read', 'configuration.read', ...held.split(',')] }} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('Operator')).toBeInTheDocument();
  for (const name of ['Create role', 'Edit Operator', 'Delete Operator']) {
    expect(Boolean(screen.queryByRole('button', { name }))).toBe(offered);
  }
  expect(Boolean(screen.queryByText('Changing roles also takes permission to manage users.'))).toBe(held === 'configuration.write');
});

it('keeps the dialog open while a role is saved, so that its outcome is seen', async () => {
  const api = new ApiClient('csrf');
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities));
  vi.spyOn(api, 'createRole').mockReturnValue(new Promise(() => {}));
  render(<RolesScreen api={api} session={session} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Create role' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.type(dialog.getByLabelText(/^Role name/), 'Other');
  await userEvent.click(dialog.getByRole('button', { name: 'Save role draft' }));
  for (const name of ['Cancel', 'Close']) expect(dialog.getByRole('button', { name })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
});

it('closes the question of a delete whose answer was lost, so that its notice is seen', async () => {
  fetchQueue(jsonResponse(200, saved), jsonResponse(200, live), jsonResponse(200, capabilities), jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }));
  render(<RolesScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Delete Operator' }));
  await userEvent.click(within(await screen.findByRole('dialog', { name: 'Delete role draft' })).getByRole('button', { name: /^Delete/ }));
  // The page is hidden from a screen reader while a dialog is open.
  expect(await screen.findByRole('alert', { name: 'This may have been done' })).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  // The next try starts without it.
  vi.mocked(fetch).mockReturnValueOnce(new Promise(() => {}));
  await userEvent.click(screen.getByRole('button', { name: 'Delete Operator' }));
  await userEvent.click(within(await screen.findByRole('dialog', { name: 'Delete role draft' })).getByRole('button', { name: /^Delete/ }));
  await waitFor(() => expect(screen.queryByText('This may have been done')).not.toBeInTheDocument());
});
