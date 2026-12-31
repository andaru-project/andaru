import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { Session } from '../types';
import { render, screen, waitFor, within } from '../test/render';
import { fetchQueue, fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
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

it('says that a user may have been saved when the answer was lost', async () => {
  fetchQueue(jsonResponse(200, userPage), jsonResponse(200, roles), jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }));
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Create user' }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.type(within(dialog).getByLabelText(/^Login/), 'other');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Create user' }));
  expect(await within(dialog).findByRole('alert', { name: 'Your changes may have been saved' })).toBeInTheDocument();
});

it('says when an earlier save of yours may have changed the users, and shows what is saved behind the dialog', async () => {
  const lost = () => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } });
  const other = { id: '11111111-1111-4111-8111-111111111111', login: 'other', displayName: 'Other', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 9, createdAt: 1, updatedAt: 1 };
  fetchQueue(
    jsonResponse(200, { items: [other] }), jsonResponse(200, roles), lost(),
    jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The identity revision has changed.' } }),
    jsonResponse(200, { items: [{ ...other, displayName: 'Saved already', revision: 10 }] }), jsonResponse(200, roles),
  );
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: /edit other/i }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Save user' }));
  await within(dialog).findByRole('alert', { name: 'Your changes may have been saved' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Save user' }));
  expect(await within(dialog).findByText(/an earlier save of yours, changed the user list/)).toBeInTheDocument();
  expect(await screen.findByText('Saved already')).toBeInTheDocument();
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

const provider = {
  id: '22222222-2222-4222-8222-222222222222', login: 'casey', displayName: 'Casey Example', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 5, createdAt: 1, updatedAt: 1,
  external: { issuer: 'https://auth.example.net', subject: 'f7a1c2' },
};
const manager = { ...baseSession, capabilities: ['users.read', 'users.manage'] };

it('changes nothing but whether a single sign-on account is enabled', async () => {
  const patches: unknown[] = [];
  fetchRoutes({
    '/api/v1/users': () => jsonResponse(200, { items: [...userPage.items, provider] }), '/api/v1/roles': () => jsonResponse(200, roles),
    'PATCH /api/v1/users/': (init) => { patches.push(JSON.parse(String(init?.body))); return jsonResponse(200, { ...provider, enabled: false }); },
  });
  render(<UsersScreen api={new ApiClient('csrf')} session={manager} onSessionLost={vi.fn()} />);

  const row = (await screen.findByText('Casey Example')).closest('tr')!;
  expect(within(row).getByText('SSO')).toBeInTheDocument();
  expect(within(screen.getAllByRole('row')[1]).queryByText('SSO')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /reset password for casey/i })).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: /edit casey/i }));
  const dialog = within(screen.getByRole('dialog'));
  expect(dialog.getByRole('row', { name: 'Issuer https://auth.example.net' })).toBeInTheDocument();
  expect(dialog.getByRole('row', { name: 'Subject f7a1c2' })).toBeInTheDocument();
  expect(dialog.getByRole('row', { name: 'Roles Administrator' })).toBeInTheDocument();
  expect(dialog.queryByRole('textbox')).not.toBeInTheDocument();
  await userEvent.click(dialog.getByRole('checkbox'));
  await userEvent.click(dialog.getByRole('button', { name: 'Save user' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(patches).toEqual([{ enabled: false, expectedRevision: 5 }]);
});

it('says a deleted single sign-on account can come back, and that a local one cannot', async () => {
  fetchRoutes({ '/api/v1/users': { items: [...userPage.items, provider] }, '/api/v1/roles': roles });
  render(<UsersScreen api={new ApiClient('csrf')} session={manager} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: /delete casey/i }));
  expect(within(screen.getByRole('dialog')).getByRole('note')).toHaveTextContent(/next sign-in creates a new account\. To keep them out, disable the account instead\.$/);
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await userEvent.click(screen.getByRole('button', { name: /delete admin/i }));
  expect(within(screen.getByRole('dialog')).queryByRole('note')).not.toBeInTheDocument();
});

it('shows a single sign-on account whose identity and roles the engine left empty', async () => {
  fetchRoutes({ '/api/v1/users': { items: [{ ...provider, roleIds: [], external: {} }] }, '/api/v1/roles': roles });
  render(<UsersScreen api={new ApiClient('csrf')} session={manager} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: /edit casey/i }));
  expect(screen.getByRole('row', { name: 'Issuer None' })).toBeInTheDocument();
  expect(screen.getByRole('row', { name: 'Roles None' })).toBeInTheDocument();
});

it('has the single sign-on settings on a tab, for an account that may read the configuration', async () => {
  fetchRoutes({ '/api/v1/users': userPage, '/api/v1/roles': roles, '/api/v1/config': { value: { segments: [] } }, '/api/v1/config/oidc': unsetSingleton, '/api/v1/config/roles': { items: [] } });
  const { rerender } = render(<UsersScreen api={new ApiClient('csrf')} session={manager} onSessionLost={vi.fn()} />);
  await screen.findByRole('table');
  expect(screen.queryByRole('tab')).not.toBeInTheDocument();
  rerender(<UsersScreen api={new ApiClient('csrf')} session={{ ...manager, capabilities: [...manager.capabilities, 'configuration.read'] }} onSessionLost={vi.fn()} />);
  expect(screen.getByRole('button', { name: 'Create user' })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  expect(await screen.findByRole('heading', { name: 'Single sign-on is off' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create user' })).not.toBeInTheDocument();
});

it('saves whether a single sign-on account is enabled, whatever its login looks like', async () => {
  const patches: unknown[] = [];
  fetchRoutes({
    '/api/v1/users': () => jsonResponse(200, { items: [{ ...provider, login: 'Casey@example.net' }] }), '/api/v1/roles': () => jsonResponse(200, roles),
    'PATCH /api/v1/users/': (init) => { patches.push(JSON.parse(String(init?.body))); return jsonResponse(200, provider); },
  });
  render(<UsersScreen api={new ApiClient('csrf')} session={manager} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: /edit casey/i }));
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('checkbox'));
  await userEvent.click(screen.getByRole('button', { name: 'Save user' }));
  await waitFor(() => expect(patches).toEqual([{ enabled: false, expectedRevision: 5 }]));
});

const reader = { ...manager, capabilities: [...manager.capabilities, 'configuration.read', 'configuration.write'] };
const settingsRoutes = { '/api/v1/users': () => jsonResponse(200, userPage), '/api/v1/roles': () => jsonResponse(200, roles), '/api/v1/config': { value: { segments: [] } }, '/api/v1/config/roles': { items: [] } };

it('keeps unsaved single sign-on settings through a look at the users, and reads them only once opened', async () => {
  const fetchMock = fetchRoutes({ ...settingsRoutes, '/api/v1/config/oidc': unsetSingleton });
  const reads = () => fetchMock.mock.calls.filter(([path]) => path === '/api/v1/config/oidc').length;
  render(<UsersScreen api={new ApiClient('csrf')} session={reader} onSessionLost={vi.fn()} />);
  await screen.findByRole('table');
  expect(reads()).toBe(0);
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Set up single sign-on' }));
  await userEvent.type(screen.getByRole('textbox', { name: /^Issuer/ }), 'https://auth.example.net');
  await userEvent.click(screen.getByRole('tab', { name: 'Users' }));
  expect(screen.queryByRole('textbox', { name: /^Issuer/ })).not.toBeInTheDocument();
  expect(screen.getByRole('table')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  expect(screen.getByRole('textbox', { name: /^Issuer/ })).toHaveValue('https://auth.example.net');
  expect(reads()).toBe(1);
});

it('ends a session the hidden single sign-on settings find lost', async () => {
  let answer: (response: Response) => void = () => {};
  fetchRoutes({ ...settingsRoutes, '/api/v1/config/oidc': () => new Promise<Response>((resolve) => { answer = resolve; }) });
  const onSessionLost = vi.fn();
  render(<UsersScreen api={new ApiClient('csrf')} session={reader} onSessionLost={onSessionLost} />);
  await screen.findByRole('table');
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  await userEvent.click(screen.getByRole('tab', { name: 'Users' }));
  expect(onSessionLost).not.toHaveBeenCalled();
  answer(jsonResponse(401, { error: { code: 'AUTHENTICATION_REQUIRED', message: 'Sign in.' } }));
  await waitFor(() => expect(onSessionLost).toHaveBeenCalled());
});

it('says on the single sign-on settings why a save was refused while they were hidden', async () => {
  let answer: (response: Response) => void = () => {};
  const settings = { issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: { secret: 'oidc_client_1', isSet: true, version: '4' }, roles: [{ group: 'staff', role: 'viewer' }] };
  fetchRoutes({ ...settingsRoutes, '/api/v1/config/oidc': { value: settings, version: '7' }, 'PUT /api/v1/config/oidc': () => new Promise<Response>((resolve) => { answer = resolve; }) });
  render(<UsersScreen api={new ApiClient('csrf')} session={reader} onSessionLost={vi.fn()} />);
  await screen.findByRole('table');
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Save' }));
  await userEvent.click(screen.getByRole('tab', { name: 'Users' }));
  answer(jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/issuer', message: 'Not an issuer.' }] } }));
  // That the refused field takes no focus while hidden is the browser's rule, which jsdom does not follow.
  await screen.findByText('Not an issuer.');
  await userEvent.click(screen.getByRole('tab', { name: 'SSO' }));
  expect(screen.getByRole('textbox', { name: /^Issuer/ })).toHaveAccessibleDescription(/Not an issuer\./);
});

it('keeps the dialog open while a user is saved, so that its outcome is seen', async () => {
  const api = new ApiClient('csrf');
  fetchQueue(jsonResponse(200, userPage), jsonResponse(200, roles));
  vi.spyOn(api, 'createUser').mockReturnValue(new Promise(() => {}));
  render(<UsersScreen api={api} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Create user' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.type(dialog.getByLabelText(/^Login/), 'other');
  await userEvent.click(dialog.getByRole('button', { name: 'Create user' }));
  for (const name of ['Cancel', 'Close']) expect(dialog.getByRole('button', { name })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
});

it('closes the question of a delete whose answer was lost, so that its notice is seen', async () => {
  const other = { id: '11111111-1111-4111-8111-111111111111', login: 'other', displayName: 'Other', kind: 'human', enabled: true, roleIds: ['administrator'], revision: 9, createdAt: 1, updatedAt: 1 };
  fetchQueue(jsonResponse(200, { items: [other] }), jsonResponse(200, roles), jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }));
  render(<UsersScreen api={new ApiClient('csrf')} session={{ ...baseSession, capabilities: ['users.read', 'users.manage'] }} onSessionLost={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Delete other' }));
  await userEvent.click(within(await screen.findByRole('dialog', { name: 'Delete user' })).getByRole('button', { name: /^Delete/ }));
  expect(await screen.findByRole('alert', { name: 'This may have been done' })).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});
