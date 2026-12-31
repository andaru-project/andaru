import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from '../api';
import type { Page, Session, Token } from '../types';
import { fetchQueue, jsonResponse } from '../test/fetch';
import { act, fireEvent, render, screen, waitFor, within } from '../test/render';
import { TokensScreen } from './TokensScreen';

const session: Session = {
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities: ['tokens.manageSelf', 'status.read'], csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800
};

it('requires an explicit no-expiry choice and gives a persistent warning', async () => {
  fetchQueue(jsonResponse(200, { items: [] }));
  render(<TokensScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);

  await screen.findByText('No tokens for this account.');
  await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
  await userEvent.click(screen.getByLabelText('Token never expires'));
  expect(screen.getByRole('alert')).toHaveTextContent('remains valid until it is revoked');
});

it('shows the created secret once and removes it when dismissed', async () => {
  fetchQueue(
    jsonResponse(200, { items: [] }),
    jsonResponse(201, { operationId: 'op', result: 'success', target: 'selector', metadata: {}, selector: 'selector', secret: 'one-time-secret', secretUnavailable: false, token: { selector: 'selector', accountId: session.account.id, name: 'automation', scope: ['status.read'], createdAt: '2026-11-16T10:00:00Z', noExpiry: false, expiresAt: '2027-02-14T23:59:59Z', revokeOnPasswordChange: true, revision: 1 } }),
    jsonResponse(200, { items: [] }),
  );
  render(<TokensScreen api={new ApiClient('csrf')} session={session} onSessionLost={vi.fn()} />);

  await screen.findByText('No tokens for this account.');
  await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
  await userEvent.type(screen.getByLabelText(/^Token name/), 'automation');
  await userEvent.click(screen.getByLabelText('status.read'));
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Create token' }));

  expect(await screen.findByLabelText('One-time bearer token')).toHaveValue('selector.one-time-secret');
  await userEvent.click(screen.getByRole('button', { name: 'I saved the secret' }));
  expect(screen.queryByText('one-time-secret')).not.toBeInTheDocument();
});

const every = ['backups.exportSecrets', 'status.read', 'tokens.manageAll', 'tokens.manageSelf'];
const narrower = every.filter((capability) => capability !== 'status.read');
const other = { id: '1757cce4-d4f9-4d1e-9cae-53a99855bb11', login: 'other', displayName: 'Other', kind: 'human' as const, enabled: true, roleIds: ['administrator'], revision: 1, createdAt: 0, updatedAt: 0 };
const issued = { operationId: 'op', result: 'success', target: 'selector', metadata: {}, selector: 'selector', secret: 'one-time-secret', secretUnavailable: false };
const passwordLabel = /^Your current password/;

// administratorScreen is the screen of an Administrator, whose createToken is the mock returned.
async function administratorScreen() {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [other] });
  vi.spyOn(api, 'allLiveRoles').mockResolvedValue([{ id: 'administrator', name: 'Administrator', builtIn: 'administrator', capabilities: every }]);
  vi.spyOn(api, 'listTokens').mockResolvedValue({ items: [] });
  const create = vi.spyOn(api, 'createToken').mockResolvedValue(issued);
  render(<TokensScreen api={api} session={{ ...session, capabilities: every }} onSessionLost={vi.fn()} />);
  await screen.findByText('No tokens for this account.');
  return create;
}

async function openDialog(scope: string[]) {
  await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
  const dialog = within(screen.getByRole('dialog'));
  await userEvent.type(dialog.getByLabelText(/^Token name/), 'automation');
  for (const capability of scope) await userEvent.click(dialog.getByLabelText(capability));
  return { dialog, submit: () => userEvent.click(dialog.getByRole('button', { name: 'Create token' })) };
}

it('asks for the password only for a token scoped to every capability', async () => {
  const create = await administratorScreen();
  const { dialog, submit } = await openDialog(narrower);
  expect(dialog.queryByLabelText(passwordLabel)).not.toBeInTheDocument();
  expect(dialog.queryByRole('status')).not.toBeInTheDocument();
  await userEvent.click(dialog.getByLabelText('status.read'));
  expect(dialog.getByRole('status')).toHaveTextContent('Enter your password to create it.');

  // Without it, the form says so and sends nothing.
  await submit();
  expect(dialog.getByText('Enter your current account password.')).toBeInTheDocument();
  expect(dialog.getByLabelText(passwordLabel)).toHaveFocus();
  expect(create).not.toHaveBeenCalled();

  // Narrowing the scope drops the password and its error for good.
  await userEvent.click(dialog.getByLabelText('status.read'));
  await userEvent.click(dialog.getByLabelText('status.read'));
  expect(dialog.queryByText('Enter your current account password.')).not.toBeInTheDocument();
  await userEvent.type(dialog.getByLabelText(passwordLabel), 'typed-before');
  await userEvent.click(dialog.getByLabelText('status.read'));
  await userEvent.click(dialog.getByLabelText('status.read'));
  expect(dialog.getByLabelText(passwordLabel)).toHaveValue('');

  await userEvent.click(dialog.getByLabelText('status.read'));
  await submit();
  expect(await screen.findByLabelText('One-time bearer token')).toHaveValue('selector.one-time-secret');
  expect(create).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ scope: narrower, password: undefined }));
});

it('asks again after a wrong password and stays open while a request runs', async () => {
  const create = await administratorScreen();
  let refuse: (error: Error) => void = () => undefined;
  const held = () => new Promise<never>((_, reject) => { refuse = reject; });
  create.mockImplementationOnce(held).mockImplementationOnce(held);
  const { dialog, submit } = await openDialog(every);
  await userEvent.type(dialog.getByLabelText(passwordLabel), 'wrong');
  await submit();

  for (const name of ['Cancel', 'Close']) expect(dialog.getByRole('button', { name })).toBeDisabled();
  for (const label of [/^Token name/, 'status.read', /^Expiration date/, 'Token never expires', passwordLabel]) expect(dialog.getByLabelText(label)).toBeDisabled();
  fireEvent.submit(dialog.getByLabelText(/^Token name/).closest('form')!);
  await userEvent.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(create).toHaveBeenCalledTimes(1);

  // A frame may come before React enables the field again: focus must not depend on one.
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => { queueMicrotask(() => callback(0)); return 0; });
  const password = dialog.getByLabelText(passwordLabel);
  const refused = async () => {
    refuse(new ApiError(403, 'PASSWORD_INCORRECT', 'Your password is not correct.', []));
    expect(await dialog.findByText('Your password is not correct.')).toBeInTheDocument();
    expect(password).toHaveValue('');
    await waitFor(() => expect(password).toHaveFocus());
  };
  await refused();
  await userEvent.type(password, 'wrong again');
  await submit();
  await refused();

  // Once refused, the field leaves the focus where the user puts it.
  const name = dialog.getByLabelText(/^Token name/);
  await userEvent.type(name, ' 2');
  expect(name).toHaveFocus();
  expect(name).toHaveValue('automation 2');

  await userEvent.type(password, 'right');
  await submit();
  expect(await screen.findByLabelText('One-time bearer token')).toHaveValue('selector.one-time-secret');
  expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ accountId: session.account.id, scope: every, password: 'right' }));
});

it('asks for the password for another administrator’s full-scope token', async () => {
  const create = await administratorScreen();
  await userEvent.click(screen.getByRole('combobox', { name: 'Token owner' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Other (other)' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Create token' })).toBeEnabled());
  const { dialog, submit } = await openDialog(every);
  await userEvent.type(dialog.getByLabelText(passwordLabel), 'mine');
  await submit();
  await screen.findByLabelText('One-time bearer token');
  expect(create).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ accountId: other.id, scope: every, password: 'mine' }));
});

it('says a missing name and an unusable expiration date on their fields', async () => {
  const create = await administratorScreen();
  const { dialog, submit } = await openDialog([]);
  await userEvent.clear(dialog.getByLabelText(/^Token name/));
  await submit();
  expect(dialog.getByLabelText(/^Token name/)).toHaveAccessibleDescription('Token name is required.');
  await userEvent.type(dialog.getByLabelText(/^Token name/), 'automation');
  const expiry = dialog.getByLabelText(/^Expiration date/);
  fireEvent.change(expiry, { target: { value: '' } });
  await submit();
  expect(expiry).toHaveAccessibleDescription('Choose an expiration date or explicitly select no expiry.');
  fireEvent.change(expiry, { target: { value: '2000-01-01' } });
  await submit();
  expect(expiry).toHaveAccessibleDescription(/^Choose an expiration date from /);
  expect(create).not.toHaveBeenCalled();
});

it.each([
  ['fail to load', () => Promise.reject(new ApiError(503, 'STORE_UNAVAILABLE', 'Roles are unavailable.', []))],
  ['lack the administrator', () => Promise.resolve([])],
])('creates no token while the roles %s', async (_, roles) => {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [] });
  vi.spyOn(api, 'allLiveRoles').mockImplementation(roles);
  vi.spyOn(api, 'listTokens').mockResolvedValue({ items: [] });
  render(<TokensScreen api={api} session={{ ...session, capabilities: every }} onSessionLost={vi.fn()} />);
  expect(screen.getByRole('button', { name: 'Create token' })).toBeDisabled();
  await waitFor(() => expect(screen.queryByLabelText('Loading tokens')).not.toBeInTheDocument());
  expect(screen.getByRole('button', { name: 'Create token' })).toBeDisabled();
});

it('lets a custom role that cannot read the roles create a token for its own account', async () => {
  const api = new ApiClient('csrf');
  const refused = new ApiError(403, 'FORBIDDEN', 'Reading users is not allowed.', []);
  vi.spyOn(api, 'listUsers').mockRejectedValue(refused);
  vi.spyOn(api, 'allLiveRoles').mockRejectedValue(refused);
  vi.spyOn(api, 'listTokens').mockResolvedValue({ items: [] });
  const create = vi.spyOn(api, 'createToken').mockResolvedValue(issued);
  const capabilities = ['status.read', 'tokens.manageAll'];
  render(<TokensScreen api={api} session={{ ...session, capabilities }} onSessionLost={vi.fn()} />);
  await screen.findByText('Reading users is not allowed.');
  const { dialog, submit } = await openDialog(capabilities);
  expect(dialog.queryByLabelText(passwordLabel)).not.toBeInTheDocument();
  await submit();
  expect(await screen.findByLabelText('One-time bearer token')).toHaveValue('selector.one-time-secret');
  expect(create).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ accountId: session.account.id, scope: capabilities, password: undefined }));
});

it('says to wait after too many wrong passwords, and does not mark the password as wrong', async () => {
  const create = await administratorScreen();
  create.mockRejectedValue(new ApiError(429, 'AUTHENTICATION_FAILED', 'Too many wrong passwords.', []));
  const { dialog, submit } = await openDialog(every);
  await userEvent.type(dialog.getByLabelText(passwordLabel), 'right');
  await submit();
  expect(await dialog.findByText('Too many wrong passwords.')).toBeInTheDocument();
  expect(dialog.getByLabelText(passwordLabel)).toHaveValue('right');
  expect(dialog.getByLabelText(passwordLabel)).not.toHaveAttribute('aria-invalid', 'true');
});

it('says a single sign-on account has no tokens, for the account itself and for a chosen owner', async () => {
  const api = new ApiClient('csrf');
  const external = { issuer: 'https://auth.example.net', subject: 'f7a1' };
  vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [{ ...other, kind: 'service' }, { ...other, id: 'u3', login: 'third', displayName: 'Third', external }] });
  vi.spyOn(api, 'allLiveRoles').mockResolvedValue([{ id: 'administrator', name: 'Administrator', builtIn: 'administrator', capabilities: every }]);
  vi.spyOn(api, 'listTokens').mockResolvedValue({ items: [] });
  render(<TokensScreen api={api} session={{ ...session, account: { ...session.account, external }, capabilities: every }} onSessionLost={vi.fn()} />);
  const none = 'Accounts that use single sign-on cannot have API tokens. Use a service account.';
  expect(await screen.findByText(none)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create token' })).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('combobox', { name: 'Token owner' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Other (other)' }));
  expect(await screen.findByRole('button', { name: 'Create token' })).toBeInTheDocument();
  expect(await screen.findByText('No tokens for this account.')).toBeInTheDocument();

  await userEvent.click(screen.getByRole('combobox', { name: 'Token owner' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Third (third)' }));
  expect(await screen.findByText(none)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create token' })).not.toBeInTheDocument();
});

const token = (name: string): Token => ({ selector: `s-${name}`, accountId: 'any', name, scope: ['status.read'], createdAt: '2026-11-16T10:00:00Z', noExpiry: true, revokeOnPasswordChange: false, revision: 1 });
const third = { ...other, id: 'u3', login: 'third', displayName: 'Third', external: { issuer: 'https://auth.example.net', subject: 'f7a1' } };

// ownerScreen is the screen of an Administrator with one token and another page of them, where the test answers the
// other owners' lists.
async function ownerScreen() {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [other, third] });
  vi.spyOn(api, 'allLiveRoles').mockResolvedValue([{ id: 'administrator', name: 'Administrator', builtIn: 'administrator', capabilities: every }]);
  const held: Record<string, { resolve(page: Page<Token>): void; reject(error: Error): void }> = {};
  vi.spyOn(api, 'listTokens').mockImplementation((owner, cursor) => owner === session.account.id && !cursor
    ? Promise.resolve({ items: [token('mine')], nextCursor: 'more' })
    : new Promise((resolve, reject) => { held[owner + (cursor ?? '')] = { resolve, reject }; }));
  render(<TokensScreen api={api} session={{ ...session, capabilities: every }} onSessionLost={vi.fn()} />);
  await screen.findByText('mine');
  const choose = async (name: string) => {
    await userEvent.click(screen.getByRole('combobox', { name: 'Token owner' }));
    await userEvent.click(await screen.findByRole('option', { name }));
  };
  return { held, choose };
}

it.each([['Other (other)', other.id], ['Third (third)', third.id]])('shows no tokens, and claims nothing of them, when those of %s cannot be loaded', async (name, id) => {
  const { held, choose } = await ownerScreen();
  await choose(name);
  held[id].reject(new ApiError(503, 'STORE_UNAVAILABLE', 'Tokens are unavailable.', []));
  expect(await screen.findByRole('alert')).toHaveTextContent('Tokens are unavailable.');
  await waitFor(() => expect(screen.queryByLabelText('Loading tokens')).not.toBeInTheDocument());
  expect(screen.queryByText('mine')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^Revoke/ })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Load more tokens' })).not.toBeInTheDocument();
  expect(screen.queryByRole('status')).not.toBeInTheDocument();

  // The error was about that owner's tokens, not the next one's.
  await choose('Administrator (admin)');
  expect(await screen.findByText('mine')).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it("keeps an earlier owner's late answers out of a later owner's list", async () => {
  const { held, choose } = await ownerScreen();
  await userEvent.click(screen.getByRole('button', { name: 'Load more tokens' }));
  await choose('Other (other)');
  await choose('Third (third)');
  await act(async () => {
    held[other.id].resolve({ items: [token('others')], nextCursor: 'x' });
    held[`${session.account.id}more`].resolve({ items: [token('mine-2')], nextCursor: 'y' });
  });
  expect(screen.getByLabelText('Loading tokens')).toBeInTheDocument();
  await act(async () => { held[third.id].resolve({ items: [token('thirds')] }); });
  expect(screen.getByText('thirds')).toBeInTheDocument();
  expect(screen.queryByText('others')).not.toBeInTheDocument();
  expect(screen.queryByText('mine-2')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Load more tokens' })).not.toBeInTheDocument();
});

it("says nothing of an earlier owner's late failure", async () => {
  const { held, choose } = await ownerScreen();
  await choose('Other (other)');
  await choose('Third (third)');
  await act(async () => { held[other.id].reject(new ApiError(503, 'STORE_UNAVAILABLE', 'Tokens are unavailable.', [])); });
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.getByLabelText('Loading tokens')).toBeInTheDocument();
});

it('says that the token may have been created when the answer was lost, and what to do with it', async () => {
  const create = await administratorScreen();
  create.mockRejectedValueOnce(new ApiError(0, 'DISCONNECTED', 'No answer.', []));
  const { dialog, submit } = await openDialog(['status.read']);
  await submit();
  const notice = await dialog.findByRole('alert', { name: 'The token may have been created' });
  expect(notice).toHaveTextContent('look through all tokens of admin. If one named "automation" is there that was not in the list before, revoke it before you try again. Its secret cannot be shown again.');

  // The next try starts without it, and a refusal is said as one.
  create.mockRejectedValueOnce(new ApiError(422, 'VALIDATION_FAILED', 'That name is taken.', []));
  await submit();
  expect(await dialog.findByText('That name is taken.')).toBeInTheDocument();
  expect(dialog.queryByRole('alert', { name: 'The token may have been created' })).not.toBeInTheDocument();
});

it('closes the question of a revoke whose answer was lost, and drops its notice when the next one is answered', async () => {
  const revoke = vi.spyOn(ApiClient.prototype, 'revokeToken').mockRejectedValueOnce(new ApiError(0, 'DISCONNECTED', 'No answer.', [])).mockResolvedValue(undefined as never);
  await ownerScreen();
  const press = async () => {
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke mine' }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Revoke token' })).getByRole('button', { name: /^Revoke/ }));
  };
  await press();
  expect(await screen.findByRole('alert', { name: 'This may have been done' })).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await press();
  await waitFor(() => expect(revoke).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
});
