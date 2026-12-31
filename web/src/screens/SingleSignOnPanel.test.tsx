import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen, waitFor, within } from '../test/render';
import type { OidcSettings } from '../types';
import { SingleSignOnPanel } from './SingleSignOnPanel';

const stored: OidcSettings = {
  issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: { secret: 'oidc_client_1', isSet: true, version: '4' },
  scopes: ['openid', 'profile', 'groups'], groupsClaim: 'groups', roles: [{ group: 'network-viewers', role: 'viewer' }],
};
const roles = { items: [{ id: 'administrator', name: 'Administrator' }, { id: 'viewer', name: 'Viewer' }].map((value) => ({ value, version: '1' })) };
const config = { value: { management: { segment: 'seg_m' }, segments: [{ id: 'seg_m', name: 'management', link: 'lnk_m', addressing: { ipv4: { mode: 'static', addresses: ['192.0.2.1/24'] } } }] } };
const editor = ['configuration.read', 'configuration.write', 'users.manage'];
const object = (value: unknown, version = '7') => () => jsonResponse(200, { value, version });

function panel(routes: Parameters<typeof fetchRoutes>[0], capabilities = editor) {
  const fetchMock = fetchRoutes({ '/api/v1/config': config, '/api/v1/config/oidc': unsetSingleton, '/api/v1/config/roles': () => jsonResponse(200, roles), ...routes });
  const onSaved = vi.fn();
  const onSessionLost = vi.fn();
  render(<SingleSignOnPanel api={new ApiClient('csrf')} session={session(capabilities)} onSaved={onSaved} onSessionLost={onSessionLost} />);
  const writes = () => fetchMock.mock.calls.filter(([, init]) => init?.method && init.method !== 'GET').map(([, init]) => ({
    method: init?.method, ifMatch: new Headers(init?.headers).get('If-Match'), body: init?.body ? JSON.parse(String(init.body)) as unknown : undefined,
  }));
  return { onSaved, onSessionLost, writes };
}

const issuer = () => screen.findByRole('textbox', { name: /^Issuer/ });
const secret = () => screen.getByLabelText(/^Client secret/, { selector: 'input' });
const save = () => userEvent.click(screen.getByRole('button', { name: 'Save' }));

async function choose(name: string, option: string) {
  await userEvent.click(screen.getByRole('combobox', { name }));
  await userEvent.click(await screen.findByRole('option', { name: option }));
}

it('is set up from the addresses to register, which show before it is', async () => {
  let saved: { value: unknown; version: string } = { value: null, version: '0' };
  const { writes, onSaved } = panel({
    '/api/v1/config/oidc': () => jsonResponse(200, saved),
    'PUT /api/v1/config/oidc': () => { saved = { value: stored, version: '1' }; return jsonResponse(200, saved); },
  });
  expect(await screen.findByRole('heading', { name: 'Single sign-on is off' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Copy https://192.0.2.1:8443/api/v1/session/oidc/callback' })).toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Back-channel logout URL (optional)' })).toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: /\/logout$/ })).toEqual([screen.getByRole('button', { name: 'Copy https://192.0.2.1:8443/api/v1/session/oidc/logout' })]);
  await userEvent.click(screen.getByRole('button', { name: 'Set up single sign-on' }));
  expect(await issuer()).toHaveFocus();

  // What is missing is said on its fields, the first takes the focus, and nothing is sent.
  await save();
  expect(await issuer()).toHaveAccessibleDescription(/starting with https:\/\//);
  expect(screen.getByRole('textbox', { name: 'Group at the provider, 1' })).toHaveAccessibleDescription('Enter the group’s name.');
  await waitFor(async () => expect(await issuer()).toHaveFocus());
  expect(writes()).toEqual([]);

  await userEvent.type(await issuer(), 'https://auth.example.net');
  await userEvent.type(screen.getByRole('textbox', { name: /^Client ID/ }), 'andaru');
  await userEvent.type(secret(), 'example-value');
  await userEvent.type(screen.getByRole('textbox', { name: 'Group at the provider, 1' }), 'network-viewers');
  await choose('Role of group 1', 'Viewer');
  await save();
  expect(await screen.findByText('Saved. The sign-in page offers single sign-on.')).toBeInTheDocument();
  expect(writes()).toEqual([{ method: 'PUT', ifMatch: '"oidc.0"', body: {
    issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: { secret: expect.stringMatching(/^oidc_client/), set: 'example-value', expectedVersion: '0' },
    scopes: ['openid', 'profile', 'groups'], groupsClaim: 'groups', roles: [{ group: 'network-viewers', role: 'viewer' }],
  } }]);
  expect(onSaved).toHaveBeenCalledOnce();
  // The secret leaves the form with the save.
  expect(secret()).toHaveValue('');
  expect(secret()).toHaveAccessibleDescription('Leave blank to keep the stored one.');
});

it('keeps the stored secret, and warns of a group that gets full control', async () => {
  const { writes } = panel({ '/api/v1/config/oidc': object(stored), 'PUT /api/v1/config/oidc': object(stored, '8') });
  expect(await issuer()).toHaveValue('https://auth.example.net');
  expect(secret()).toHaveValue('');
  expect(screen.queryByText('Full control of this device')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Add group' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Group at the provider, 2' }), 'network-admins');
  await choose('Role of group 2', 'Administrator');
  expect(screen.getByText('Full control of this device')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Remove group 1' }));
  await save();
  await screen.findByText(/^Saved\./);
  expect(writes()).toMatchObject([{ ifMatch: '"oidc.7"', body: { clientSecret: {}, roles: [{ group: 'network-admins', role: 'administrator' }] } }]);
});

it('asks for a client secret a restore lost', async () => {
  const { writes } = panel({
    '/api/v1/config/oidc': object({ ...stored, clientSecret: { secret: 'oidc_client_1', isSet: false, unresolved: true, version: '4' } }),
    'PUT /api/v1/config/oidc': object(stored, '8'),
  });
  await issuer();
  expect(screen.getByRole('status')).toHaveTextContent(/^Client secret needs to be entered again/);
  await save();
  expect(secret()).toHaveAccessibleDescription('Enter the client secret your provider gave you.');
  expect(writes()).toEqual([]);
  await userEvent.type(secret(), 'example-value');
  expect(screen.queryByText('Client secret needs to be entered again')).not.toBeInTheDocument();
  await save();
  await screen.findByText(/^Saved\./);
  expect(writes()).toMatchObject([{ body: { clientSecret: { secret: 'oidc_client_1', set: 'example-value', expectedVersion: '4' } } }]);
});

it.each([
  ['configuration.write', ['configuration.read', 'users.manage']],
  ['users.manage', ['configuration.read', 'configuration.write']],
])('only shows the settings without %s', async (_, capabilities) => {
  panel({ '/api/v1/config/oidc': object(stored) }, capabilities);
  expect(await issuer()).toBeDisabled();
  expect(screen.getByRole('combobox', { name: 'Role of group 1' })).toBeDisabled();
  expect(secret()).toBeDisabled();
  expect(screen.getByText('Changing these settings takes permission to write the configuration and to manage users.')).toBeInTheDocument();
  for (const name of ['Save', 'Reset', 'Turn off', 'Add group', 'Remove group 1']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  // What is under Advanced can still be read.
  await userEvent.click(screen.getByRole('button', { name: 'Advanced' }));
  expect(await screen.findByRole('textbox', { name: 'Groups claim' })).toBeDisabled();
});

it('offers no set up to an account that may only read', async () => {
  panel({}, ['configuration.read']);
  await screen.findByRole('heading', { name: 'Single sign-on is off' });
  expect(screen.queryByRole('button', { name: 'Set up single sign-on' })).not.toBeInTheDocument();
});

it('opens Advanced for a field refused there', async () => {
  panel({
    '/api/v1/config/oidc': object(stored),
    'PUT /api/v1/config/oidc': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/oidc/caCertificate', message: 'Not a certificate.' }] } }),
  });
  await issuer();
  const advanced = screen.getByRole('button', { name: 'Advanced' });
  expect(advanced).toHaveAttribute('aria-expanded', 'false');
  await save();
  const certificate = await screen.findByRole('textbox', { name: 'CA certificate' });
  expect(advanced).toHaveAttribute('aria-expanded', 'true');
  expect(certificate).toHaveAccessibleDescription(/Not a certificate\./);
  await waitFor(() => expect(certificate).toHaveFocus());
});

it('keeps what was typed when someone else changed the settings, and loads theirs on Reset', async () => {
  let now = object(stored);
  const { onSaved } = panel({
    '/api/v1/config/oidc': () => now(),
    'PUT /api/v1/config/oidc': () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Version changed.' } }),
  });
  await userEvent.type(await issuer(), '/mine');
  now = object({ ...stored, issuer: 'https://theirs.example.net' }, '9');
  await save();
  expect(await screen.findByRole('alert')).toHaveTextContent('Someone else, or an earlier save of yours, changed these settings while they were open here. Choose Reset to load what is saved.');
  expect(await issuer()).toHaveValue('https://auth.example.net/mine');
  expect(onSaved).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole('button', { name: 'Reset' }));
  await waitFor(async () => expect(await issuer()).toHaveValue('https://theirs.example.net'));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('saves again from the saved version after a save whose accounts could not all be updated', async () => {
  let now = object(stored);
  let saves = 0;
  const { writes, onSaved } = panel({
    '/api/v1/config/oidc': () => now(),
    'PUT /api/v1/config/oidc': () => {
      now = object({ ...stored, clientId: 'andaru-2' }, '8');
      return ++saves === 1 ? jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Some accounts keep roles. Save again.' } }) : now();
    },
  });
  await userEvent.type(await screen.findByRole('textbox', { name: /^Client ID/ }), '-2');
  await save();
  expect(await screen.findByRole('alert')).toHaveTextContent('Some accounts keep roles. Save again.');
  await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
  await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
  await save();
  await screen.findByText(/^Saved\./);
  expect(writes().map(({ ifMatch }) => ifMatch)).toEqual(['"oidc.7"', '"oidc.8"']);
});

it('keeps what was typed when a refused save changed nothing', async () => {
  const { onSaved } = panel({ '/api/v1/config/oidc': object(stored), 'PUT /api/v1/config/oidc': () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Busy.' } }) });
  await userEvent.type(await issuer(), '/mine');
  await save();
  expect(await screen.findByRole('alert')).toHaveTextContent('Busy.');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
  expect(await issuer()).toHaveValue('https://auth.example.net/mine');
  expect(onSaved).not.toHaveBeenCalled();
});

it('does not say that anything may have been saved when Reset got no answer, as Reset only reads', async () => {
  let now = object(stored);
  panel({ '/api/v1/config/oidc': () => now() });
  await userEvent.type(await issuer(), '/mine');
  now = () => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } });
  await userEvent.click(screen.getByRole('button', { name: 'Reset' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(/^Unavailable\.$/);
});

it('says the settings changed when someone else turned single sign-on off first', async () => {
  panel({ '/api/v1/config/oidc': object(stored), 'DELETE /api/v1/config/oidc': () => jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found.' } }) });
  await issuer();
  await userEvent.click(screen.getByRole('button', { name: 'Turn off' }));
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Turn off single sign-on' }));
  expect(await screen.findByText('Someone else, or an earlier save of yours, changed these settings while they were open here. Choose Reset to load what is saved.')).toBeInTheDocument();
});

it('is turned off once confirmed', async () => {
  const { writes, onSaved } = panel({ '/api/v1/config/oidc': object(stored), 'DELETE /api/v1/config/oidc': () => new Response(null, { status: 204 }) });
  await issuer();
  await userEvent.click(screen.getByRole('button', { name: 'Turn off' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(writes()).toEqual([]);
  await userEvent.click(dialog.getByRole('button', { name: 'Turn off single sign-on' }));
  expect(await screen.findByRole('heading', { name: 'Single sign-on is off' })).toBeInTheDocument();
  expect(screen.getByText('Single sign-on is off. People sign in with a password.')).toBeInTheDocument();
  expect(writes()).toMatchObject([{ method: 'DELETE', ifMatch: '"oidc.7"' }]);
  expect(onSaved).toHaveBeenCalledOnce();
});

it('shows settings with empty values and a role that is gone', async () => {
  panel({ '/api/v1/config/oidc': object({ issuer: '', roles: [{ group: '', role: 'gone' }, {}] }), '/api/v1/config/roles': () => jsonResponse(200, {}), '/api/v1/config': { value: { segments: [] } } });
  expect(await issuer()).toHaveValue('');
  expect(screen.getByRole('combobox', { name: 'Role of group 1' })).toHaveValue('gone (missing)');
  expect(screen.getByRole('combobox', { name: 'Role of group 2' })).toHaveValue('');
});

it('ends the session it lost, and says why the settings could not be read', async () => {
  let answer = () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Busy.' } });
  const { onSessionLost } = panel({ '/api/v1/config/oidc': () => answer() });
  expect(await screen.findByRole('alert')).toHaveTextContent('Busy.');
  answer = () => jsonResponse(401, { error: { code: 'AUTHENTICATION_REQUIRED', message: 'Sign in.' } });
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  await waitFor(() => expect(onSessionLost).toHaveBeenCalled());
});

it('loads what someone else set up meanwhile, with the button the refusal names', async () => {
  let now = unsetSingleton;
  panel({
    '/api/v1/config/oidc': () => now(),
    'PUT /api/v1/config/oidc': () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Version changed.' } }),
  });
  await userEvent.click(await screen.findByRole('button', { name: 'Set up single sign-on' }));
  await userEvent.type(await issuer(), 'https://mine.example.net');
  await userEvent.type(screen.getByRole('textbox', { name: /^Client ID/ }), 'andaru');
  await userEvent.type(secret(), 'example-value');
  await userEvent.type(screen.getByRole('textbox', { name: 'Group at the provider, 1' }), 'network-viewers');
  await choose('Role of group 1', 'Viewer');
  now = object(stored);
  await save();
  expect(await screen.findByRole('alert')).toHaveTextContent('Choose Cancel to load what is saved.');
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(async () => expect(await issuer()).toHaveValue('https://auth.example.net'));
  expect(secret()).toHaveValue('');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Reset' })).toBeInTheDocument();
});
