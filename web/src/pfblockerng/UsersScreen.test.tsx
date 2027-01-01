import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import { PfbUsersScreen } from './UsersScreen';

const admin: Session = { account: { id: 'usr_1', login: 'admin', displayName: 'Administrator' }, capabilities: ['configuration.read', 'configuration.write', 'status.read'], csrfToken: 'csrf', expiresAt: '2026-12-29T00:00:00Z', idleTimeoutSeconds: 900 };
const emma = { id: 'pus_emma', name: 'Emma', description: 'Phone and tablet', identifiers: ['02:00:00:aa:bb:01', '192.0.2.10'] };
const noah = { id: 'pus_noah', name: 'Noah', identifiers: ['192.0.2.20'] };
const children = { id: 'pug_children', name: 'Children', description: 'School', users: ['pus_emma'], networks: ['10.5.0.0/24'], aliases: ['adr_tablets'] };
const guests = { id: 'pug_guests', name: 'Guests' };
const list = (...items: object[]) => ({ state: 'saved', savedVersion: '5', items: items.map((value) => ({ value, version: '5' })) });
// Noah has the phone by its address. The laptop also has an old lease, as does the tablet: one whose address is Noah's now.
const leases = { v4: [{ segment: 's', address: '192.0.2.20', mac: '02:00:00:aa:bb:03', hostname: 'noahs-phone', state: 'active' }, { segment: 's', address: '192.0.2.99', mac: '02:00:00:aa:bb:02', hostname: 'noahs-laptop', state: 'expired' }, { segment: 's', address: '192.0.2.31', mac: '02:00:00:aa:bb:02', hostname: 'noahs-laptop', state: 'active' }, { segment: 's', address: '192.0.2.10', mac: '02:00:00:aa:bb:01', hostname: 'emmas-phone', state: 'active' }, { segment: 's', address: '192.0.2.20', mac: '02:00:00:aa:bb:04', hostname: 'tablet', state: 'released' }, { segment: 's', address: '192.0.2.32', mac: '02:00:00:aa:bb:04', hostname: '', state: 'active' }, { segment: 's', address: '192.0.2.33', mac: '02:00:00:aa:bb:05', hostname: '02-00-00-aa-bb-06', state: 'active' }, { segment: 's', address: '192.0.2.34', mac: '02:00:00:aa:bb:07', hostname: '192.0.2.35', state: 'active' }],
  v6: [{ segment: 's', type: 'address', address: '2001:db8::31', duid: '00', mac: '02:00:00:aa:bb:02', hostname: '', state: 'active' }] };
const users = '/api/v1/config/pfblockerng/users';
const groups = '/api/v1/config/pfblockerng/userGroups';
const changes = '/api/v1/config/changes';

function show(routes: Parameters<typeof fetchRoutes>[0] = {}, session = admin) {
  const fetch = fetchRoutes({
    [users]: list(noah, emma), [groups]: list(guests, children), '/api/v1/status/leases': leases,
    '/api/v1/config': { state: 'saved', savedVersion: '5', value: { links: [], segments: [], zones: [], aliases: { addresses: [{ id: 'adr_tablets', name: 'Tablets', address: '10.6.0.1' }], ports: [] }, pfblockerng: { policies: [{ id: 'ppo_1', name: 'Homework', enabled: false, userGroups: ['pug_children'] }] } } },
    ...routes,
  });
  const onSaved = vi.fn();
  const onSessionLost = vi.fn();
  render(<MemoryRouter><PfbUsersScreen api={new ApiClient()} session={session} onSaved={onSaved} onSessionLost={onSessionLost} /></MemoryRouter>);
  return { fetch, onSaved, onSessionLost };
}
const table = (name: string) => screen.findByRole('table', { name });
const row = async (of: string, name: string) => within(await table(of)).getByText(name).closest('tr')!;
const sent = (fetch: ReturnType<typeof fetchRoutes>, method: string) => fetch.mock.calls.filter(([, init]) => init?.method === method).map(([path, init]) => ({ path, match: new Headers(init?.headers).get('If-Match'), body: init?.body ? JSON.parse(String(init.body)) as unknown : undefined }));
const refusal = (...details: object[]) => () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details } });

it('shows each user with its addresses and groups, and each group with its members and policies', async () => {
  show();
  expect(screen.getByRole('heading', { level: 2, name: 'Users' })).toBeInTheDocument();
  expect(await row('Users', 'Emma')).toHaveTextContent('Phone and tablet02:00:00:aa:bb:01, 192.0.2.10Children');
  expect(await row('Users', 'Noah')).toHaveTextContent('no group');
  expect(await row('User groups', 'Children')).toHaveTextContent('ChildrenSchoolEmma, Tablets, and 10.5.0.0/24Homework');
  expect(within(await row('User groups', 'Children')).getByRole('link', { name: 'Homework' })).toHaveAttribute('href', '/pfblockerng/policies');
  expect(await row('User groups', 'Guests')).toHaveTextContent('nobody yetno policy');
});

it('adds a user with a device from the leases and a group, in one change', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [groups]: list({ ...guests, users: ['pus_noah'] }, children), [`POST ${changes}`]: () => jsonResponse(200, { savedVersion: '6' }) });
  await user.click(await screen.findByRole('button', { name: 'Add user' }));
  const panel = await screen.findByRole('dialog', { name: 'Add user' });
  await user.click(within(panel).getByRole('button', { name: 'Save user' }));
  expect(within(panel).getByText('Enter a name.')).toBeInTheDocument();
  expect(within(panel).getByText('Enter at least one address.')).toBeInTheDocument();
  expect(sent(fetch, 'POST')).toEqual([]);

  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'Liam');
  await user.type(within(panel).getByRole('combobox', { name: /Addresses/ }), 'laptop');
  await user.click(await screen.findByRole('option', { name: /noahs-laptop/ }));
  expect(within(panel).queryByText('Enter at least one address.')).not.toBeInTheDocument();
  await user.type(within(panel).getByRole('combobox', { name: /Addresses/ }), '2001:db8::7 ');
  await user.click(within(panel).getByRole('combobox', { name: /User groups/ }));
  await user.click(await screen.findByRole('option', { name: 'Guests' }));
  await user.click(within(panel).getByRole('button', { name: 'Save user' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(screen.getByRole('status')).toHaveTextContent('The user Liam is saved.');
  expect(sent(fetch, 'POST').map(({ body }) => body)).toEqual([{ operations: [
    { op: 'create', collection: 'pfblockerng.users', localId: 'user', value: { name: 'Liam', identifiers: ['02:00:00:aa:bb:02', '2001:db8::7'] } },
    { op: 'replace', collection: 'pfblockerng.userGroups', id: 'pug_guests', expectedVersion: '5', value: { name: 'Guests', users: ['pus_noah', '@user'] } },
  ] }]);
});

it('suggests no device that another user has', async () => {
  const user = userEvent.setup();
  show();
  await user.click(await screen.findByRole('button', { name: 'Add user' }));
  await user.click(await screen.findByRole('combobox', { name: /Addresses/ }));
  expect(await screen.findByRole('option', { name: /noahs-laptop/ })).toHaveTextContent('02:00:00:aa:bb:02 · 192.0.2.31, 2001:db8::31');
  expect(screen.getByRole('option', { name: /tablet/ })).toHaveTextContent('02:00:00:aa:bb:04 · 192.0.2.32');
  expect(screen.queryByRole('option', { name: /emmas-phone/ })).not.toBeInTheDocument();
  expect(screen.queryByRole('option', { name: /noahs-phone/ })).not.toBeInTheDocument();
});

const address = (panel: HTMLElement) => within(panel).getByRole('combobox', { name: /Addresses/ });
async function addLiam(user: ReturnType<typeof userEvent.setup>, typed: string) {
  await user.click(await screen.findByRole('button', { name: 'Add user' }));
  const panel = await screen.findByRole('dialog', { name: 'Add user' });
  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'Liam');
  // Once it is open and has the leases.
  await user.click(address(panel));
  await screen.findByRole('option', { name: /noahs-laptop/ });
  await user.type(address(panel), typed);
  await user.click(within(panel).getByRole('button', { name: 'Save user' }));
  return panel;
}

it.each([
  ['addresses with a comma and a space between them', '192.0.2.30, 192.0.2.31', ['192.0.2.30', '192.0.2.31']],
  ['a comma at the end', '192.0.2.30, ', ['192.0.2.30']],
  ['the name of a device', 'Noahs-laptop', ['02:00:00:aa:bb:02']],
  ['a MAC address that is the name of another device', '02-00-00-aa-bb-06', ['02-00-00-aa-bb-06']],
  ['an IP address that is the name of a device', '192.0.2.35', ['192.0.2.35']],
  ['a part of a name', 'laptop', ['laptop']],
])('takes %s', async (_, typed, identifiers) => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`POST ${changes}`]: () => jsonResponse(200, { savedVersion: '6' }) });
  await addLiam(user, typed);
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'POST').map(({ body }) => body)).toEqual([{ operations: [{ op: 'create', collection: 'pfblockerng.users', localId: 'user', value: { name: 'Liam', identifiers } }] }]);
});

it('says that a user group changed meanwhile, not the new user', async () => {
  const user = userEvent.setup();
  show({ [`POST ${changes}`]: () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', current: { collection: 'pfblockerng.userGroups', id: 'pug_guests', version: '6' } } }) });
  const panel = await addLiam(user, '192.0.2.30');
  expect(await within(panel).findByRole('alert')).toHaveTextContent('This user group was changed by someone else');
});

it('takes a user out of a group and leaves the other groups alone', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [groups]: list(guests, { ...children, users: ['pus_emma', 'pus_noah'] }), [`POST ${changes}`]: () => jsonResponse(200, { savedVersion: '6' }) });
  await user.click(await screen.findByRole('button', { name: 'Edit the user Emma' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit Emma' });
  await user.click(within(panel).getByRole('combobox', { name: /User groups/ }));
  await user.click(await screen.findByRole('option', { name: 'Children' }));
  await user.click(within(panel).getByRole('button', { name: 'Save user' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  const { id, ...value } = emma;
  const { id: group, ...rest } = children;
  expect(sent(fetch, 'POST').map(({ body }) => body)).toEqual([{ operations: [
    { op: 'replace', collection: 'pfblockerng.users', id, expectedVersion: '5', value },
    { op: 'replace', collection: 'pfblockerng.userGroups', id: group, expectedVersion: '5', value: { ...rest, users: ['pus_noah'] } },
  ] }]);
});

it('says which address was refused, until the addresses change', async () => {
  const user = userEvent.setup();
  show({ [`POST ${changes}`]: refusal({ path: '/operations/0/value/identifiers/1', message: 'The user Noah already has this address.' }) });
  await user.click(await screen.findByRole('button', { name: 'Edit the user Emma' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit Emma' });
  await user.click(within(panel).getByRole('button', { name: 'Save user' }));
  expect(await within(panel).findByText('192.0.2.10: The user Noah already has this address.')).toBeInTheDocument();
  await user.type(within(panel).getByRole('combobox', { name: /Addresses/ }), '192.0.2.11 ');
  expect(within(panel).queryByText(/already has this address/)).not.toBeInTheDocument();
});

it('saves networks and aliases of a group each in their place, and shows a refusal beside them', async () => {
  const user = userEvent.setup();
  let refuse = true;
  const { fetch, onSaved } = show({ [`PUT ${groups}/pug_children`]: () => (refuse ? refusal({ path: '/networks/1', message: 'Too wide.' })() : jsonResponse(200, { value: children, version: '6' })), '/api/v1/config/aliases/search': { items: [] } });
  await user.click(await screen.findByRole('button', { name: 'Edit the user group Children' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit Children' });
  expect(within(panel).getByText('Tablets', { selector: '.mantine-Pill-label' })).toBeInTheDocument();
  await user.type(within(panel).getByRole('combobox', { name: /networks and aliases/ }), '10.7.0.0/24{Enter}');
  await user.click(within(panel).getByRole('button', { name: 'Save user group' }));
  expect(await within(panel).findByText('10.7.0.0/24: Too wide.')).toBeInTheDocument();
  refuse = false;
  await user.click(within(panel).getByRole('button', { name: 'Save user group' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT').at(-1)).toEqual({ path: `${groups}/pug_children`, match: '"pug_children.5"', body: { name: 'Children', description: 'School', users: ['pus_emma'], networks: ['10.5.0.0/24', '10.7.0.0/24'], aliases: ['adr_tablets'] } });
});

it('deletes only what nothing uses, and says what does', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`DELETE ${users}/pus_noah`]: () => new Response(null, { status: 204 }) });
  await user.click(await screen.findByRole('button', { name: 'Delete the user Emma' }));
  let panel = await screen.findByRole('dialog', { name: 'Cannot delete Emma' });
  expect(panel).toHaveTextContent('Emma is in the user group Children. Remove Emma from that group first.');
  expect(within(panel).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  await user.keyboard('{Escape}');
  await user.click(screen.getByRole('button', { name: 'Delete the user group Children' }));
  panel = await screen.findByRole('dialog', { name: 'Cannot delete Children' });
  expect(panel).toHaveTextContent('The policy Homework uses this user group. Remove it from that policy first.');
  await user.keyboard('{Escape}');
  await user.click(screen.getByRole('button', { name: 'Delete the user Noah' }));
  panel = await screen.findByRole('dialog', { name: 'Delete Noah?' });
  await user.click(within(panel).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'DELETE')).toEqual([{ path: `${users}/pus_noah`, match: '"pus_noah.5"', body: undefined }]);
});

it('offers no changes and reads no leases without the capabilities', async () => {
  const { fetch } = show({}, { ...admin, capabilities: ['configuration.read'] });
  await row('Users', 'Emma');
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
  expect(fetch.mock.calls.map(([path]) => path)).not.toContain('/api/v1/status/leases');
});

it('opens the editor of a user for someone who may not see the leases', async () => {
  const user = userEvent.setup();
  const { fetch } = show({}, { ...admin, capabilities: ['configuration.read', 'configuration.write'] });
  await user.click(await screen.findByRole('button', { name: 'Add user' }));
  await screen.findByRole('dialog', { name: 'Add user' });
  expect(fetch.mock.calls.map(([path]) => path)).not.toContain('/api/v1/status/leases');
});

it('adds a user group, and keeps the address range that is refused', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`POST ${groups}`]: (init) => (String(init?.body).includes('10.0.0.3') ? refusal({ path: '/networks/1', message: 'Expected an IP address or a network.' })() : jsonResponse(201, { value: guests, version: '6' })), '/api/v1/config/aliases/search': { items: [] } });
  await user.click(await screen.findByRole('button', { name: 'Add user group' }));
  const panel = await screen.findByRole('dialog', { name: 'Add user group' });
  await user.click(within(panel).getByRole('button', { name: 'Save user group' }));
  expect(within(panel).getByText('Enter a name.')).toBeInTheDocument();
  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'Desk');
  await user.click(within(panel).getByRole('combobox', { name: 'Users' }));
  await user.click(await screen.findByRole('option', { name: 'Noah' }));
  const members = within(panel).getByRole('combobox', { name: /networks and aliases/ });
  await user.type(members, '10.0.0.1{Enter}');
  await user.type(members, '10.0.0.3-10.0.0.9');
  await user.click(within(panel).getByRole('button', { name: 'Save user group' }));
  expect(await within(panel).findByText('10.0.0.3-10.0.0.9: Expected an IP address or a network.')).toBeInTheDocument();
  await user.click(members);
  await user.keyboard('{Backspace}');
  await user.click(within(panel).getByRole('button', { name: 'Save user group' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'POST').slice(1).map(({ body }) => body)).toEqual([{ name: 'Desk', users: ['pus_noah'], networks: ['10.0.0.1'], aliases: [] }]);
});

it('says what uses a group once the engine refused to delete it', async () => {
  const user = userEvent.setup();
  let used = false;
  const { fetch } = show({
    [groups]: () => jsonResponse(200, list(...(used ? [{ ...guests, users: ['pus_noah'] }] : [guests]))),
    [`DELETE ${users}/pus_noah`]: () => { used = true; return refusal({ path: '/id', message: 'The user group Guests uses this.' })(); },
  });
  await user.click(await screen.findByRole('button', { name: 'Delete the user Noah' }));
  await user.click(within(await screen.findByRole('dialog', { name: 'Delete Noah?' })).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByRole('dialog', { name: 'Cannot delete Noah' })).toHaveTextContent('Noah is in the user group Guests. Remove Noah from that group first.');
  expect(sent(fetch, 'DELETE')).toHaveLength(1);
});

it('never saves over a user group that changed while the panel was open', async () => {
  const user = userEvent.setup();
  let version = '5';
  const { fetch } = show({
    [groups]: () => jsonResponse(200, { state: 'saved', savedVersion: version, items: [{ value: { ...guests, users: version === '5' ? [] : ['pus_noah'] }, version }] }),
    [`POST ${changes}`]: () => { version = '6'; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', current: { collection: 'pfblockerng.userGroups' } } }); },
  });
  await user.click(await screen.findByRole('button', { name: 'Edit the user Emma' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit Emma' });
  await user.click(within(panel).getByRole('combobox', { name: /User groups/ }));
  await user.click(await screen.findByRole('option', { name: 'Guests' }));
  for (const tries of [1, 2]) {
    await user.click(within(panel).getByRole('button', { name: 'Save user' }));
    // The page behind the panel reads the newer version.
    await waitFor(() => expect(fetch.mock.calls.filter(([path, init]) => path === groups && (init?.method ?? 'GET') === 'GET')).toHaveLength(tries + 1));
    await within(panel).findByRole('alert');
  }
  expect(screen.getByRole('table', { name: 'User groups', hidden: true })).toHaveTextContent('Noah');
  expect(sent(fetch, 'POST').map(({ body }) => (body as { operations: Array<{ expectedVersion?: string }> }).operations[1].expectedVersion)).toEqual(['5', '5']);
});
