import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import { PfbPoliciesScreen } from './PoliciesScreen';

const admin: Session = { account: { id: 'usr_1', login: 'admin', displayName: 'Administrator' }, capabilities: ['configuration.read', 'configuration.write', 'status.read'], csrfToken: 'csrf', expiresAt: '2026-12-29T00:00:00Z', idleTimeoutSeconds: 900 };
const reader: Session = { ...admin, capabilities: ['configuration.read'] };
const school = { id: 'pol_school', name: 'School nights', description: 'No games', enabled: true, userGroups: ['pug_children'], schedule: 'sch_all', dnsLists: ['dnl_games'], safeSearch: true, youtube: 'strict', blockDoh: false };
const guests = { id: 'pol_guests', name: 'Guests', enabled: false, userGroups: ['pug_guests', 'pug_children'], bypass: true };
const policies = '/api/v1/config/pfblockerng/policies';
const list = (...items: object[]) => ({ state: 'saved', savedVersion: '5', version: '9', items: items.map((value) => ({ value, version: '5' })) });
const snapshot = (pfblockerng: object = {}, rest: object = {}) => ({ state: 'saved', savedVersion: '5', value: {
  links: [], segments: [], zones: [],
  dns: { mode: 'recursive', segments: ['seg_1'] },
  schedules: [{ id: 'sch_all', name: 'All week', ranges: [{ weekdays: [1, 2, 3, 4, 5, 6, 7], start: '00:00', end: '00:00' }] }],
  pfblockerng: {
    userGroups: [{ id: 'pug_children', name: 'Children' }, { id: 'pug_guests', name: 'Visitors' }],
    dnsLists: [{ id: 'dnl_ads', name: 'Ads', enabled: true }, { id: 'dnl_games', name: 'Games', enabled: true, policyOnly: true }, { id: 'dnl_old', name: 'Old', enabled: false }],
    ...pfblockerng,
  },
  ...rest,
} });

function show(routes: Parameters<typeof fetchRoutes>[0] = {}, session = admin) {
  const fetch = fetchRoutes({ [policies]: list(school, guests), '/api/v1/config': snapshot(), '/api/v1/pfblockerng/doh-servers': { servers: ['dns.google', 'dns.quad9.net'] }, ...routes });
  const onSaved = vi.fn();
  render(<MemoryRouter><PfbPoliciesScreen api={new ApiClient()} session={session} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
  return { fetch, onSaved };
}
const rows = async () => within(await screen.findByRole('table', { name: 'Policies' })).getAllByRole('row').slice(1);
const sent = (fetch: ReturnType<typeof fetchRoutes>, method: string) => fetch.mock.calls.filter(([, init]) => init?.method === method).map(([path, init]) => ({ path, match: new Headers(init?.headers).get('If-Match'), body: init?.body ? JSON.parse(String(init.body)) : undefined }));
const ok = () => jsonResponse(200, { savedVersion: '6' });
const choose = async (user: ReturnType<typeof userEvent.setup>, panel: HTMLElement, name: string | RegExp, option: string) => {
  await user.click(within(panel).getByRole('combobox', { name }));
  await user.click(await screen.findByRole('option', { name: option }));
};
async function edit(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole('button', { name: `Edit the policy ${name}` }));
  return screen.findByRole('dialog', { name: `Edit ${name}` });
}

it('shows the policies in their order, what each does, and the DNS settings last', async () => {
  show();
  const [first, second, last, ...rest] = await rows();
  expect(first).toHaveAttribute('id', school.id);
  expect(first).toHaveTextContent('1');
  expect(first).toHaveTextContent('School nightsNo gamesChildrenAll weekActiveDNS groups: GamesYouTube strict · SafeSearch on · Block DNS over HTTPS Servers off');
  expect(second).toHaveTextContent('GuestsVisitors and ChildrenAlwaysBlocks nothing');
  expect(within(first).getByRole('switch')).toBeChecked();
  expect(within(second).getByRole('switch')).not.toBeChecked();
  // The group for policies alone and the one that is off block for nobody else.
  expect(last!.textContent).toBe('LastDNS settingsEveryoneAlwaysDNS groups: Ads');
  expect(rest).toEqual([]);
  expect(screen.getByRole('heading', { level: 2, name: 'Policies' })).toBeInTheDocument();
  expect(screen.queryByText(/The DNS service is not on/)).not.toBeInTheDocument();
});

it('shows what the DNS settings do for everyone, and no state of the schedule of a policy that is off', async () => {
  show({ [policies]: list({ ...school, enabled: false }), '/api/v1/config': snapshot({ dnsLists: [], dnsSettings: { safeSearch: true, youtube: 'off', idn: 'confusable', tldAllow: false } }) });
  const [first, last] = await rows();
  expect(first).toHaveTextContent('All week');
  expect(first).not.toHaveTextContent('Active');
  expect(last).toHaveTextContent('AlwaysBlocks confusable IDNs · SafeSearch on');
});

it('says that no policy works while the DNS service answers no segment', async () => {
  show({ '/api/v1/config': snapshot({}, { dns: undefined }) });
  expect(await screen.findByText(/The DNS service is not on for any segment/)).toBeInTheDocument();
});

it('asks for a user group first', async () => {
  show({ [policies]: list(), '/api/v1/config': snapshot({ userGroups: [] }) });
  expect(await screen.findByText('Add a user group first')).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Go to users and user groups' })).toHaveAttribute('href', '/pfblockerng/users');
  expect(screen.queryByRole('button', { name: 'Add policy' })).not.toBeInTheDocument();
});

it('lets a reader see and change nothing', async () => {
  show({}, reader);
  const [first] = await rows();
  expect(first).toHaveTextContent('On');
  expect(screen.queryByRole('switch')).not.toBeInTheDocument();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});

it('moves a policy, by the version of the order', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`PUT ${policies}/order`]: ok });
  expect(await screen.findByRole('button', { name: 'Move the policy School nights up' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Move the policy Guests down' })).toBeDisabled();
  await user.click(screen.getByRole('button', { name: 'Move the policy Guests up' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(await screen.findByText('The policy Guests is now number 1.')).toBeInTheDocument();
  expect(sent(fetch, 'PUT')).toEqual([{ path: `${policies}/order`, match: '"order.9"', body: ['pol_guests', 'pol_school'] }]);
});

it('turns a policy off with all else as it was, and says why one stays off', async () => {
  const user = userEvent.setup();
  const { fetch } = show({
    [`PUT ${policies}/pol_school`]: ok,
    [`PUT ${policies}/pol_guests`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/userGroups/0', message: 'The user group is empty.' }] } }),
  });
  await user.click(await screen.findByRole('switch', { name: 'The policy School nights is on' }));
  expect(await screen.findByText('The policy School nights is off.')).toBeInTheDocument();
  const { id: _id, ...value } = school;
  void _id;
  expect(sent(fetch, 'PUT')).toEqual([{ path: `${policies}/pol_school`, match: '"pol_school.5"', body: { ...value, enabled: false } }]);

  await waitFor(() => expect(screen.getByRole('switch', { name: 'The policy Guests is on' })).toBeEnabled());
  await user.click(screen.getByRole('switch', { name: 'The policy Guests is on' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('The user group is empty.');
});

it('adds a policy with a setting of each kind', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`POST ${policies}`]: ok });
  await user.click(await screen.findByRole('button', { name: 'Add policy' }));
  const panel = await screen.findByRole('dialog', { name: 'Add policy' });
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  expect(within(panel).getByText('Enter a name.')).toBeInTheDocument();
  expect(within(panel).getByText('Choose at least one user group.')).toBeInTheDocument();
  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'Homework');
  await choose(user, panel, /User groups/, 'Children');
  await choose(user, panel, 'When', 'All week');
  await choose(user, panel, 'DNS groups', 'Games');
  await choose(user, panel, 'SafeSearch', 'On');
  await choose(user, panel, 'Block DNS over HTTPS Servers', 'Off');
  await user.click(within(panel).getByRole('button', { name: 'More settings' }));
  await choose(user, panel, 'TLD Allow', 'On');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  expect(within(panel).getByText('Enter at least one TLD.')).toBeInTheDocument();
  expect(sent(fetch, 'POST')).toEqual([]);
  await user.type(within(panel).getByRole('combobox', { name: /Allowed TLDs/ }), '.COM, org ');
  await choose(user, panel, 'IDN Blocking', 'Confusable names only');
  await user.click(within(panel).getByRole('checkbox', { name: 'Block suspicious names too' }));
  await choose(user, panel, 'No AAAA', 'Off');
  await choose(user, panel, 'Answer to a blocked name', 'No such name (NXDOMAIN)');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'POST').map(({ body }) => body)).toEqual([{
    name: 'Homework', enabled: true, userGroups: ['pug_children'], schedule: 'sch_all', dnsLists: ['dnl_games'], response: 'nxdomain',
    safeSearch: true, blockDoh: false, tldAllow: true, tlds: ['com', 'org'], idn: 'confusable', idnSuspicious: true, noAaaa: false,
  }]);
});

it('leaves it to the engine to refuse no domains at all', async () => {
  const user = userEvent.setup();
  const { fetch } = show({ [policies]: list({ ...school, top1m: true, top1mTlds: ['com'] }), [`PUT ${policies}/pol_school`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/top1mCount', message: 'At least 1.' }] } }) });
  const panel = await edit(user, 'School nights');
  await user.type(within(panel).getByRole('textbox', { name: 'Number of domains' }), '0');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(within(panel).getByRole('textbox', { name: 'Number of domains' })).toHaveAccessibleDescription(/At least 1\./));
  expect(sent(fetch, 'PUT').map(({ body }) => body.top1mCount)).toEqual([0]);
});

it('says that somebody else changed the policies, and shows what is saved', async () => {
  const user = userEvent.setup();
  let items = [school, guests];
  show({ [policies]: () => jsonResponse(200, list(...items)), [`PUT ${policies}/order`]: () => { items = [guests]; return jsonResponse(412, { error: { code: 'VERSION_CONFLICT', message: 'Stale.' } }); } });
  await user.click(await screen.findByRole('button', { name: 'Move the policy Guests up' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Someone else changed the policies meanwhile. Check the list, then make the change again.');
  await waitFor(() => expect(screen.queryByText('School nights')).not.toBeInTheDocument());
});

it('takes one change of the list at a time, and the next goes by what the last saved', async () => {
  const user = userEvent.setup();
  let version = '9';
  let answer: () => void = () => undefined;
  const { fetch } = show({
    [policies]: () => jsonResponse(200, { ...list(school, guests), version }),
    [`PUT ${policies}/order`]: () => new Promise<Response>((resolve) => { answer = () => { version = '10'; resolve(ok()); }; }),
  });
  await user.click(await screen.findByRole('button', { name: 'Move the policy Guests up' }));
  await waitFor(() => expect(screen.getByRole('switch', { name: 'The policy Guests is on' })).toBeDisabled());
  for (const name of ['Move the policy Guests up', 'Edit the policy Guests', 'Delete the policy Guests', 'Add policy']) expect(screen.getByRole('button', { name })).toBeDisabled();
  answer();
  await waitFor(() => expect(screen.getByRole('button', { name: 'Move the policy Guests up' })).toBeEnabled());
  await user.click(screen.getByRole('button', { name: 'Move the policy Guests up' }));
  await waitFor(() => expect(sent(fetch, 'PUT').map(({ match }) => match)).toEqual(['"order.9"', '"order.10"']));
});

it('says which DNS groups of a policy are off or deleted', async () => {
  const user = userEvent.setup();
  show({ [policies]: list({ ...school, enabled: false, dnsLists: ['dnl_gone', 'dnl_old'] }) });
  const [first] = await rows();
  expect(first).toHaveTextContent('DNS groups: deleted DNS group and Old');
  const panel = await edit(user, 'School nights');
  expect(within(panel).getAllByText('deleted DNS group')[0]).toBeInTheDocument();
  expect(within(panel).getAllByText('Old (off)')[0]).toBeInTheDocument();
  // Once it is taken out, it is no choice any more.
  await user.type(within(panel).getByRole('combobox', { name: 'DNS groups' }), '{Backspace}{Backspace}');
  expect(await screen.findByRole('option', { name: 'Old (off)' })).toBeInTheDocument();
  expect(screen.queryByText('deleted DNS group')).not.toBeInTheDocument();
});

it('asks for the TLDs of the most visited domains, and no more once the policy blocks nothing', async () => {
  const user = userEvent.setup();
  const { onSaved } = show({ [policies]: list({ ...school, top1m: true, tldAllow: true }), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  expect(within(panel).getAllByText('Enter at least one TLD.')).toHaveLength(2);
  await user.click(within(panel).getByRole('radio', { name: 'Block nothing' }));
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
});

it('takes a new number of domains, and leaves wildcard blocking to the DNS settings', async () => {
  const user = userEvent.setup();
  const stored = { ...school, top1m: true, top1mCount: 500, top1mTlds: ['com'], wildcard: true, wildcardExclusions: ['example.org'], cnameValidation: true };
  const { fetch, onSaved } = show({ [policies]: list(stored), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  const count = within(panel).getByRole('textbox', { name: 'Number of domains' });
  await user.clear(count);
  expect(count).toHaveValue('');
  await user.type(count, '1000');
  // Without its first digit for a moment, as 1000 becomes 2000.
  await user.type(count, '{Backspace}2', { initialSelectionStart: 1, initialSelectionEnd: 1 });
  expect(count).toHaveValue('2000');
  // No later policy decides on the DNS groups of this one.
  await user.click(within(panel).getByRole('combobox', { name: 'Wildcard Blocking' }));
  expect((await screen.findAllByRole('option')).map((option) => option.textContent)).toEqual(['As in DNS › Settings', 'On', 'Off']);
  await user.click(screen.getByRole('option', { name: 'As in DNS › Settings' }));
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  const { id: _id, wildcard, ...rest } = stored;
  void [_id, wildcard];
  expect(sent(fetch, 'PUT').map(({ body }) => body)).toEqual([{ ...rest, top1mCount: 2000 }]);
});

it('takes exclusions while Wildcard Blocking is off too, as they count for Adblock rules then', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [policies]: list(school), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  await user.click(within(panel).getByRole('button', { name: 'More settings' }));
  // Core takes those of the DNS settings then.
  expect(within(panel).queryByRole('combobox', { name: 'Wildcard Blocking Exclusions' })).not.toBeInTheDocument();
  await choose(user, panel, 'Wildcard Blocking', 'Off');
  const exclusions = within(panel).getByRole('combobox', { name: 'Wildcard Blocking Exclusions' });
  expect(exclusions).toHaveAccessibleDescription(/an Adblock rule such as \|\|example\.com\^ .* even while Wildcard Blocking is off\./);
  await user.type(exclusions, 'example.org{Enter}');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT').map(({ body }) => body)).toMatchObject([{ wildcard: false, wildcardExclusions: ['example.org'] }]);
});

it('saves a policy with every setting as it was', async () => {
  const user = userEvent.setup();
  const stored = { ...school, response: 'nodata', wildcard: true, wildcardExclusions: ['example.org'], tldAllow: true, tlds: ['com'], top1m: true, top1mCount: 500, top1mTlds: ['org'], idn: 'confusable', idnMalicious: false, idnSuspicious: true, cnameValidation: false, blockDoh: true, dohServers: ['dns.google'], noAaaa: false };
  const { fetch, onSaved } = show({ [policies]: list(stored), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  const { id: _id, ...value } = stored;
  void _id;
  expect(sent(fetch, 'PUT').map(({ body }) => body)).toEqual([value]);
});

it('takes the settings out of a policy that blocks nothing', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  await user.click(within(panel).getByRole('radio', { name: 'Block nothing' }));
  expect(within(panel).queryByRole('combobox', { name: 'SafeSearch' })).not.toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT').map(({ body }) => body)).toEqual([{ name: 'School nights', description: 'No games', enabled: true, userGroups: ['pug_children'], schedule: 'sch_all', bypass: true }]);
});

it('keeps what belongs to a setting that is not on as it was saved, and leaves out a setting for the next policy to decide', async () => {
  const user = userEvent.setup();
  const top = { ...school, top1m: true, top1mCount: 500, top1mTlds: ['com'], tldAllow: true, tlds: ['com'], idn: 'confusable', idnMalicious: false, blockDoh: true, dohServers: ['dns.google'] };
  const { fetch, onSaved } = show({ [policies]: list(top, guests), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  // What is set shows without a click on More settings.
  expect(within(panel).getByRole('textbox', { name: 'Number of domains' })).toHaveValue('500');
  await user.type(within(panel).getByRole('combobox', { name: 'Servers to block' }), '{Backspace}');
  for (const name of ['TOP1M', 'TLD Allow', 'IDN Blocking', 'Block DNS over HTTPS Servers']) await choose(user, panel, name, 'Off');
  await choose(user, panel, 'SafeSearch', 'Next policy decides');
  await choose(user, panel, 'When', 'Always');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT').map(({ body }) => body)).toEqual([{ name: 'School nights', description: 'No games', enabled: true, userGroups: ['pug_children'], dnsLists: ['dnl_games'], youtube: 'strict', blockDoh: false, dohServers: ['dns.google'], top1m: false, top1mCount: 500, top1mTlds: ['com'], tldAllow: false, tlds: ['com'], idn: 'off', idnMalicious: false }]);
});

it('moves a policy down, and takes its description, its switch and no number of domains', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [policies]: list({ ...school, top1m: true, top1mCount: 500, top1mTlds: ['com'] }, guests), [`PUT ${policies}/order`]: ok, [`PUT ${policies}/pol_school`]: ok });
  await user.click(await screen.findByRole('button', { name: 'Move the policy School nights down' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
  expect(sent(fetch, 'PUT')[0]!.body).toEqual(['pol_guests', 'pol_school']);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Edit the policy School nights' })).toBeEnabled());
  const panel = await edit(user, 'School nights');
  await user.clear(within(panel).getByRole('textbox', { name: 'Description' }));
  await user.type(within(panel).getByRole('textbox', { name: 'Description' }), 'Until seven');
  await user.click(within(panel).getByRole('switch', { name: 'On' }));
  await user.clear(within(panel).getByRole('textbox', { name: 'Number of domains' }));
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(2));
  const { body } = sent(fetch, 'PUT')[1]!;
  expect(body).toMatchObject({ description: 'Until seven', enabled: false, top1m: true });
  expect(body).not.toHaveProperty('top1mCount');
});

it('shows a refusal beside its field', async () => {
  const user = userEvent.setup();
  show({ [`PUT ${policies}/pol_school`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/dnsLists/0', message: 'The DNS group Games is off.' }, { path: '/dohServers/1', message: 'Not a name.' }] } }), [policies]: list({ ...school, blockDoh: true, dohServers: ['dns.google', 'x_y'] }) });
  const panel = await edit(user, 'School nights');
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(within(panel).getByRole('combobox', { name: 'DNS groups' })).toHaveAccessibleDescription(/The DNS group Games is off\./));
  expect(within(panel).getByRole('combobox', { name: 'Servers to block' })).toHaveAccessibleDescription(/Not a name\./);
  // The engine names the server itself.
  expect(within(panel).getByRole('combobox', { name: 'Servers to block' })).not.toHaveAccessibleDescription(/x_y:/);
});

it('offers the DNS over HTTPS servers that pfBlockerNG knows, and keeps one it does not know any more until it is taken out', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [policies]: list({ ...school, blockDoh: true, dohServers: ['old.example.net'] }), [`PUT ${policies}/pol_school`]: ok });
  const panel = await edit(user, 'School nights');
  const servers = within(panel).getByRole('combobox', { name: 'Servers to block' });
  await user.click(servers);
  await user.click(await screen.findByRole('option', { name: 'dns.quad9.net' }));
  await user.type(servers, 'doh.example.net');
  expect(await screen.findByText('No server matches.')).toBeInTheDocument();
  await user.clear(servers);
  await user.click(screen.getByRole('option', { name: 'old.example.net (unknown, not blocked)' }));
  await waitFor(() => expect(screen.queryByText(/old\.example\.net/)).not.toBeInTheDocument());
  await user.click(within(panel).getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT').map(({ body }) => body.dohServers)).toEqual([['dns.quad9.net']]);
});

it('says why no DNS over HTTPS server is offered', async () => {
  const user = userEvent.setup();
  show({ [policies]: list({ ...school, blockDoh: true }), '/api/v1/pfblockerng/doh-servers': () => jsonResponse(503, { error: { code: 'DOH_SERVERS_UNAVAILABLE', message: 'The list cannot be read.' } }) });
  const panel = await edit(user, 'School nights');
  await waitFor(() => expect(within(panel).getByRole('combobox', { name: 'Servers to block' })).toHaveAccessibleDescription(/The list cannot be read\./));
  expect(within(panel).getByRole('combobox', { name: 'Servers to block' })).not.toBeInvalid();
});

it('deletes a policy', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ [`DELETE ${policies}/pol_guests`]: ok });
  await user.click(await screen.findByRole('button', { name: 'Delete the policy Guests' }));
  await user.click(within(await screen.findByRole('dialog', { name: 'Delete Guests?' })).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'DELETE')).toEqual([{ path: `${policies}/pol_guests`, match: '"pol_guests.5"', body: undefined }]);
});
