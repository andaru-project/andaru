import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { ChangeState } from '../changes';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { apply, pointers, session } from '../test/fixtures';
import { act, render, screen, waitFor, within } from '../test/render';
import { DashboardScreen } from './DashboardScreen';

const confirmed: ChangeState = { applies: { pointers: { ...pointers, live: '1', confirmed: '1' }, unapplied: false, items: [apply({ id: '1' })] }, head: '3' };
const awaiting: ChangeState = { applies: { pointers: { ...pointers, live: '2', pending: '2' }, unapplied: false, items: [apply({ id: '2', state: 'awaiting_confirmation', deadline: '2026-11-21T10:02:00Z' })] }, head: '3' };

const lan = { id: 's_lan', name: 'lan', link: 'lnk_lan', zone: 'z_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } };
const unapplied: ChangeState = { ...confirmed, applies: { ...confirmed.applies, unapplied: true } };
const rolledBack: ChangeState = { applies: { pointers: { ...pointers, live: '1' }, unapplied: false, items: [apply({ id: '2', savedVersion: '3', state: 'rolled_back' })] }, head: '3' };

const wan = { id: 's_wan', name: 'wan', link: 'lnk_wan', zone: 'z_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } };
const wan6 = { ...wan, addressing: { ipv4: { mode: 'none' }, ipv6: { mode: 'slaac' } } };
const rule = (id: string, enabled: boolean) => ({ id, name: id, enabled, action: 'accept', from: { zones: ['z_lan'], addresses: [] }, to: { zones: [], addresses: [] }, ports: [], log: false });

// The settings of a freshly installed box: LAN only, its resolver on, no DHCP, the default rules and automatic NAT.
const fresh = {
  links: [{ id: 'lnk_lan', name: 'lan', kind: 'ethernet', mtu: 1500, enabled: true }, { id: 'lnk_wan', name: 'wan', kind: 'ethernet', mtu: 1500, enabled: true }],
  segments: [lan],
  zones: [{ id: 'z_lan', name: 'LAN' }, { id: 'z_wan', name: 'WAN' }],
  dns: { mode: 'recursive', segments: ['s_lan'] },
  rules: [rule('Allow LAN to any network', true), rule('Allow LAN to this firewall', true), rule('Old rule', false)],
  nat: { outbound: { mode: 'automatic' } },
};

function routes(value: object, preferences: object = {}) {
  return fetchRoutes({
    '/api/v1/session/preferences': preferences,
    'PUT /api/v1/session/preferences': (init) => jsonResponse(200, JSON.parse(String(init?.body))),
    '/api/v1/config': { state: 'saved', savedVersion: '3', value },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '3', realizable: true, resolved: [{ link: 'lnk_lan', interface: 'ens18' }], findings: [] },
    '/api/v1/status/links': { items: [{ ifIndex: 2, name: 'ens18', linkType: 'ether', mtu: 1500, operState: 'UP', flags: [], addresses: [] }] },
    '/api/v1/status/prefixes': { wans: [] },
  });
}

const writer = ['configuration.read', 'configuration.write', 'status.read'];
const api = new ApiClient('csrf');
const system = { error: '', loading: true, reload: vi.fn(), refresh: vi.fn() };
const lost = vi.fn();
const screenFor = (changes: ChangeState, capabilities: string[], who = session(capabilities)) => <MemoryRouter><DashboardScreen api={api} session={who} system={system} notifications={system} changes={changes} onSessionLost={lost} /></MemoryRouter>;
function mount(changes: ChangeState, capabilities = writer) {
  return render(screenFor(changes, capabilities));
}

const card = () => screen.findByRole('region', { name: 'Getting started' });
// The page has read the settings the card is built from once the interfaces widget shows the LAN zone they hold.
async function noCard() {
  expect(await within(await screen.findByRole('region', { name: 'Interfaces' })).findByText('LAN')).toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Getting started' })).not.toBeInTheDocument();
}

it('shows a fresh box what it still needs, each item from its settings and linked to its screen', async () => {
  routes(fresh);
  mount(confirmed);
  const region = await card();
  expect(within(region).queryByText('Confirm the network settings')).not.toBeInTheDocument();
  expect(within(region).getByText('Add an internet uplink').parentElement).toHaveTextContent('Not yet');
  expect(within(region).getByRole('link', { name: 'Add an internet uplink: Interfaces' })).toHaveAttribute('href', '/network/interfaces');
  expect(within(region).getByText(/Off by default, so it does not clash/)).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'DHCP server (optional): DHCP' })).toHaveAttribute('href', '/network/dhcp');
  expect(within(region).getByText('Enabled for lan.')).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'DNS resolver: DNS' })).toHaveAttribute('href', '/network/dns');
  // The disabled rule is not counted.
  expect(within(region).getByText('2 allow rules are on. Automatic outbound NAT is on.')).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'Firewall and NAT: Rules' })).toHaveAttribute('href', '/firewall/rules');
  expect(within(region).getByRole('link', { name: 'Firewall and NAT: NAT' })).toHaveAttribute('href', '/firewall/nat');
});

it('asks to confirm the settings while an apply awaits confirmation, and marks the uplink saved', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(awaiting, [...writer, 'configuration.confirm']);
  const region = await card();
  expect(within(region).getByText('Confirm the network settings').parentElement).toHaveTextContent('Waiting');
  expect(within(region).getByText(/press Confirm in the notice above/)).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'Confirm the network settings: Review and apply' })).toHaveAttribute('href', '/changes');
  expect(within(region).getByText('Add an internet uplink').parentElement).toHaveTextContent('Saved');
  expect(within(region).getByText('Set up on wan.')).toBeInTheDocument();
});

it('does not tell an account that may not confirm to press Confirm', async () => {
  routes(fresh);
  mount(awaiting);
  const region = await card();
  expect(within(region).getByText(/Ask someone who may confirm them/)).toBeInTheDocument();
  expect(within(region).queryByText(/press Confirm/)).not.toBeInTheDocument();
});

it('stays gone on a set-up box whose uplink is disabled for a while', async () => {
  routes({ ...fresh, links: [fresh.links[0], { ...fresh.links[1], enabled: false }], segments: [lan, wan] });
  mount(confirmed);
  await noCard();
});

it.each([['an IPv4', wan], ['an IPv6-only', wan6]])('is gone once %s uplink is saved and confirmed', async (_, uplink) => {
  routes({ ...fresh, segments: [lan, uplink] });
  mount(confirmed);
  await noCard();
});

it('asks to apply a saved uplink, and marks it saved', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(unapplied, [...writer, 'configuration.apply']);
  const region = await card();
  expect(within(region).getByText('Add an internet uplink').parentElement).toHaveTextContent('Saved');
  expect(within(region).getByText('Apply the saved changes').parentElement).toHaveTextContent('Waiting');
  expect(within(region).getByText(/Review and apply them/)).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'Apply the saved changes: Review and apply' })).toHaveAttribute('href', '/changes');
});

it('does not tell an account that may not apply to apply', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(unapplied);
  const region = await card();
  expect(within(region).getByText(/Ask someone who may apply them/)).toBeInTheDocument();
  expect(within(region).queryByText(/Review and apply them/)).not.toBeInTheDocument();
});

it('marks a saved uplink not applied after its apply was rolled back', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(rolledBack);
  const region = await card();
  expect(within(region).getByText('Add an internet uplink').parentElement).toHaveTextContent('Not applied');
  expect(within(region).queryByText('Apply the saved changes')).not.toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'Add an internet uplink: Review and apply' })).toHaveAttribute('href', '/changes');
});

it('is not shown to an account that can neither change nor confirm the settings', async () => {
  routes(fresh);
  mount(confirmed, ['configuration.read', 'status.read']);
  await noCard();
});

it('shows without the widgets an account may not see, leaving out the interfaces page it cannot open', async () => {
  routes(fresh);
  mount(confirmed, ['configuration.read', 'configuration.write']);
  const region = await card();
  expect(screen.getByRole('status')).toHaveTextContent('none of the dashboard');
  expect(within(region).getByText('Add an internet uplink')).toBeInTheDocument();
  expect(within(region).queryByRole('link', { name: 'Add an internet uplink: Interfaces' })).not.toBeInTheDocument();
  // Without the edit button, focus goes to the page's title when the dismissed card goes.
  await userEvent.click(within(region).getByRole('button', { name: 'Dismiss getting started' }));
  expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
});

it('shows to an account that may only apply, and asks it to apply', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(unapplied, ['configuration.read', 'configuration.apply', 'status.read']);
  expect(within(await card()).getByText(/Review and apply them/)).toBeInTheDocument();
});

it('reads the settings again when the head moves while the first read is still out', async () => {
  let value: object = fresh;
  const held: Array<() => void> = [];
  fetchRoutes({
    '/api/v1/session/preferences': {},
    // The first read is held until the head has moved, then answers with what it read: the old settings.
    '/api/v1/config': () => {
      const body = { state: 'saved', savedVersion: '3', value };
      return held.length === 0 ? new Promise<Response>((resolve) => { held.push(() => resolve(jsonResponse(200, body))); }) : jsonResponse(200, body);
    },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '3', realizable: true, resolved: [{ link: 'lnk_lan', interface: 'ens18' }], findings: [] },
    '/api/v1/status/links': { items: [{ ifIndex: 2, name: 'ens18', linkType: 'ether', mtu: 1500, operState: 'UP', flags: [], addresses: [] }] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  const who = session(writer);
  const { rerender } = render(screenFor(confirmed, writer, who));
  await waitFor(() => expect(held).toHaveLength(1));
  value = { ...fresh, segments: [lan, wan] };
  rerender(screenFor({ ...confirmed, head: '4' }, writer, who));
  await act(async () => { held[0](); await Promise.resolve(); });
  // The newer read, with the uplink, wins: the card never settles on the old settings.
  expect(await within(await screen.findByRole('region', { name: 'Interfaces' })).findByText('LAN')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('region', { name: 'Getting started' })).not.toBeInTheDocument());
});

it('reads the settings again when a save moves the saved head', async () => {
  let value: object = fresh;
  fetchRoutes({
    '/api/v1/session/preferences': {},
    '/api/v1/config': () => jsonResponse(200, { state: 'saved', savedVersion: '3', value }),
    '/api/v1/preview/network': { state: 'preview', savedVersion: '3', realizable: true, resolved: [{ link: 'lnk_lan', interface: 'ens18' }], findings: [] },
    '/api/v1/status/links': { items: [{ ifIndex: 2, name: 'ens18', linkType: 'ether', mtu: 1500, operState: 'UP', flags: [], addresses: [] }] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  const who = session(writer);
  const { rerender } = render(screenFor(confirmed, writer, who));
  await card();
  // Another browser saved an uplink, and it was applied and confirmed.
  value = { ...fresh, segments: [lan, wan] };
  rerender(screenFor({ ...confirmed, head: '4' }, writer, who));
  await waitFor(() => expect(screen.queryByRole('region', { name: 'Getting started' })).not.toBeInTheDocument());
});

it('says how the resolver answers when it serves no network segment', async () => {
  routes({ ...fresh, dns: { mode: 'recursive', segments: [], virtualAddresses: ['v1'] }, virtualAddresses: [{ id: 'v1', name: 'resolver', address: '10.0.0.53' }] });
  mount(confirmed);
  const region = await card();
  // The saved settings say that it is enabled, not that it runs.
  expect(badgeColor(within(region).getByText('Enabled'))).toBe('blue');
  expect(within(region).getByText('Enabled for the virtual addresses resolver.')).toBeInTheDocument();
});

it('reads settings that are missing or point nowhere as off, but a resolver as enabled', async () => {
  routes({ links: [], segments: [lan], zones: [], dhcp: [{ id: 'd1', name: 'gone', segment: 's_gone', ranges: [] }], dns: { mode: 'recursive', segments: ['s_gone'] }, rules: [rule('Off', false)], nat: { outbound: { mode: 'none' } } });
  // A resolver that points nowhere is still on.
  mount(confirmed);
  const region = await card();
  expect(within(region).getByText('DHCP server (optional)').parentElement).toHaveTextContent('Off');
  expect(within(region).getByText('Enabled, but for no network yet.')).toBeInTheDocument();
  expect(within(region).getByText('No allow rule is on. Outbound NAT is off.')).toBeInTheDocument();
});

it('says the resolver is off when it is not set up', async () => {
  routes({ ...fresh, dns: undefined });
  mount(confirmed);
  const region = await card();
  expect(within(region).getByText('DNS resolver').parentElement).toHaveTextContent('Off');
  expect(within(region).getByText('Off on every network.')).toBeInTheDocument();
});

it('names where DHCP serves, DHCPv6 included, and counts a single allow rule in the singular', async () => {
  routes({ ...fresh, segments: [lan, { ...lan, id: 's_guest', name: 'guest' }], dhcp: [{ id: 'd1', name: 'lan', segment: 's_lan', ranges: [] }], dhcp6: [{ id: 'd2', name: 'guest', segment: 's_guest' }], rules: [rule('Only', true)], nat: undefined });
  mount(confirmed);
  const region = await card();
  expect(within(region).getByText('Enabled for lan, guest.')).toBeInTheDocument();
  expect(within(region).getByText('1 allow rule is on. Outbound NAT is off.')).toBeInTheDocument();
});

it('stays dismissed, saving the dismissal with the preferences it does not know', async () => {
  const fetchMock = routes(fresh, { other: 'kept' });
  mount(confirmed);
  await userEvent.click(within(await card()).getByRole('button', { name: 'Dismiss getting started' }));
  expect(screen.queryByRole('region', { name: 'Getting started' })).not.toBeInTheDocument();
  // The button that was pressed is gone; focus goes to the edit button, not to the top of the page.
  expect(screen.getByRole('button', { name: 'Edit layout' })).toHaveFocus();
  await waitFor(() => expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([, init]) => JSON.parse(String(init?.body)) as unknown)).toEqual([{ other: 'kept', gettingStartedDismissed: true }]));
});

it('does not show once dismissed', async () => {
  routes(fresh, { gettingStartedDismissed: true });
  mount(confirmed);
  await noCard();
});

it('keeps a dismissal whose save a later layout save overtook', async () => {
  const held: Array<(response: Response) => void> = [];
  const fetchMock = fetchRoutes({
    '/api/v1/session/preferences': {},
    'PUT /api/v1/session/preferences': () => new Promise<Response>((resolve) => { held.push(resolve); }),
    '/api/v1/config': { state: 'saved', savedVersion: '3', value: fresh },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '3', realizable: true, resolved: [], findings: [] },
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  mount(confirmed);
  const region = await card();
  await userEvent.click(screen.getByRole('button', { name: 'Edit layout' }));
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  await userEvent.click(within(region).getByRole('button', { name: 'Dismiss getting started' }));
  await userEvent.click(screen.getByRole('button', { name: 'Hide Resources' }));
  const saves = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([, init]) => JSON.parse(String(init?.body)) as Record<string, unknown>);
  expect(saves()).toHaveLength(1);
  expect(saves()[0]).not.toHaveProperty('gettingStartedDismissed');
  await act(async () => { held[0](jsonResponse(200, saves()[0])); await Promise.resolve(); });
  // The dismissal's save was overtaken and never sent; the one that was carries it with the layout.
  await waitFor(() => expect(saves()).toHaveLength(2));
  expect(saves()[1]).toMatchObject({ gettingStartedDismissed: true, dashboard: { hidden: ['interfaces', 'resources'] } });
});

it('leaves alone what another tab saved since, also after a save of its own', async () => {
  let stored: Record<string, unknown> = {};
  const fetchMock = fetchRoutes({
    '/api/v1/session/preferences': () => jsonResponse(200, stored),
    'PUT /api/v1/session/preferences': (init) => { stored = JSON.parse(String(init?.body)) as Record<string, unknown>; return jsonResponse(200, stored); },
    '/api/v1/config': { state: 'saved', savedVersion: '3', value: fresh },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '3', realizable: true, resolved: [], findings: [] },
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  mount(confirmed);
  const region = await card();
  await userEvent.click(screen.getByRole('button', { name: 'Edit layout' }));
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  const saves = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT');
  await waitFor(() => expect(saves()).toHaveLength(1));

  const other = { language: 'pt', dashboard: { hidden: ['firewall'] } };
  stored = other;
  await userEvent.click(within(region).getByRole('button', { name: 'Dismiss getting started' }));
  await waitFor(() => expect(saves()).toHaveLength(2));
  expect(stored).toEqual({ ...other, gettingStartedDismissed: true });
});
