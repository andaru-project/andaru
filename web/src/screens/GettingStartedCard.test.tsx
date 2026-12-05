import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { ChangeState } from '../changes';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { apply, pointers, session } from '../test/fixtures';
import { render, screen, waitFor, within } from '../test/render';
import { DashboardScreen } from './DashboardScreen';

const confirmed: ChangeState = { applies: { pointers: { ...pointers, live: '1', confirmed: '1' }, unapplied: false, items: [apply({ id: '1' })] }, head: '3' };
const awaiting: ChangeState = { applies: { pointers: { ...pointers, live: '2', pending: '2' }, unapplied: false, items: [apply({ id: '2', state: 'awaiting_confirmation', deadline: '2026-11-21T10:02:00Z' })] }, head: '3' };

const lan = { id: 's_lan', name: 'lan', link: 'lnk_lan', zone: 'z_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } };
const wan = { id: 's_wan', name: 'wan', link: 'lnk_wan', zone: 'z_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } };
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

function mount(changes: ChangeState) {
  render(<MemoryRouter><DashboardScreen api={new ApiClient('csrf')} session={session(['configuration.read', 'status.read'])} system={{ error: '', loading: true, reload: vi.fn(), refresh: vi.fn() }} notifications={{ error: '', loading: true, reload: vi.fn(), refresh: vi.fn() }} changes={changes} onSessionLost={vi.fn()} /></MemoryRouter>);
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
  expect(within(region).getByText('Answering on lan.')).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'DNS resolver: DNS' })).toHaveAttribute('href', '/network/dns');
  // The disabled rule is not counted.
  expect(within(region).getByText('2 allow rules are active. Automatic outbound NAT is on.')).toBeInTheDocument();
  expect(within(region).getByRole('link', { name: 'Firewall and NAT: Rules' })).toHaveAttribute('href', '/firewall/rules');
  expect(within(region).getByRole('link', { name: 'Firewall and NAT: NAT' })).toHaveAttribute('href', '/firewall/nat');
});

it('asks to confirm the settings while an apply awaits confirmation, and marks a saved uplink done', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(awaiting);
  const region = await card();
  expect(within(region).getByText('Confirm the network settings').parentElement).toHaveTextContent('Waiting');
  expect(within(region).getByRole('link', { name: 'Confirm the network settings: Review changes' })).toHaveAttribute('href', '/changes');
  expect(within(region).getByText('Add an internet uplink').parentElement).toHaveTextContent('Done');
  expect(within(region).getByText('Connected through wan.')).toBeInTheDocument();
});

it('is gone once an uplink is saved and confirmed', async () => {
  routes({ ...fresh, segments: [lan, wan] });
  mount(confirmed);
  await noCard();
});

it('reads settings that are missing or point nowhere as off', async () => {
  routes({ links: [], segments: [lan], zones: [], dhcp: [{ id: 'd1', name: 'gone', segment: 's_gone', ranges: [] }], dns: { mode: 'recursive', segments: ['s_gone'] }, rules: [rule('Off', false)], nat: { outbound: { mode: 'none' } } });
  mount(confirmed);
  const region = await card();
  expect(within(region).getByText('DHCP server (optional)').parentElement).toHaveTextContent('Off');
  expect(within(region).getByText('Not answering on any network.')).toBeInTheDocument();
  expect(within(region).getByText('No allow rule is active. Outbound NAT is off.')).toBeInTheDocument();
});

it('names where DHCP serves, and counts a single allow rule in the singular', async () => {
  routes({ ...fresh, dhcp: [{ id: 'd1', name: 'lan', segment: 's_lan', ranges: [] }], rules: [rule('Only', true)], nat: undefined });
  mount(confirmed);
  const region = await card();
  expect(within(region).getByText('Serving addresses on lan.')).toBeInTheDocument();
  expect(within(region).getByText('1 allow rule is active. Outbound NAT is off.')).toBeInTheDocument();
});

it('stays dismissed, saving the dismissal with the preferences it does not know', async () => {
  const fetchMock = routes(fresh, { other: 'kept' });
  mount(confirmed);
  await userEvent.click(within(await card()).getByRole('button', { name: 'Dismiss getting started' }));
  expect(screen.queryByRole('region', { name: 'Getting started' })).not.toBeInTheDocument();
  await waitFor(() => expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([, init]) => JSON.parse(String(init?.body)) as unknown)).toEqual([{ other: 'kept', gettingStartedDismissed: true }]));
});

it('does not show once dismissed', async () => {
  routes(fresh, { gettingStartedDismissed: true });
  mount(confirmed);
  await noCard();
});
