import { cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { differences, referenceNames } from '../changes';
import { render, screen, within } from '../test/render';
import { ChangedObject } from './ChangedObject';

type Declaration = Record<string, unknown>;
function show(live: Declaration, head: Declaration, ...changes: Array<[string, string]>) {
  const names = referenceNames(live, head);
  render(<>{differences(live, head, changes.map(([collection, id]) => ({ collection, id }))).map((item) => <ChangedObject key={item.id} item={item} names={names} />)}</>);
}
const cells = (row: HTMLElement) => within(row).getAllByRole('cell').map((cell) => cell.textContent);
const rows = (object: string) => within(screen.getByRole('group', { name: object })).getAllByRole('row').slice(1).map(cells);

it('shows a new and a deleted object as one line, with its JSON behind Details', async () => {
  show({ rules: [{ id: 'rul_1', name: 'Old', to: { zones: ['zon_a'] } }], zones: [{ id: 'zon_a', name: 'Guest' }] }, { rules: [{ id: 'rul_2', name: 'Web' }], zones: [] }, ['rules', 'rul_1'], ['rules', 'rul_2']);
  const added = screen.getByRole('group', { name: 'Rule Web, new' });
  expect(added).toHaveTextContent(/^NewWebRuleDetails$/);
  await userEvent.click(within(added).getByRole('button', { name: 'Details of Rule Web' }));
  expect(added).toHaveTextContent('"name": "Web"');
  const deleted = screen.getByRole('group', { name: 'Rule Old, deleted' });
  expect(deleted).toHaveTextContent(/^DeletedOldRuleDetails$/);
  const details = within(deleted).getByRole('button', { name: 'Details of Rule Old' });
  expect(details).toHaveAttribute('aria-expanded', 'false');
  await userEvent.click(details);
  expect(details).toHaveAttribute('aria-expanded', 'true');
  // The zone is deleted too, and keeps its name here.
  expect(deleted).toHaveTextContent('"zones": [ "Guest" ]');
});

it('shows each value that changed, now and after', async () => {
  const live = { zones: [{ id: 'zon_a', name: 'LAN' }, { id: 'zon_b', name: 'Guest' }], rules: [{ id: 'rul_1', name: 'Web', enabled: true, log: false, ports: ['443'], comment: '', to: { zones: ['zon_b'], addresses: ['any'] } }] };
  const head = { zones: [{ id: 'zon_a', name: 'LAN' }], rules: [{ id: 'rul_1', name: 'Web', enabled: false, log: 0, ports: ['80', '443'], to: { zones: ['zon_a'], addresses: ['any'] }, limits: [{ rate: 5 }] }] };
  show(live, head, ['rules', 'rul_1']);
  expect(rows('Rule Web, changed')).toEqual([
    ['enabled', 'on', 'off'],
    ['log', 'off', '0'],
    ['ports', '443', '80, 443'],
    ['comment', 'Empty', 'Not set'],
    // Only the part of "to" that changed. The zone that is gone keeps its name.
    ['to › zones', 'Guest', 'LAN'],
    ['limits', 'Not set', '[{"rate":5}]'],
  ]);
  expect(screen.getAllByRole('columnheader').map((heading) => heading.textContent)).toEqual(['Field', 'Now', 'After']);
  await userEvent.click(screen.getByRole('button', { name: 'Details of Rule Web' }));
  expect(screen.getByRole('group', { name: 'Rule Web, changed' })).toHaveTextContent(/Now\{ "id": "rul_1".*"enabled": true.*After\{ "id": "rul_1".*"enabled": false/);
});

it('shows two values as JSON that would read the same', () => {
  show({ dns: { port: '53', names: ['a, b'] } }, { dns: { port: 53, names: ['a', 'b'] } }, ['dns', 'dns']);
  expect(rows('DNS, changed')).toEqual([['port', '"53"', '53'], ['names', '["a, b"]', '["a","b"]']]);
  // An alias may have an address as its name.
  const rule = (address: string) => ({ aliases: { addresses: [{ id: 'adr_a', name: '192.0.2.10' }] }, rules: [{ id: 'rul_1', name: 'Web', to: { addresses: [address] } }] });
  show(rule('adr_a'), rule('192.0.2.10'), ['rules', 'rul_1']);
  expect(rows('Rule Web, changed')).toEqual([['to › addresses', '["adr_a"]', '["192.0.2.10"]']]);
});

it('shows a new order as numbered names', () => {
  const [a, b] = [{ id: 'rul_a', name: 'First' }, { id: 'rul_b', name: 'Second' }];
  show({ rules: [a, b] }, { rules: [b, a] }, ['rules', 'rules']);
  const order = within(screen.getByRole('group', { name: 'Order of the rules, changed' }));
  expect(order.getAllByRole('list').map((list) => list.tagName)).toEqual(['OL', 'OL']);
  expect(order.getAllByRole('list').map((list) => within(list).getAllByRole('listitem').map((item) => item.textContent))).toEqual([['First', 'Second'], ['Second', 'First']]);
});

it('says of a secret only that it changed', () => {
  const secret = (version: string, isSet = true) => ({ secret: 'sec_1', isSet, version, updatedAt: `2026-12-0${version}T00:00:00Z` });
  show(
    { notifications: { channels: [{ id: 'chn_1', name: 'Mail', email: { password: secret('1'), host: 'a' }, ntfy: {}, telegram: { token: secret('1') }, webhook: {} }] } },
    { notifications: { channels: [{ id: 'chn_1', name: 'Mail', email: { password: secret('2'), host: 'b' }, ntfy: { token: secret('1') }, telegram: {}, webhook: { url: secret('0', false) } }] } },
    ['notifications.channels', 'chn_1'],
  );
  expect(rows('Notification channel Mail, changed')).toEqual([['email › password', 'Changed'], ['email › host', 'a', 'b'], ['ntfy › token', 'Set'], ['telegram › token', 'Removed'],
    // A backup restored without its secrets.
    ['webhook › url', 'Not set']]);
});

it('names an entry of a list whose secret changed, came or went', () => {
  const secret = (version: string) => ({ secret: 'sec_1', isSet: true, version });
  const peer = (id: string, name: string, more = {}) => ({ id, name, allowedIps: ['10.0.0.2/32'], ...more });
  const tunnel = (...peers: unknown[]) => ({ vpn: { wireguard: [{ id: 'wg_1', name: 'Road', zone: 'zon_a', peers }] }, zones: [{ id: 'zon_a', name: 'LAN' }] });
  show(
    tunnel(peer('wgp_1', 'Phone', { presharedKeyRef: secret('1') }), peer('wgp_2', 'Old')),
    tunnel(peer('wgp_1', 'Phone', { presharedKeyRef: secret('2') }), peer('wgp_3', 'Laptop', { presharedKeyRef: secret('1') })),
    ['vpn.wireguard', 'wg_1'],
  );
  expect(rows('WireGuard interface Road, changed')).toEqual([
    ['peers › Phone › presharedKeyRef', 'Changed'],
    ['peers › Old › name', 'Old', 'Not set'], ['peers › Old › allowedIps', '10.0.0.2/32', 'Not set'],
    ['peers › Laptop › name', 'Not set', 'Laptop'], ['peers › Laptop › allowedIps', 'Not set', '10.0.0.2/32'], ['peers › Laptop › presharedKeyRef', 'Set'],
  ]);
});

it('says what the first entry of a list has, and the last one had', () => {
  const secret = { secret: 'sec_1', isSet: true, version: '1' };
  const tunnel = (peers?: unknown) => ({ vpn: { wireguard: [{ id: 'wg_1', name: 'Road', ...(peers ? { peers } : {}) }] } });
  // The engine leaves out an empty list.
  const one = tunnel([{ id: 'wgp_1', name: 'Phone', presharedKeyRef: secret }]);
  show(tunnel(), one, ['vpn.wireguard', 'wg_1']);
  expect(rows('WireGuard interface Road, changed')).toEqual([['peers › Phone › name', 'Not set', 'Phone'], ['peers › Phone › presharedKeyRef', 'Set']]);
  cleanup();
  show(one, tunnel(), ['vpn.wireguard', 'wg_1']);
  expect(rows('WireGuard interface Road, changed')).toEqual([['peers › Phone › name', 'Phone', 'Not set'], ['peers › Phone › presharedKeyRef', 'Removed']]);
});

it('shows an entry that took the place of another of its name', () => {
  const error = vi.spyOn(console, 'error');
  const tunnel = (id: string, publicKey: string) => ({ vpn: { wireguard: [{ id: 'wg_1', name: 'Road', peers: [{ id, name: 'Phone', publicKey }] }] } });
  show(tunnel('wgp_1', 'old'), tunnel('wgp_2', 'new'), ['vpn.wireguard', 'wg_1']);
  expect(rows('WireGuard interface Road, changed')).toEqual([
    ['peers › Phone › name', 'Phone', 'Not set'], ['peers › Phone › publicKey', 'old', 'Not set'],
    ['peers › Phone › name', 'Not set', 'Phone'], ['peers › Phone › publicKey', 'Not set', 'new'],
  ]);
  expect(error).not.toHaveBeenCalled();
});

it('says of a list whose entries only moved what it was and is', () => {
  const peers = (...ids: string[]) => ({ vpn: { wireguard: [{ id: 'wg_1', name: 'Road', peers: ids.map((id) => ({ id })) }] } });
  show(peers('a', 'b'), peers('b', 'a'), ['vpn.wireguard', 'wg_1']);
  expect(rows('WireGuard interface Road, changed')).toEqual([['peers', 'a, b', 'b, a']]);
  cleanup();
  const acl = (...rules: Array<[string, string]>) => ({ upnp: { acl: rules.map(([address, action]) => ({ address, action })) } });
  show(acl(['192.0.2.1/32', 'allow'], ['192.0.2.2/32', 'allow']), acl(['192.0.2.2/32', 'deny'], ['192.0.2.1/32', 'allow']), ['upnp', 'upnp']);
  expect(rows('UPnP & NAT-PMP, changed')).toEqual([['acl', '192.0.2.1/32, 192.0.2.2/32', '192.0.2.2/32, 192.0.2.1/32'], ['acl › 192.0.2.2/32 › action', 'allow', 'deny']]);
});

it('shows the values of settings that are saved for the first time', () => {
  show({}, { system: { history: { keepSavedVersions: 5 } } }, ['system', 'system']);
  expect(rows('System settings, new')).toEqual([['history › keepSavedVersions', 'Not set', '5']]);
});

it('says nothing of the order of one entry, and shows that of the first two', () => {
  const nat = (...ids: string[]) => ({ nat: ids.length ? { portForwards: ids.map((id) => ({ id, name: id.toUpperCase() })) } : {} });
  const order: [string, string] = ['nat.portForwards', 'nat.portForwards'];
  show(nat(), nat('a'), order);
  show(nat('a'), nat(), order);
  expect(screen.queryByRole('group')).not.toBeInTheDocument();
  show(nat(), nat('a', 'b'), order);
  expect(within(screen.getByRole('group', { name: 'Order of the port forwards, changed' })).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['A', 'B']);
  expect(rows('Order of the port forwards, changed')).toEqual([['Empty', 'AB']]);
});

it('tells pfBlockerNG lists of one name apart by their family', () => {
  const lists = (enabled: boolean) => ({ pfblockerng: { ipLists: ['ipv4', 'ipv6'].map((family) => ({ id: `ipl_${family}`, name: 'Threats', family, enabled })) } });
  show(lists(true), lists(false), ['pfblockerng.ipLists', 'ipl_ipv4'], ['pfblockerng.ipLists', 'ipl_ipv6']);
  expect(screen.getAllByRole('group').map((group) => group.getAttribute('aria-label'))).toEqual(['pfBlockerNG IPv4 list Threats, changed', 'pfBlockerNG IPv6 list Threats, changed']);
});

it('names what every kind of object refers to, now and after', () => {
  const named = (id: string) => ({ id, name: `Name of ${id}` });
  const base = { segments: [named('seg_a'), named('seg_b')], virtualAddresses: [named('vip_a')], pki: { certificates: [named('crt_a')], cas: [named('ca_a')], tlsCryptKeys: [named('tck_a')] }, vpn: { wireguard: [named('wg_a')], openvpn: [], ipsec: [] } };
  show(
    { ...base, dns: { segments: ['seg_a'] }, routes: [{ id: 'rte_1', name: 'R', target: { kind: 'segment', id: 'seg_a' } }], dhcp: [{ id: 'dhp_1', name: 'D', segment: 'seg_a' }], management: {} },
    { ...base, dns: { segments: ['seg_a', 'seg_b'], virtualAddresses: ['vip_a'] }, routes: [{ id: 'rte_1', name: 'R', target: { kind: 'wireguard', id: 'wg_a' } }], dhcp: [{ id: 'dhp_1', name: 'D', segment: 'seg_b' }], management: { certificate: 'crt_a' } },
    ['dns', 'dns'], ['routes', 'rte_1'], ['dhcp', 'dhp_1'], ['management', 'management'],
  );
  expect(rows('DNS, changed')).toEqual([['segments', 'Name of seg_a', 'Name of seg_a, Name of seg_b'], ['virtualAddresses', 'Not set', 'Name of vip_a']]);
  expect(rows('Static route R, changed')).toEqual([['target › kind', 'segment', 'wireguard'], ['target › id', 'Name of seg_a', 'Name of wg_a']]);
  expect(rows('Management access, changed')).toEqual([['certificate', 'Not set', 'Name of crt_a']]);
  expect(rows('DHCPv4 server D, changed')).toEqual([['segment', 'Name of seg_a', 'Name of seg_b']]);
});

it('goes into the lists whose entries have no name', () => {
  const server = (more: object) => ({ dhcp: [{ id: 'dhp_1', name: 'LAN', ...more }], dns: { upstreams: [{ address: '9.9.9.9', protocol: 'udp' }] } });
  show(
    server({ ranges: [{ first: '192.0.2.10', last: '192.0.2.19' }], options: [{ code: 42, type: 'ip', data: '192.0.2.1' }], staticLeases: [{ mac: '02:00:00:00:00:01', address: '192.0.2.5' }] }),
    { ...server({ ranges: [{ first: '192.0.2.10', last: '192.0.2.29' }], options: [{ code: 42, type: 'ip', data: '192.0.2.2' }], staticLeases: [{ mac: '02:00:00:00:00:01', address: '192.0.2.6' }] }), dns: { upstreams: [{ address: '9.9.9.9', protocol: 'tls' }] } },
    ['dhcp', 'dhp_1'], ['dns', 'dns'],
  );
  expect(rows('DHCPv4 server LAN, changed')).toEqual([
    ['ranges › 192.0.2.10 › last', '192.0.2.19', '192.0.2.29'],
    ['options › 42 › data', '192.0.2.1', '192.0.2.2'],
    ['staticLeases › 02:00:00:00:00:01 › address', '192.0.2.5', '192.0.2.6'],
  ]);
  expect(rows('DNS, changed')).toEqual([['upstreams › 9.9.9.9 › protocol', 'udp', 'tls']]);
});

it('names a feed of a pfBlockerNG list where its entry changed', () => {
  const list = (enabled: boolean) => ({ pfblockerng: { ipFeeds: [{ id: 'fee_1', name: 'Drop', family: 'ipv4' }], ipLists: [{ id: 'ipl_1', name: 'Threats', family: 'ipv4', entries: [{ kind: 'feed', ref: 'fee_1', enabled }] }] } });
  show(list(true), list(false), ['pfblockerng.ipLists', 'ipl_1']);
  expect(rows('pfBlockerNG IPv4 list Threats, changed')).toEqual([['entries › Drop (pfBlockerNG IPv4 feed) › enabled', 'on', 'off']]);
});

it('names the country of a pfBlockerNG list where its entry changed', () => {
  const list = (enabled: boolean) => ({ pfblockerng: { ipLists: [{ id: 'ipl_1', name: 'Threats', family: 'ipv4', entries: [{ kind: 'country', ref: 'DE', enabled }] }] } });
  show(list(true), list(false), ['pfblockerng.ipLists', 'ipl_1']);
  expect(rows('pfBlockerNG IPv4 list Threats, changed')).toEqual([['entries › Germany › enabled', 'on', 'off']]);
});

it('names the entries of a pfBlockerNG list that moved', () => {
  const [feed, country] = [{ kind: 'feed', ref: 'fee_1' }, { kind: 'country', ref: 'DE' }];
  const list = (...entries: object[]) => ({ pfblockerng: { ipFeeds: [{ id: 'fee_1', name: 'Drop', family: 'ipv4' }], ipLists: [{ id: 'ipl_1', name: 'Threats', family: 'ipv4', entries }] } });
  show(list(feed, country), list(country, feed), ['pfblockerng.ipLists', 'ipl_1']);
  expect(rows('pfBlockerNG IPv4 list Threats, changed')).toEqual([['entries', 'Drop (pfBlockerNG IPv4 feed), Germany', 'Germany, Drop (pfBlockerNG IPv4 feed)']]);
});

it('shows a certificate that was revoked by its serial', () => {
  const ca = (...serials: string[]) => ({ pki: { cas: [{ id: 'ca_1', name: 'Home', crl: { nextUpdate: `2027-01-0${serials.length}`, revoked: serials.map((serial) => ({ serial, revokedAt: '2026-12-31T10:00:00Z' })) } }] } });
  show(ca('0a'), ca('0a', '0b'), ['pki.cas', 'ca_1']);
  expect(within(screen.getByRole('group')).getAllByRole('row').slice(1).map(cells)).toEqual([['crl › nextUpdate', '2027-01-01', '2027-01-02'], ['crl › revoked › 0b › serial', 'Not set', '0b'], ['crl › revoked › 0b › revokedAt', 'Not set', '2026-12-31T10:00:00Z']]);
});

it('shows where a new entry stands in a list whose order counts', () => {
  const [allow, deny] = [{ action: 'allow', address: '192.0.2.0/24' }, { action: 'deny', address: '192.0.2.50/32' }];
  show({ upnp: { acl: [allow] } }, { upnp: { acl: [deny, allow] } }, ['upnp', 'upnp']);
  expect(rows('UPnP & NAT-PMP, changed')).toEqual([['acl', '192.0.2.0/24', '192.0.2.50/32, 192.0.2.0/24'], ['acl › 192.0.2.50/32 › action', 'Not set', 'deny'], ['acl › 192.0.2.50/32 › address', 'Not set', '192.0.2.50/32']]);
  const servers = (...all: string[]) => ({ dns: { upstreams: all.map((address) => ({ address })) } });
  show(servers('9.9.9.9', '8.8.8.8'), servers('1.1.1.1', '8.8.8.8'), ['dns', 'dns']);
  expect(rows('DNS, changed')[0]).toEqual(['upstreams', '9.9.9.9, 8.8.8.8', '1.1.1.1, 8.8.8.8']);
  const addon = (...names: string[]) => ({ addons: [{ id: 'org.example.app', settings: { rules: names.map((name) => ({ name })) } }] });
  show(addon('site'), addon('api', 'site'), ['addons', 'org.example.app']);
  expect(rows('Add-on org.example.app, changed')).toEqual([['settings › rules', 'site', 'api, site'], ['settings › rules › api › name', 'Not set', 'api']]);
});

it('lists an entry that has only its ID beside another change', () => {
  const addon = (rows: unknown[]) => ({ addons: [{ id: 'org.example.app', settings: { rows, certificate: 'crt_a' } }], pki: { certificates: [{ id: 'crt_a', name: 'Home' }, { id: 'crt_b', name: 'Office' }] } });
  const after = addon([{ id: 'a', x: 2 }, { id: 'b' }]);
  after.addons[0]!.settings.certificate = 'crt_b';
  show(addon([{ id: 'a', x: 1 }]), after, ['addons', 'org.example.app']);
  expect(rows('Add-on org.example.app, changed')).toEqual([['settings › rows', 'a', 'a, b'], ['settings › rows › a › x', '1', '2'], ['settings › rows › b › id', 'Not set', 'b'],
    // Only an add-on's manifest says which of its settings refer to something.
    ['settings › certificate', 'Home', 'Office']]);
});

it('adds an ID to a name only when two of one kind have it', () => {
  const zone = (id: string) => ({ zones: [{ id: 'zon_a', name: 'VPN' }, { id: 'zon_b', name: 'LAN' }], vpn: { wireguard: [{ id: 'wg_a', name: 'VPN' }] }, segments: [{ id: 'seg_1', name: 'Office', zone: id }] });
  show(zone('zon_b'), zone('zon_a'), ['segments', 'seg_1']);
  expect(rows('Segment Office, changed')).toEqual([['zone', 'LAN', 'VPN']]);
});

it('names a collection it does not know by its path', () => {
  show({ later: { things: [] } }, { later: { things: [{ id: 'x', name: 'X' }] } }, ['later.things', 'x']);
  expect(screen.getByRole('group', { name: 'later.things X, new' })).toBeInTheDocument();
});

it('shows the times of a Schedule as a person says them, and the Schedule of a rule by its name', () => {
  const night = (start: string) => ({ id: 'sch_1', name: 'Night', ranges: [{ weekdays: [1, 2, 3], start, end: '06:00' }] });
  show({ schedules: [night('22:00')], rules: [{ id: 'rul_1', name: 'Web' }] }, { schedules: [night('21:00')], rules: [{ id: 'rul_1', name: 'Web', schedule: 'sch_1' }] }, ['schedules', 'sch_1'], ['rules', 'rul_1']);
  expect(screen.getByRole('group', { name: /Schedule Night/ })).toHaveTextContent('Mon–Wed 22:00–06:00 the next day');
  expect(screen.getByRole('group', { name: /Schedule Night/ })).toHaveTextContent('Mon–Wed 21:00–06:00 the next day');
  expect(screen.getByRole('group', { name: /Rule Web/ })).toHaveTextContent('Night');
});

it('keeps the times of a Schedule apart, and shows other settings with weekdays as they are stored', () => {
  const day = (ranges: unknown[]) => ({ id: 'sch_1', name: 'Day', ranges });
  const morning = { weekdays: [1, 3], start: '08:00', end: '09:00' };
  show({ schedules: [day([morning])], addons: [{ id: 'org.example.app', settings: { rows: [] } }] }, { schedules: [day([morning, { weekdays: [6], start: '10:00', end: '11:00' }])], addons: [{ id: 'org.example.app', settings: { rows: [{ weekdays: 'all' }] } }] }, ['schedules', 'sch_1'], ['addons', 'org.example.app']);
  expect(screen.getByRole('group', { name: /Schedule Day/ })).toHaveTextContent('Mon, Wed 08:00–09:00; Sat 10:00–11:00');
  expect(screen.getByRole('group', { name: /Add-on org.example.app/ })).toHaveTextContent('[{"weekdays":"all"}]');
});

it('shows times of an add-on whose weekdays are words as they are stored', () => {
  const app = (start: string) => ({ addons: [{ id: 'org.example.app', settings: { rows: [{ tag: 'a', weekdays: ['Mon'], start, end: '09:00' }] } }] });
  show(app('07:00'), app('08:00'), ['addons', 'org.example.app']);
  expect(screen.getByRole('group', { name: /Add-on org.example.app/ })).toHaveTextContent('"weekdays":["Mon"],"start":"08:00"');
});
