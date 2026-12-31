import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen, within } from '../test/render';
import { InterfacesScreen } from './InterfacesScreen';

const lanPort = 'lnk_11111111-1111-4111-8111-111111111111';
const guestVlan = 'lnk_22222222-2222-4222-8222-222222222222';
const gone = 'lnk_33333333-3333-4333-8333-333333333333';
const live = (ifIndex: number, name: string, linkAddress: string, addresses: string[] = [], kind?: string) => ({
  ifIndex, name, linkType: 'ether', mtu: 1500, operState: 'UP', flags: ['UP'], linkAddress, permanentAddress: linkAddress, ...(kind ? { kind } : {}),
  addresses: addresses.map((address) => ({ family: 'ipv4', address, prefixLength: 24, scope: 'global' })),
});
const ethernet = (id: string, name: string, permanentMac: string) => ({ id, name, kind: 'ethernet', mtu: 1500, enabled: true, permanentMac });
const missingFinding = { severity: 'error', code: 'HARDWARE_MISSING', path: '/links/2/permanentMac', message: 'No interface with this permanent MAC is present.' };

function routes({ links, findings = [missingFinding], resolved = [{ link: lanPort, interface: 'enp1s0' }], config, extra = {} }: { links?: unknown[]; findings?: unknown[]; resolved?: unknown[]; config?: unknown; extra?: Parameters<typeof fetchRoutes>[0] } = {}) {
  return fetchRoutes({
    '/api/v1/status/links': { items: [
      live(2, 'enp1s0', '52:54:00:aa:bb:01', ['192.168.1.1']),
      live(3, 'enp2s0', '52:54:00:aa:bb:02'),
      live(4, 'vl65f551993282', '52:54:00:aa:bb:01', [], 'vlan'),
      live(5, 'docker0', '02:42:ac:11:00:01', [], 'bridge'),
    ] },
    '/api/v1/config': config ?? { state: 'saved', savedVersion: '7', unusedSecrets: [], value: {
      links: links ?? [
        ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
        { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 },
        ethernet(gone, 'Old port', '52:54:00:aa:bb:09'),
      ],
      segments: [
        { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } },
        { id: 'seg_guest', name: 'Guest', link: guestVlan, zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } },
      ],
      zones: [{ id: 'zon_lan', name: 'Trusted' }, { id: 'zon_guest', name: 'Guests' }],
      management: { segment: 'seg_lan' },
    } },
    '/api/v1/preview/network?savedVersion=7': { state: 'preview', savedVersion: '7', realizable: false, resolved, files: [], findings },
    // A panel without a segment reads the segments not bound on this node, which it may bind.
    '/api/v1/config/segments': { state: 'saved', savedVersion: '7', items: [] },
    ...extra,
  });
}

const admin = session(['status.read', 'configuration.read']);
const row = (text: string) => screen.getByText(text).closest('tr') as HTMLElement;

async function showInterfaces(who = admin) {
  render(<InterfacesScreen api={new ApiClient()} session={who} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await screen.findAllByText('enp1s0');
}

it('hands the served certificate fingerprint to the management panel', async () => {
  routes();
  render(<InterfacesScreen api={new ApiClient()} session={admin} webCertificateSha256="AB:CD" onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('AB:CD')).toBeInTheDocument();
});

it('joins live links with the saved links, segments and zones on them', async () => {
  routes();
  await showInterfaces();

  const lan = row('LAN port');
  expect(lan).toHaveTextContent('enp1s0');
  expect(within(lan).getAllByText(/zone Trusted/)).toHaveLength(1);
  expect(within(lan).getByText('Management')).toBeInTheDocument();
  // Each family's method with its live addresses; a family with neither is left out.
  expect(lan).toHaveTextContent('IPv4 · Static192.168.1.1/24');
  expect(lan).not.toHaveTextContent('IPv6');
  // A plain Ethernet port says nothing of its kind, and a segment named apart from its link says its name.
  expect(lan).not.toHaveTextContent('ethernet');
  expect(lan).toHaveTextContent('Segment LAN');

  const guest = row('Guest VLAN');
  expect(guest).toHaveTextContent('vl65f551993282');
  expect(guest).toHaveTextContent('Guests');
  expect(guest).toHaveTextContent('VLAN 20 on LAN port');
  expect(guest).toHaveTextContent('IPv4 · DHCP');
  expect(guest).toHaveTextContent('IPv6 · SLAAC');
  expect(within(guest).queryByText('Management')).not.toBeInTheDocument();
});

it('lists a saved link with no live device as missing and an unused live device as unused', async () => {
  routes();
  await showInterfaces();

  // A port the configuration does not name is listed apart from the configured interfaces.
  expect(screen.getByRole('heading', { name: 'Not in the configuration' })).toBeInTheDocument();
  expect(row('enp2s0').closest('table')).not.toBe(row('LAN port').closest('table'));
  const missing = row('Old port');
  expect(missing).toHaveTextContent('No device');
  expect(within(missing).getByText('Missing')).toBeInTheDocument();
  expect(missing).toHaveTextContent('No interface with this permanent MAC is present.');
  expect(missing).toHaveTextContent('52:54:00:aa:bb:09');
});

it('does not join a link the preview will not realize to the device with its name', async () => {
  routes({ findings: [missingFinding, { severity: 'error', code: 'NAME_COLLISION', path: '/links/1', message: 'The interface name vl65f551993282 derived for this link is already taken.' }] });
  await showInterfaces();

  expect(row('vl65f551993282').closest('table')).not.toBe(row('Guest VLAN').closest('table'));
  const guest = row('Guest VLAN');
  expect(within(guest).getByText('Not realized')).toBeInTheDocument();
  expect(guest).toHaveTextContent('already taken');
});

it('shows an Ethernet link the preview could not resolve as unresolved', async () => {
  routes({ findings: [{ severity: 'error', code: 'HARDWARE_AMBIGUOUS', path: '/links/2/permanentMac', message: 'Several interfaces share this permanent MAC: enp3s0, enp4s0.' }] });
  await showInterfaces();

  const old = row('Old port');
  expect(within(old).getByText('Unresolved')).toBeInTheDocument();
  expect(old).toHaveTextContent('Several interfaces share this permanent MAC');
});

it('shows a disabled saved link as disabled, and a link waiting on its parent with the reason', async () => {
  const child = 'lnk_55555555-5555-4555-8555-555555555555';
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      { ...ethernet(gone, 'Old port', '52:54:00:aa:bb:09'), enabled: false },
      { id: child, name: 'Old VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: gone, vlanId: 30 },
    ],
    findings: [
      { ...missingFinding, path: '/links/1/permanentMac' },
      { severity: 'warning', code: 'DEPENDENCY_UNAVAILABLE', path: '/links/2/parent', message: 'Not rendered: the parent link is unavailable.' },
    ],
  });
  await showInterfaces();

  expect(within(row('Old port')).getByText('Disabled')).toBeInTheDocument();
  expect(within(row('Old port')).queryByText('Missing')).not.toBeInTheDocument();
  const vlan = row('Old VLAN');
  expect(within(vlan).getByText('Not realized')).toBeInTheDocument();
  expect(vlan).toHaveTextContent('Not rendered: the parent link is unavailable.');
});

it('shows both saved links that land on one device', async () => {
  const second = 'lnk_44444444-4444-4444-8444-444444444444';
  routes({ links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), ethernet(second, 'Spare port', '52:54:00:aa:bb:01')], findings: [], resolved: [{ link: lanPort, interface: 'enp1s0' }, { link: second, interface: 'enp1s0' }] });
  await showInterfaces();

  expect(screen.getAllByText('enp1s0')).toHaveLength(2);
  expect(row('LAN port')).toHaveTextContent('Conflict');
  expect(row('Spare port')).toHaveTextContent('Conflict');
});

it('lets each of two conflicting saved links be edited, so either can be removed', async () => {
  const second = 'lnk_44444444-4444-4444-8444-444444444444';
  routes({ links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), ethernet(second, 'Spare port', '52:54:00:aa:bb:01')], findings: [], resolved: [{ link: lanPort, interface: 'enp1s0' }, { link: second, interface: 'enp1s0' }] });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByRole('button', { name: 'Edit LAN port' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Edit Spare port' })).toBeInTheDocument();
});

it('opens no panel on a segment that moved to another link after the page loaded', async () => {
  const user = userEvent.setup();
  routes({ extra: {
    [`/api/v1/config/links/${lanPort}`]: { version: '4', value: ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01') },
    '/api/v1/config/segments/seg_lan': { version: '7', value: { id: 'seg_lan', name: 'LAN', link: guestVlan, zone: 'zon_lan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } } },
  } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));

  expect(await screen.findByRole('alert', { name: 'The interface could not be opened' })).toHaveTextContent('changed by someone else');
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

it('keeps the live links when the saved configuration cannot be read', async () => {
  fetchRoutes({
    '/api/v1/status/links': { items: [live(2, 'enp1s0', '52:54:00:aa:bb:01')] },
    '/api/v1/config': () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'The store is busy.' } }),
  });
  await showInterfaces();

  expect(screen.getByRole('alert', { name: 'The saved configuration could not be read' })).toHaveTextContent('The store is busy.');
  expect(screen.queryByText('Saved configuration')).not.toBeInTheDocument();
});

it('shows only live links without configuration.read', async () => {
  const fetchMock = routes();
  await showInterfaces(session(['status.read']));

  expect(screen.getByText('Your account cannot read the saved configuration, so only live links are shown.')).toBeInTheDocument();
  expect(screen.queryByText('Not in the configuration')).not.toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it('leaves the loopback out unless the configuration names it', async () => {
  fetchRoutes({
    '/api/v1/status/links': { items: [{ ...live(1, 'lo', '00:00:00:00:00:00'), linkType: 'loopback' }, live(2, 'enp1s0', '52:54:00:aa:bb:01')] },
    '/api/v1/config': () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'The store is busy.' } }),
  });
  await showInterfaces();

  expect(screen.queryByText('lo')).not.toBeInTheDocument();
});

it('keeps a loopback the configuration names, and marks a disabled link that has its device', async () => {
  const loop = 'lnk_66666666-6666-4666-8666-666666666666';
  fetchRoutes({
    '/api/v1/status/links': { items: [{ ...live(1, 'lo', '00:00:00:00:00:00'), linkType: 'loopback' }, live(2, 'enp1s0', '52:54:00:aa:bb:01')] },
    '/api/v1/config': { state: 'saved', savedVersion: '7', unusedSecrets: [], value: {
      links: [{ ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), enabled: false }, ethernet(loop, 'Loopback', '00:00:00:00:00:00')],
      segments: [], zones: [],
    } },
    '/api/v1/preview/network?savedVersion=7': { state: 'preview', savedVersion: '7', realizable: true, resolved: [{ link: lanPort, interface: 'enp1s0' }, { link: loop, interface: 'lo' }], files: [], findings: [] },
  });
  await showInterfaces();

  expect(row('Loopback')).toHaveTextContent('lo');
  // Disabled in the configuration while the device is up: the change waits for an apply.
  expect(within(row('LAN port')).getByText('Pending: off')).toBeInTheDocument();
});

it('says nothing pending once a disabled link is down', async () => {
  fetchRoutes({
    '/api/v1/status/links': { items: [{ ...live(2, 'enp1s0', '52:54:00:aa:bb:01'), operState: 'DOWN', flags: ['BROADCAST'] }] },
    '/api/v1/config': { state: 'saved', savedVersion: '7', unusedSecrets: [], value: { links: [{ ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), enabled: false }], segments: [], zones: [] } },
    '/api/v1/preview/network?savedVersion=7': { state: 'preview', savedVersion: '7', realizable: true, resolved: [{ link: lanPort, interface: 'enp1s0' }], files: [], findings: [] },
  });
  await showInterfaces();

  expect(within(row('LAN port')).queryByText('Pending: off')).not.toBeInTheDocument();
});

const writer = session(['status.read', 'configuration.read', 'configuration.write']);

it('offers no edits to an account that cannot write the configuration', async () => {
  routes();
  await showInterfaces();
  expect(screen.queryByRole('button', { name: /^(Edit|Add) / })).not.toBeInTheDocument();
});

it('edits an interface against the versions read when the panel opened, and says the change is pending', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const onSaved = vi.fn();
  routes({ extra: {
    [`/api/v1/config/links/${lanPort}`]: { version: '4', value: ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01') },
    '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
    'POST /api/v1/config/changes': sent,
  } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={onSaved} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));

  const panel = await screen.findByRole('dialog');
  expect(panel).toHaveTextContent('You manage Andaru through this interface');
  const mtu = within(panel).getByLabelText(/^MTU/);
  await user.clear(mtu);
  await user.type(mtu, '9000');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({ operations: [
    { op: 'replace', collection: 'links', id: lanPort, expectedVersion: '4', value: { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), mtu: 9000 } },
  ] });
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

it('offers to add a hardware port the configuration does not have, and no virtual link', async () => {
  routes();
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  expect(await screen.findByRole('button', { name: 'Add enp2s0 to the configuration' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Edit LAN port' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Add docker0 to the configuration' })).not.toBeInTheDocument();
});

it('offers no edits while the saved configuration cannot be read', async () => {
  routes({ extra: { '/api/v1/config': () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'The store is busy.' } }) } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('The saved configuration could not be read')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^(Edit|Add) / })).not.toBeInTheDocument();
});

it('removes an interface and its network after a second, explicit press', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({ extra: {
    [`/api/v1/config/links/${guestVlan}`]: { version: '2', value: { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 } },
    '/api/v1/config/segments/seg_guest': { version: '3', value: { id: 'seg_guest', name: 'Guest', link: guestVlan, zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } } },
    'POST /api/v1/config/changes': sent,
  } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit Guest VLAN' }));
  const panel = await screen.findByRole('dialog');
  await user.click(within(panel).getByRole('button', { name: 'Remove…' }));
  expect(sent).not.toHaveBeenCalled();
  await user.click(within(panel).getByRole('button', { name: 'Remove it' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({ operations: [
    { op: 'delete', collection: 'segments', id: 'seg_guest', expectedVersion: '3' },
    { op: 'delete', collection: 'links', id: guestVlan, expectedVersion: '2' },
  ] });
});

it('shows a refusal beside the field it names and keeps the panel open', async () => {
  const user = userEvent.setup();
  routes({ extra: {
    [`/api/v1/config/links/${lanPort}`]: { version: '4', value: ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01') },
    '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
    'POST /api/v1/config/changes': jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/operations/0/value/addressing/ipv4/addresses/0', message: 'Not an IPv4 prefix.' }] } }),
  } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const addresses = within(panel).getByLabelText('IPv4 addresses', { exact: false });
  await user.clear(addresses);
  await user.type(addresses, 'nonsense');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(await within(panel).findByText('Not an IPv4 prefix.')).toBeInTheDocument();
  expect(addresses).toHaveAttribute('aria-invalid', 'true');
  expect(within(panel).getByText('Some of the fields below were refused.')).toBeInTheDocument();
});

it('sends the addresses in the order typed, and says what to do about a DHCP server left behind', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [
    { path: '/dhcp/0/ranges/0', message: 'x', key: 'config.dhcp.outsideServed', params: { name: 'LAN', value: '192.168.1.100–192.168.1.199', subnet: '192.168.2.0/24' } },
    { path: '/dhcp/0/staticLeases/0/address', message: 'x', key: 'config.dhcp.outsideServed', params: { name: 'LAN', value: '192.168.1.10', subnet: '192.168.2.0/24' } }] } }));
  routes({ extra: { ...lanObjects, 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const addresses = within(panel).getByLabelText('IPv4 addresses', { exact: false });
  expect(addresses).toHaveAccessibleDescription(/The first is the primary address\./);
  await user.clear(addresses);
  await user.type(addresses, '192.168.2.1/24, 192.168.1.1/24');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(await within(panel).findByText(/^The DHCP server "LAN" uses 192\.168\.1\.100–192\.168\.1\.199, .*disable the DHCP server on the DHCP page/)).toBeInTheDocument();
  expect(within(panel).queryByText(/192\.168\.1\.10,/)).not.toBeInTheDocument(); // the server is named once
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body)).operations[0].value.addressing.ipv4.addresses).toEqual(['192.168.2.1/24', '192.168.1.1/24']);
});

it('says what to do about each DHCP server left behind, on the page too when the panel was closed', async () => {
  const user = userEvent.setup();
  let answer: (response: Response) => void = () => {};
  const behind = (path: string, name: string) => ({ path, message: 'x', key: 'config.dhcp.outsideServed', params: { name, value: 'v', subnet: 's' } });
  routes({ extra: { ...lanObjects, 'POST /api/v1/config/changes': () => new Promise<Response>((resolve) => { answer = resolve; }) } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const addresses = within(panel).getByLabelText('IPv4 addresses', { exact: false });
  await user.clear(addresses);
  await user.type(addresses, '192.168.2.1/24');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await user.keyboard('{Escape}');
  await vi.waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  answer(jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [
    behind('/dhcp/0/ranges/0', 'LAN'), behind('/dhcp/0/ranges/1', 'LAN'), behind('/dhcp/1/ranges/0', 'Lab'), behind('/dhcp6/0/ranges/0', 'LAN6')] } }));

  const said = (await screen.findByText(/disable the DHCP server on the DHCP page/)).textContent ?? '';
  expect(said.match(/The DHCP server "[^"]+"/g)).toEqual(['The DHCP server "LAN"', 'The DHCP server "Lab"', 'The DHCP server "LAN6"']);
});

const lanObjects = {
  [`/api/v1/config/links/${lanPort}`]: { version: '4', value: ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01') },
  '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
};

it('keeps the management segment, and says what keeps the management interface from being removed', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({ extra: { ...lanObjects, 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');

  expect(within(panel).getByRole('switch', { name: /Carries a segment/ })).toBeDisabled();
  await user.click(within(panel).getByRole('button', { name: 'Remove…' }));
  expect(within(panel).getByText('This interface cannot be removed yet')).toBeInTheDocument();
  expect(within(panel).getByText('You manage Andaru through this interface.')).toBeInTheDocument();
  expect(within(panel).getByText('Guest VLAN is a VLAN on this interface.')).toBeInTheDocument();
  expect(within(panel).queryByRole('button', { name: 'Remove it' })).not.toBeInTheDocument();
  await vi.waitFor(() => expect(within(panel).getByRole('button', { name: 'Cancel' })).toHaveFocus());
  expect(within(panel).getByLabelText(/^Name/)).toBeDisabled();
  expect(sent).not.toHaveBeenCalled();
});

it('warns before a save removes a segment', async () => {
  const user = userEvent.setup();
  routes({ extra: {
    [`/api/v1/config/links/${guestVlan}`]: { version: '2', value: { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 } },
    '/api/v1/config/segments/seg_guest': { version: '3', value: { id: 'seg_guest', name: 'Guest', link: guestVlan, zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } } },
  } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit Guest VLAN' }));
  const panel = await screen.findByRole('dialog');
  await user.click(within(panel).getByRole('switch', { name: /Carries a segment/ }));

  expect(within(panel).getByRole('alert', { name: 'Saving removes the segment Guest' })).toBeInTheDocument();
});

it('brings the first refused field into focus', async () => {
  const user = userEvent.setup();
  routes({ extra: lanObjects });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const addresses = within(panel).getByLabelText(/^IPv4 addresses/);
  await user.clear(addresses);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(addresses).toHaveFocus();
  expect(within(panel).getByText('A static address needs at least one address, such as 192.168.2.1/24.')).toBeInTheDocument();
});

it('points to the DNS page for the firewall\'s own servers while the DNS service is on', async () => {
  const user = userEvent.setup();
  const lan = lanObjects['/api/v1/config/segments/seg_lan'].value;
  routes({ extra: lanObjects, config: { state: 'saved', savedVersion: '7', unusedSecrets: [], value: {
    links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01')], segments: [lan], zones: [{ id: 'zon_lan', name: 'Trusted' }],
    management: { segment: 'seg_lan' }, dns: { mode: 'recursive', segments: ['seg_lan'] },
  } } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  // A new tab keeps the panel's unsaved edits.
  const link = within(panel).getByRole('link', { name: 'Open Network › DNS in a new tab' });
  expect(link).toHaveAttribute('href', '/network/dns');
  expect(link).toHaveAttribute('target', '_blank');
  expect(within(panel).queryByLabelText(/^DNS servers/)).not.toBeInTheDocument();
});

it('offers no gateway on the management segment, and asks to clear one it has', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({ extra: { ...lanObjects, 'POST /api/v1/config/changes': sent } });
  const view = render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const first = await screen.findByRole('dialog');
  expect(within(first).queryByLabelText(/^IPv4 gateway/)).not.toBeInTheDocument();
  expect(within(first).getByText('The management segment has a static IPv4 address and no IPv4 gateway.')).toBeInTheDocument();
  view.unmount();

  const lan = lanObjects['/api/v1/config/segments/seg_lan'];
  routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: { ...lan.value.addressing, ipv4: { ...lan.value.addressing.ipv4, gateway: '192.168.1.254' } } } }, 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const gateway = within(panel).getByLabelText(/^IPv4 gateway/);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(within(panel).getByText('The management segment cannot have an IPv4 gateway. Clear this field.')).toBeInTheDocument();
  expect(gateway).toHaveFocus();
  expect(sent).not.toHaveBeenCalled();
  // The field stays while it is cleared, so focus does not fall out of the form.
  await user.clear(gateway);
  expect(gateway).toHaveFocus();
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(JSON.stringify(JSON.parse(String(sent.mock.calls[0][0]?.body)))).not.toContain('gateway');
});

it('offers static or delegated IPv6 on the management segment, and asks to change IPv6 that would make it an uplink', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const lan = lanObjects['/api/v1/config/segments/seg_lan'];
  routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: { ...lan.value.addressing, ipv6: { mode: 'slaac' } } } }, 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const method = within(panel).getByLabelText(/^IPv6 method/);
  expect(within(panel).getByText('Optional. The management segment cannot be an uplink, so its IPv6 is static (with no gateway) or from a delegated prefix. SSH, while it is on, can also answer over IPv6, from the allowed sources if you name any, while the web interface stays on the static IPv4 address, the only one a factory reset keeps.')).toBeInTheDocument();
  expect(within(method).getAllByRole('option').filter((option) => !(option as HTMLOptionElement).disabled).map((option) => option.textContent)).toEqual(['None', 'Static', 'From a delegated prefix']);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(within(panel).getByText('The management segment cannot take IPv6 from SLAAC or DHCPv6. Choose None, Static, or From a delegated prefix.')).toBeInTheDocument();
  expect(method).toHaveFocus();
  expect(sent).not.toHaveBeenCalled();
  // A static IPv6 address is kept beside the static IPv4 one, with no gateway field to fill.
  await user.selectOptions(method, 'static');
  expect(within(panel).queryByLabelText(/^IPv6 gateway/)).not.toBeInTheDocument();
  await user.type(within(panel).getByLabelText(/^IPv6 addresses/), '2001:db8:1::1/64');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  const body = String(sent.mock.calls[0][0]?.body);
  expect(body).toContain('"ipv6":{"mode":"static","addresses":["2001:db8:1::1/64"]}');
  expect(body).toContain('"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]}');
});

it('asks to clear an IPv6 gateway the management segment has', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const lan = lanObjects['/api/v1/config/segments/seg_lan'];
  routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: { ...lan.value.addressing, ipv6: { mode: 'static', addresses: ['2001:db8:1::1/64'], gateway: '2001:db8:1::ffff' } } } }, 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  const gateway = within(panel).getByLabelText(/^IPv6 gateway/);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(within(panel).getByText('The management segment cannot have an IPv6 gateway. Clear this field.')).toBeInTheDocument();
  expect(gateway).toHaveFocus();
  expect(sent).not.toHaveBeenCalled();
  await user.clear(gateway);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(String(sent.mock.calls[0][0]?.body)).not.toContain('gateway');
});

it('says a saved gateway on the management segment must be cleared, and refuses both families on one save', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const lan = lanObjects['/api/v1/config/segments/seg_lan'];
  const withGateways = { ipv4: { ...lan.value.addressing.ipv4, gateway: '192.168.1.254' }, ipv6: { mode: 'static', addresses: ['2001:db8:1::1/64'], gateway: '2001:db8:1::ffff' } };
  routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: withGateways } }, 'POST /api/v1/config/changes': sent } });
  const shown = render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');
  expect(within(panel).getAllByText('The management segment cannot be an uplink: clear this gateway.')).toHaveLength(2);
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(within(panel).getByText('The management segment cannot have an IPv4 gateway. Clear this field.')).toBeInTheDocument();
  expect(within(panel).getByText('The management segment cannot have an IPv6 gateway. Clear this field.')).toBeInTheDocument();
  expect(sent).not.toHaveBeenCalled();
  shown.unmount();

  // A gateway that is only blank space is no gateway: no field to clear.
  routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: { ...lan.value.addressing, ipv4: { ...lan.value.addressing.ipv4, gateway: '  ' } } } } } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  expect(within(await screen.findByRole('dialog')).queryByLabelText(/^IPv4 gateway/)).not.toBeInTheDocument();
});

it('keeps a saved prefix source that no longer delegates, and says no segment can delegate', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const lan = lanObjects['/api/v1/config/segments/seg_lan'];
  for (const [from, label] of [['seg_guest', 'Guest (unsupported)'], ['seg_gone', 'seg_gone (missing)']]) {
    routes({ extra: { ...lanObjects, '/api/v1/config/segments/seg_lan': { ...lan, value: { ...lan.value, addressing: { ...lan.value.addressing, ipv6: { mode: 'delegated', from, subnetId: '1' } } } }, 'POST /api/v1/config/changes': sent } });
    const view = render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
    const panel = await screen.findByRole('dialog');
    expect(within(panel).getByLabelText(/^Prefix from/, { selector: 'input' })).toHaveValue(label);
    await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
    expect(within(panel).getByText('No segment has a DHCPv6 client yet: set one on the upstream segment first.')).toBeInTheDocument();
    expect(within(panel).queryByText('Choose the segment whose prefix is delegated.')).not.toBeInTheDocument();
    expect(sent).not.toHaveBeenCalled();
    view.unmount();
  }
});

it('reads which segment is the management one when the panel opens, not when the page loaded', async () => {
  const user = userEvent.setup();
  let reads = 0;
  const value = (management: string) => ({ state: 'saved', savedVersion: '7', unusedSecrets: [], value: {
    links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01')],
    segments: [{ id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } }],
    zones: [{ id: 'zon_lan', name: 'Trusted' }],
    management: { segment: management },
  } });
  routes({ extra: { ...lanObjects, '/api/v1/config': () => jsonResponse(200, value(reads++ === 0 ? 'seg_other' : 'seg_lan')) } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));

  expect(await within(await screen.findByRole('dialog')).findByText('You manage Andaru through this interface')).toBeInTheDocument();
});

it('creates a VLAN with a segment from the Add virtual interface menu', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const onSaved = vi.fn();
  routes({ extra: { 'POST /api/v1/config/changes': sent } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={onSaved} onSessionLost={vi.fn()} />);

  await user.click(await screen.findByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'VLAN' }));

  const panel = await screen.findByRole('dialog');
  expect(panel).toHaveTextContent('Add VLAN');
  await user.type(within(panel).getByLabelText(/^Name/), 'IoT VLAN');
  const parentInput = within(panel).getByLabelText(/^Parent interface/, { selector: 'input' });
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'LAN port' }));
  await user.type(within(panel).getByLabelText(/^VLAN ID/), '30');
  const zoneInput = within(panel).getByLabelText(/^Zone/, { selector: 'input' });
  await user.click(zoneInput);
  await user.click(await screen.findByRole('option', { name: 'Guests' }));
  await user.selectOptions(within(panel).getByLabelText('IPv4 method'), 'dhcp');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'create', collection: 'links', localId: 'link', value: { name: 'IoT VLAN', kind: 'vlan', parent: lanPort, vlanId: 30, mtu: 1500, enabled: true } },
      { op: 'create', collection: 'segments', value: { name: 'IoT VLAN', link: '@link', zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } } },
    ],
  });
});

it('does not offer a management zone for a segment', async () => {
  const user = userEvent.setup();
  routes({ config: { state: 'saved', savedVersion: '7', unusedSecrets: [], value: {
    links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01')],
    segments: [{ id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } }],
    zones: [{ id: 'zon_lan', name: 'Trusted' }, { id: 'zon_guest', name: 'Guests' }, { id: 'zon_tailnet', name: 'Tailnet' }],
    management: { segment: 'seg_lan', zones: ['zon_tailnet'] },
  } } });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'VLAN' }));
  const panel = await screen.findByRole('dialog');
  await user.click(within(panel).getByLabelText(/^Zone/, { selector: 'input' }));
  expect(await screen.findByRole('option', { name: 'Guests' })).toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'Tailnet' })).toBeNull();
});

it('creates a bond and shows bridge/bond details in the table', async () => {
  const user = userEvent.setup();
  const free1 = 'lnk_77777777-7777-4777-8777-777777777777';
  const free2 = 'lnk_88888888-8888-4888-8888-888888888888';
  const brId = 'lnk_99999999-9999-4999-8999-999999999999';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      ethernet(free1, 'Port A', '52:54:00:aa:bb:11'),
      ethernet(free2, 'Port B', '52:54:00:aa:bb:12'),
      { id: brId, name: 'Trunk bridge', kind: 'bridge', mtu: 1500, enabled: true, members: [] },
    ],
    findings: [],
    extra: { 'POST /api/v1/config/changes': sent },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText(/Bridge \(no members\)/)).toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Bond' }));

  const panel = await screen.findByRole('dialog');
  expect(panel).toHaveTextContent('Add bond');
  await user.type(within(panel).getByLabelText(/^Name/), 'Uplink');
  const membersInput = within(panel).getByLabelText(/^Member interfaces/, { selector: 'input' });
  await user.click(membersInput);
  await user.click(await screen.findByRole('option', { name: 'Port A' }));
  await user.click(await screen.findByRole('option', { name: 'Port B' }));
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'create', collection: 'links', localId: 'link', value: { name: 'Uplink', kind: 'bond', mode: '802.3ad', members: [free1, free2], mtu: 1500, enabled: true, miiMonitorMs: 100 } },
    ],
  });
});

it('edits an existing VLAN tag and locks segment assignment on a bridge member', async () => {
  const user = userEvent.setup();
  const free1 = 'lnk_77777777-7777-4777-8777-777777777777';
  const brId = 'lnk_99999999-9999-4999-8999-999999999999';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 },
      ethernet(free1, 'Member port', '52:54:00:aa:bb:11'),
      { id: brId, name: 'LAN bridge', kind: 'bridge', mtu: 1500, enabled: true, members: [free1] },
    ],
    findings: [],
    extra: {
      [`/api/v1/config/links/${guestVlan}`]: { version: '2', value: { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 } },
      '/api/v1/config/segments/seg_guest': { version: '3', value: { id: 'seg_guest', name: 'Guest', link: guestVlan, zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } } },
      [`/api/v1/config/links/${free1}`]: { version: '5', value: ethernet(free1, 'Member port', '52:54:00:aa:bb:11') },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText(/Bridge \(Member port\)/)).toBeInTheDocument();

  // Edit Guest VLAN tag.
  await user.click(screen.getByRole('button', { name: 'Edit Guest VLAN' }));
  let panel = await screen.findByRole('dialog');
  const vlanInput = within(panel).getByLabelText(/^VLAN ID/);
  await user.clear(vlanInput);
  await user.type(vlanInput, '40');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'replace', collection: 'links', id: guestVlan, expectedVersion: '2', value: { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 40 } },
    ],
  });

  // Member port cannot carry a segment while it belongs to LAN bridge.
  await user.click(screen.getByRole('button', { name: 'Edit Member port' }));
  panel = await screen.findByRole('dialog');
  expect(within(panel).getByRole('switch', { name: /Carries a segment/ })).toBeDisabled();
  expect(panel).toHaveTextContent('this interface is a member of LAN bridge');
});

it('validates duplicate VLAN IDs and parent MTU ceiling, and clamps default MTU for sub-1500 parents', async () => {
  const user = userEvent.setup();
  const smallParent = 'lnk_77777777-7777-4777-8777-777777777777';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 },
      { ...ethernet(smallParent, 'Small port', '52:54:00:aa:bb:11'), mtu: 1400 },
    ],
    findings: [],
    extra: { 'POST /api/v1/config/changes': sent },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  await user.click(await screen.findByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'VLAN' }));
  const panel = await screen.findByRole('dialog');
  await user.type(within(panel).getByLabelText(/^Name/), 'Dup VLAN');
  await user.click(within(panel).getByRole('switch', { name: /Carries a segment/ }));

  // Selecting sub-1500 parent clamps default 1500 MTU, and switching back to 1500 restores it before manual edits.
  const parentInput = within(panel).getByLabelText(/^Parent interface/, { selector: 'input' });
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'Small port' }));
  const mtuInput = within(panel).getByLabelText(/^MTU/);
  expect(mtuInput).toHaveValue('1400');

  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'LAN port' }));
  expect(mtuInput).toHaveValue('1500');

  // Manually entering 1400 on LAN port, switching to Small port and back preserves the manual 1400 MTU.
  await user.clear(mtuInput);
  await user.type(mtuInput, '1400');
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'Small port' }));
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'LAN port' }));
  expect(mtuInput).toHaveValue('1400');

  // Raising MTU above parent MTU is rejected client-side.
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'Small port' }));
  await user.clear(mtuInput);
  await user.type(mtuInput, '1450');
  await user.type(within(panel).getByLabelText(/^VLAN ID/), '20');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText('Cannot exceed parent MTU (1400).')).toBeInTheDocument();
  expect(sent).not.toHaveBeenCalled();

  // Duplicate (parent, vlanId) on LAN port is rejected client-side.
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'LAN port' }));
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText('VLAN 20 already exists on this parent (Guest VLAN).')).toBeInTheDocument();
  expect(sent).not.toHaveBeenCalled();
});

it('creates a bridge with STP, timers, and L2 options, enforces IEEE 802.1D timer relations, and shows STP in the table', async () => {
  const user = userEvent.setup();
  const free1 = 'lnk_77777777-7777-4777-8777-777777777777';
  const brId = 'lnk_99999999-9999-4999-8999-999999999999';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      ethernet(free1, 'Port A', '52:54:00:aa:bb:11'),
      { id: brId, name: 'Existing bridge', kind: 'bridge', mtu: 1500, enabled: true, members: [free1], stp: true },
    ],
    findings: [],
    extra: { 'POST /api/v1/config/changes': sent },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText(/Bridge \(STP · Port A\)/)).toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Bridge' }));
  const panel = await screen.findByRole('dialog');
  await user.type(within(panel).getByLabelText(/^Name/), 'Loop-safe bridge');
  await user.click(within(panel).getByRole('switch', { name: /Carries a segment/ }));
  await user.click(within(panel).getByRole('switch', { name: /Spanning tree protocol \(STP\)/ }));
  await user.type(within(panel).getByLabelText(/^STP priority/), '4096');
  const fwdInput = within(panel).getByLabelText(/^Forward delay/);
  await user.type(fwdInput, '10');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText(/2 × \(forward delay − 1\) ≥ max age/)).toBeInTheDocument();
  expect(sent).not.toHaveBeenCalled();

  await user.clear(fwdInput);
  await user.type(fwdInput, '12');
  await user.click(within(panel).getByRole('switch', { name: /IGMP\/MLD multicast snooping/ }));
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      {
        op: 'create',
        collection: 'links',
        localId: 'link',
        value: {
          name: 'Loop-safe bridge',
          kind: 'bridge',
          members: [],
          mtu: 1500,
          enabled: true,
          stp: true,
          stpPriority: 4096,
          forwardDelay: 12,
          multicastSnooping: false,
        },
      },
    ],
  });
});

it('creates an 802.3ad bond with LACP rate, hash policy, and MII monitor interval', async () => {
  const user = userEvent.setup();
  const free1 = 'lnk_77777777-7777-4777-8777-777777777777';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    links: [
      ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
      ethernet(free1, 'Port A', '52:54:00:aa:bb:11'),
    ],
    findings: [],
    extra: { 'POST /api/v1/config/changes': sent },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  await user.click(await screen.findByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Bond' }));
  const panel = await screen.findByRole('dialog');
  await user.type(within(panel).getByLabelText(/^Name/), 'LACP Uplink');
  const membersInput = within(panel).getByLabelText(/^Member interfaces/, { selector: 'input' });
  await user.click(membersInput);
  await user.click(await screen.findByRole('option', { name: 'Port A' }));
  await user.selectOptions(within(panel).getByLabelText(/^LACP rate/), 'fast');
  await user.selectOptions(within(panel).getByLabelText(/^Transmit hash policy/), 'layer3+4');
  const miiInput = within(panel).getByLabelText(/^MII monitor interval/);
  expect(miiInput).toHaveValue('100');
  await user.clear(miiInput);
  await user.type(miiInput, '250');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      {
        op: 'create',
        collection: 'links',
        localId: 'link',
        value: {
          name: 'LACP Uplink',
          kind: 'bond',
          mode: '802.3ad',
          members: [free1],
          mtu: 1500,
          enabled: true,
          lacpRate: 'fast',
          transmitHashPolicy: 'layer3+4',
          miiMonitorMs: 250,
        },
      },
    ],
  });
});

it('configures per-link LLDP options on Ethernet only and displays live LLDP neighbors with error retry', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  let lldpCalls = 0;
  routes({
    links: [
      { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), lldp: 'receive', emitLldp: 'nearest-bridge' },
      { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 },
    ],
    findings: [],
    extra: {
      [`/api/v1/config/links/${lanPort}`]: { version: '4', value: { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), lldp: 'receive', emitLldp: 'nearest-bridge' } },
      [`/api/v1/config/links/${guestVlan}`]: { version: '2', value: { id: guestVlan, name: 'Guest VLAN', kind: 'vlan', mtu: 1500, enabled: true, parent: lanPort, vlanId: 20 } },
      '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
      '/api/v1/config/segments/seg_guest': { version: '3', value: { id: 'seg_guest', name: 'Guest', link: guestVlan, zone: 'zon_guest', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } } },
      '/api/v1/status/lldp': () => {
        lldpCalls += 1;
        if (lldpCalls === 1) return jsonResponse(503, { error: { code: 'INVENTORY_UNAVAILABLE', message: 'LLDP temporarily unavailable.', details: [] } });
        return jsonResponse(200, {
          items: [{
            ifIndex: 2,
            interface: 'enp1s0',
            chassisId: 'aa:bb:cc:11:22:33',
            portId: 'gi1/0/24',
            portDescription: 'Uplink to router',
            systemName: 'core-sw-1',
            systemDescription: 'Managed L2/L3 Switch',
            capabilities: ['bridge', 'router'],
          }],
        });
      },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText(/LLDP rx\/tx/)).toBeInTheDocument();

  // Virtual VLAN editor omits LLDP controls.
  await user.click(screen.getByRole('button', { name: 'Edit Guest VLAN' }));
  let panel = await screen.findByRole('dialog');
  expect(within(panel).queryByLabelText(/^LLDP reception/)).not.toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Cancel' }));

  // Edit LLDP settings on Ethernet LAN port.
  await user.click(screen.getByRole('button', { name: 'Edit LAN port' }));
  panel = await screen.findByRole('dialog');
  await user.selectOptions(within(panel).getByLabelText(/^LLDP reception/), 'routers-only');
  await user.selectOptions(within(panel).getByLabelText(/^LLDP emission/), 'off');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'replace', collection: 'links', id: lanPort, expectedVersion: '4', value: { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), lldp: 'routers-only' } },
    ],
  });

  // Switch to LLDP neighbors tab: initial error keeps Refresh button visible and retries cleanly.
  await user.click(screen.getByRole('tab', { name: 'LLDP neighbors' }));
  expect(await screen.findByText('LLDP temporarily unavailable.')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Refresh neighbors' }));
  expect(await screen.findByText('core-sw-1')).toBeInTheDocument();
  expect(screen.getByText('Managed L2/L3 Switch')).toBeInTheDocument();
  expect(screen.getByText('aa:bb:cc:11:22:33')).toBeInTheDocument();
  expect(screen.getByText('gi1/0/24')).toBeInTheDocument();
  expect(screen.getByText('Uplink to router')).toBeInTheDocument();
  expect(screen.getByText('Bridge')).toBeInTheDocument();
  expect(screen.getByText('Router')).toBeInTheDocument();
});

it('creates a PPPoE interface with MTU clamping, restricted modes, and DHCP parent warning, and resolves an unresolved PPPoE password', async () => {
  const user = userEvent.setup();
  const wanPort = 'lnk_77777777-7777-4777-8777-777777777777';
  const vlan6 = 'lnk_88888888-8888-4888-8888-888888888888';
  const existingPpp = 'lnk_99999999-9999-4999-8999-999999999999';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    config: {
      state: 'saved',
      savedVersion: '7',
      unusedSecrets: [],
      value: {
        links: [
          ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'),
          ethernet(wanPort, 'WAN port', '52:54:00:aa:bb:02'),
          { id: vlan6, name: 'ISP VLAN 6', kind: 'vlan', mtu: 1400, enabled: true, parent: wanPort, vlanId: 6 },
          {
            id: existingPpp,
            name: 'Restored DSL',
            kind: 'pppoe',
            mtu: 1492,
            enabled: true,
            parent: wanPort,
            username: 'restored@isp',
            password: { secret: 'DSL_PASSWORD', isSet: false, version: '0', unresolved: true },
          },
        ],
        segments: [
          { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } },
          { id: 'seg_wan_dhcp', name: 'Old WAN', link: wanPort, zone: 'zon_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } },
        ],
        zones: [{ id: 'zon_lan', name: 'LAN' }, { id: 'zon_wan', name: 'WAN' }],
        management: { segment: 'seg_lan' },
      },
    },
    findings: [
      { severity: 'error', code: 'SECRET_UNRESOLVED', path: '/links/3/password', message: 'The secret reference is unresolved; explicitly bind or set it before applying.' },
    ],
    extra: {
      [`/api/v1/config/links/${existingPpp}`]: {
        version: '3',
        value: {
          id: existingPpp,
          name: 'Restored DSL',
          kind: 'pppoe',
          mtu: 1492,
          enabled: true,
          parent: wanPort,
          username: 'restored@isp',
          password: { secret: 'DSL_PASSWORD', isSet: false, version: '0', unresolved: true },
        },
      },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText(/PPPoE on WAN port · Password unresolved/)).toBeInTheDocument();
  expect(screen.getByText('The secret reference is unresolved; explicitly bind or set it before applying.')).toBeInTheDocument();
  expect(within(row('Restored DSL')).getByText('Unresolved')).toBeInTheDocument();

  // Add PPPoE via menu.
  await user.click(screen.getByRole('button', { name: 'Add virtual interface' }));
  await user.click(await screen.findByRole('menuitem', { name: 'PPPoE' }));
  let panel = await screen.findByRole('dialog');
  expect(panel).toHaveTextContent('Add PPPoE');
  expect(within(panel).getByLabelText(/^MTU/)).toHaveValue('1492');

  // IPv4 offers only PPP and None; IPv6 omits Static and Delegated.
  const ipv4Select = within(panel).getByLabelText(/^IPv4 method/) as HTMLSelectElement;
  expect([...ipv4Select.options].map((opt) => opt.value)).toEqual(['none', 'ppp']);
  expect(ipv4Select).toHaveValue('ppp');
  const ipv6Select = within(panel).getByLabelText(/^IPv6 method/) as HTMLSelectElement;
  expect([...ipv6Select.options].map((opt) => opt.value)).toEqual(['none', 'slaac', 'dhcp6']);

  // Choosing a DHCPv4 parent surfaces the #202 warning; switching to a 1400-MTU VLAN clamps MTU to 1392.
  const parentInput = within(panel).getByLabelText(/^Parent interface/, { selector: 'input' });
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'WAN port' }));
  expect(within(panel).getByText(/Parent currently uses DHCPv4/)).toBeInTheDocument();
  await user.click(parentInput);
  await user.click(await screen.findByRole('option', { name: 'ISP VLAN 6' }));
  expect(within(panel).getByLabelText(/^MTU/)).toHaveValue('1392');

  await user.type(within(panel).getByLabelText(/^Name/), 'Fiber PPPoE');
  await user.type(within(panel).getByLabelText(/^PPPoE username/), 'fiber@isp.example');
  await user.type(within(panel).getByLabelText(/^PPPoE password/), 'isp-secret');
  const zoneInput = within(panel).getByLabelText(/^Zone/, { selector: 'input' });
  await user.click(zoneInput);
  await user.click(await screen.findByRole('option', { name: 'WAN' }));
  await user.selectOptions(ipv6Select, 'dhcp6');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      {
        op: 'create',
        collection: 'links',
        localId: 'link',
        value: {
          name: 'Fiber PPPoE',
          kind: 'pppoe',
          mtu: 1392,
          enabled: true,
          parent: vlan6,
          username: 'fiber@isp.example',
          password: { secret: 'PPPOE_FIBER_PPPOE_PASSWORD', set: 'isp-secret', expectedVersion: '0' },
        },
      },
      {
        op: 'create',
        collection: 'segments',
        value: {
          name: 'Fiber PPPoE',
          link: '@link',
          zone: 'zon_wan',
          addressing: { ipv4: { mode: 'ppp' }, ipv6: { mode: 'dhcp6' } },
        },
      },
    ],
  });

  // Resolve or disable the restored PPPoE link's missing password.
  await user.click(screen.getByRole('button', { name: 'Edit Restored DSL' }));
  panel = await screen.findByRole('dialog');
  expect(within(panel).getByText(/Password unresolved/)).toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText('Enter the PPPoE password.')).toBeInTheDocument();
  // Toggling Enabled off allows saving without supplying a password.
  await user.click(within(panel).getByRole('switch', { name: 'Enabled' }));
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(2));
  expect(JSON.parse(String(sent.mock.calls[1][0]?.body))).toEqual({
    operations: [
      {
        op: 'replace',
        collection: 'links',
        id: existingPpp,
        expectedVersion: '3',
        value: {
          id: existingPpp,
          name: 'Restored DSL',
          kind: 'pppoe',
          mtu: 1492,
          enabled: false,
          parent: wanPort,
          username: 'restored@isp',
        },
      },
    ],
  });

  // Re-open and resolve the password while enabled.
  await user.click(screen.getByRole('button', { name: 'Edit Restored DSL' }));
  panel = await screen.findByRole('dialog');
  await user.type(within(panel).getByLabelText(/^PPPoE password/), 'resolved-pass');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(3));
  expect(JSON.parse(String(sent.mock.calls[2][0]?.body))).toEqual({
    operations: [
      {
        op: 'replace',
        collection: 'links',
        id: existingPpp,
        expectedVersion: '3',
        value: {
          id: existingPpp,
          name: 'Restored DSL',
          kind: 'pppoe',
          mtu: 1492,
          enabled: true,
          parent: wanPort,
          username: 'restored@isp',
          password: { secret: 'DSL_PASSWORD', set: 'resolved-pass', expectedVersion: '0' },
        },
      },
    ],
  });
});

it('handles resolved PPPoE editing, stale unsupported IPv6 modes, and PPPoE client validations', async () => {
  const user = userEvent.setup();
  const wanPort = 'lnk_77777777-7777-4777-8777-777777777777';
  const pppId = 'lnk_99999999-9999-4999-8999-999999999999';
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const pppLink = {
    id: pppId,
    name: 'ISP PPPoE',
    kind: 'pppoe',
    mtu: 1492,
    enabled: true,
    parent: wanPort,
    username: 'user@isp',
    password: { secret: 'WAN_PASSWORD', isSet: true, version: '5', updatedAt: '2026-01-01T00:00:00Z' },
  };
  const pppSeg = {
    id: 'seg_ppp',
    name: 'ISP PPPoE',
    link: pppId,
    zone: 'zon_wan',
    addressing: { ipv4: { mode: 'ppp' }, ipv6: { mode: 'static', addresses: ['2001:db8::2/64'] } },
  };
  routes({
    config: {
      state: 'saved',
      savedVersion: '7',
      unusedSecrets: [],
      value: {
        links: [ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), ethernet(wanPort, 'WAN port', '52:54:00:aa:bb:02'), pppLink],
        segments: [
          { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } },
          pppSeg,
        ],
        zones: [{ id: 'zon_lan', name: 'LAN' }, { id: 'zon_wan', name: 'WAN' }],
        management: { segment: 'seg_lan' },
      },
    },
    findings: [
      { severity: 'error', code: 'UNSUPPORTED_COMBINATION', path: '/segments/1/addressing/ipv6/mode', message: 'Not rendered: IPv6 on a PPPoE segment can be none, slaac or dhcp6.' },
    ],
    extra: {
      [`/api/v1/config/links/${pppId}`]: { version: '4', value: pppLink },
      '/api/v1/config/segments/seg_ppp': { version: '6', value: pppSeg },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('Not rendered: IPv6 on a PPPoE segment can be none, slaac or dhcp6.')).toBeInTheDocument();
  expect(within(row('ISP PPPoE')).getByText('Not realized')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Edit ISP PPPoE' }));
  const panel = await screen.findByRole('dialog');
  expect(within(panel).getByPlaceholderText('Leave empty to keep saved password')).toBeInTheDocument();

  // Stale static IPv6 mode is preserved as a disabled option and rejected on save until changed.
  const ipv6Select = within(panel).getByLabelText(/^IPv6 method/) as HTMLSelectElement;
  expect(ipv6Select).toHaveValue('static');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText('IPv6 on a PPPoE segment can be None, SLAAC, or DHCPv6.')).toBeInTheDocument();

  // MTU > parent.mtu - 8 and ipv4=none + ipv6=none are rejected client-side.
  const mtuInput = within(panel).getByLabelText(/^MTU/);
  await user.clear(mtuInput);
  await user.type(mtuInput, '1500');
  await user.selectOptions(within(panel).getByLabelText(/^IPv4 method/), 'none');
  await user.selectOptions(ipv6Select, 'none');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  expect(await within(panel).findByText('Cannot exceed parent MTU minus 8 bytes for PPPoE (1492).')).toBeInTheDocument();
  expect(within(panel).getByText('A PPPoE segment needs IPv4 (PPP) or IPv6.')).toBeInTheDocument();

  // Fix MTU and switch back to PPP + None; leaving password blank omits password from the replace op.
  await user.clear(mtuInput);
  await user.type(mtuInput, '1480');
  await user.selectOptions(within(panel).getByLabelText(/^IPv4 method/), 'ppp');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'replace', collection: 'links', id: pppId, expectedVersion: '4', value: { id: pppId, name: 'ISP PPPoE', kind: 'pppoe', mtu: 1480, enabled: true, parent: wanPort, username: 'user@isp' } },
      { op: 'replace', collection: 'segments', id: 'seg_ppp', expectedVersion: '6', value: { ...pppSeg, addressing: { ipv4: { mode: 'ppp' }, ipv6: { mode: 'none' } } } },
    ],
  });
});

// The router advertisement tests share their segments: a static LAN, a DHCPv6 WAN, and an IoT segment delegated from it.
function showRouterAdvertisements() {
  const wanPort = 'lnk_77777777-7777-4777-8777-777777777777';
  const iotPort = 'lnk_88888888-8888-4888-8888-888888888888';
  const lanLink = ethernet(lanPort, 'LAN', '52:54:00:aa:bb:01');
  const wanLink = ethernet(wanPort, 'WAN', '52:54:00:aa:bb:02');
  const iotLink = ethernet(iotPort, 'IoT', '52:54:00:aa:bb:03');
  const lanSeg = {
    id: 'seg_lan',
    name: 'LAN',
    link: lanPort,
    zone: 'zon_lan',
    addressing: {
      ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] },
      ipv6: { mode: 'static', addresses: ['fd00:1::1/64'], ra: { mode: 'unmanaged' as const } },
    },
  };
  const wanSeg = {
    id: 'seg_wan',
    name: 'WAN',
    link: wanPort,
    zone: 'zon_wan',
    addressing: {
      ipv4: { mode: 'dhcp' },
      ipv6: { mode: 'dhcp6', requestPrefixLength: 56 },
    },
  };
  const iotSeg = {
    id: 'seg_iot',
    name: 'IoT',
    link: iotPort,
    zone: 'zon_lan',
    addressing: {
      ipv4: { mode: 'static', addresses: ['192.168.30.1/24'] },
      ipv6: { mode: 'delegated', from: 'seg_wan', subnetId: '2', ra: { mode: 'stateless' as const } },
    },
  };
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  routes({
    config: {
      state: 'saved',
      savedVersion: '7',
      value: {
        links: [lanLink, wanLink, iotLink],
        segments: [lanSeg, wanSeg, iotSeg],
        zones: [{ id: 'zon_lan', name: 'LAN' }, { id: 'zon_wan', name: 'WAN' }],
      },
    },
    extra: {
      [`/api/v1/config/links/${lanPort}`]: { version: '2', value: lanLink },
      '/api/v1/config/segments/seg_lan': { version: '3', value: lanSeg },
      [`/api/v1/config/links/${wanPort}`]: { version: '2', value: wanLink },
      '/api/v1/config/segments/seg_wan': { version: '3', value: wanSeg },
      [`/api/v1/config/links/${iotPort}`]: { version: '2', value: iotLink },
      '/api/v1/config/segments/seg_iot': { version: '3', value: iotSeg },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  return { sent, lanSeg, iotSeg };
}

it('shows RA mode in the table, and configures router advertisements on a delegated segment but not a DHCPv6 one', async () => {
  const user = userEvent.setup();
  const { sent, iotSeg } = showRouterAdvertisements();
  expect(await screen.findByText('IPv6 · Static · RA unmanaged')).toBeInTheDocument();
  expect(screen.getByText('IPv6 · Delegated · RA stateless')).toBeInTheDocument();

  // Upstream DHCPv6 segment does not expose RA controls.
  await user.click(screen.getByRole('button', { name: 'Edit WAN' }));
  let panel = await screen.findByRole('dialog');
  expect(within(panel).queryByLabelText(/^Router advertisements/)).not.toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Cancel' }));

  // Delegated IPv6 segment exposes RA mode and priority/router lifetime while hiding prefix lifetimes.
  await user.click(screen.getByRole('button', { name: 'Edit IoT' }));
  panel = await screen.findByRole('dialog');
  expect(within(panel).getByLabelText(/^Router advertisements/)).toHaveValue('stateless');
  expect(within(panel).queryByLabelText(/^Valid lifetime/)).not.toBeInTheDocument();
  expect(within(panel).queryByLabelText(/^Preferred lifetime/)).not.toBeInTheDocument();
  expect(within(panel).getByText('Prefix valid and preferred lifetimes follow the upstream delegated lease.')).toBeInTheDocument();
  await user.selectOptions(within(panel).getByLabelText(/^Router advertisements/), 'managed');
  await user.type(within(panel).getByLabelText(/^Router lifetime/), '0');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      {
        op: 'replace',
        collection: 'segments',
        id: 'seg_iot',
        expectedVersion: '3',
        value: {
          ...iotSeg,
          addressing: {
            ipv4: { mode: 'static', addresses: ['192.168.30.1/24'] },
            ipv6: { mode: 'delegated', from: 'seg_wan', subnetId: '2', ra: { mode: 'managed', routerLifetime: 0 } },
          },
        },
      },
    ],
  });
});

it('configures router advertisements on a static segment, validating lifetimes, PREF64 and IPv6-only RDNSS', async () => {
  const user = userEvent.setup();
  const { sent, lanSeg } = showRouterAdvertisements();
  await user.click(await screen.findByRole('button', { name: 'Edit LAN' }));
  const panel = await screen.findByRole('dialog');
  await user.selectOptions(within(panel).getByLabelText(/^Router advertisements/), 'assisted');
  await user.selectOptions(within(panel).getByLabelText(/^Router priority/), 'high');
  await user.type(within(panel).getByLabelText(/^Router lifetime/), '2');
  await user.type(within(panel).getByLabelText(/^Valid lifetime/), '1000');
  await user.type(within(panel).getByLabelText(/^Preferred lifetime/), '2000');
  await user.type(within(panel).getByLabelText(/^PREF64 prefix/), '64:ff9b::1/96');
  await user.click(within(panel).getByRole('switch', { name: /^Custom RA DNS/ }));
  await user.type(within(panel).getByLabelText(/^RA DNS servers/), '1.1.1.1');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  expect(await within(panel).findByText('Expected 0, or 4 to 9000 seconds.')).toBeInTheDocument();
  expect(within(panel).getByText('Preferred lifetime cannot exceed valid lifetime.')).toBeInTheDocument();
  expect(within(panel).getByText('Host bits in the PREF64 prefix must be zero.')).toBeInTheDocument();
  expect(within(panel).getByText('Router advertisements carry IPv6 DNS servers only.')).toBeInTheDocument();

  // Fix values and save.
  await user.clear(within(panel).getByLabelText(/^Router lifetime/));
  await user.type(within(panel).getByLabelText(/^Router lifetime/), '1800');
  await user.clear(within(panel).getByLabelText(/^Preferred lifetime/));
  await user.type(within(panel).getByLabelText(/^Preferred lifetime/), '500');
  await user.clear(within(panel).getByLabelText(/^PREF64 prefix/));
  await user.type(within(panel).getByLabelText(/^PREF64 prefix/), '64:ff9b::/96');
  await user.clear(within(panel).getByLabelText(/^RA DNS servers/));
  await user.type(within(panel).getByLabelText(/^RA DNS servers/), 'fd00:53::53');
  await user.type(within(panel).getByLabelText(/^RA search domains/), 'home.arpa');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));

  await vi.waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      {
        op: 'replace',
        collection: 'segments',
        id: 'seg_lan',
        expectedVersion: '3',
        value: {
          ...lanSeg,
          addressing: {
            ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] },
            ipv6: {
              mode: 'static',
              addresses: ['fd00:1::1/64'],
              ra: {
                mode: 'assisted',
                priority: 'high',
                routerLifetime: 1800,
                validLifetime: 1000,
                preferredLifetime: 500,
                pref64: '64:ff9b::/96',
                dns: { servers: ['fd00:53::53'], searchDomains: ['home.arpa'] },
              },
            },
          },
        },
      },
    ],
  });
}, 30_000); // heavy, not racing: about 70 keystrokes through two saves take 6 s alone and near 15 s on a loaded runner

it('shows live offloads on Ethernet and saves the ones changed', async () => {
  const user = userEvent.setup();
  const sent = vi.fn<(init: RequestInit | undefined) => Response>(() => jsonResponse(200, { savedVersion: '8' }));
  const port = { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), offloads: { genericReceive: false, genericReceiveHardware: true } };
  routes({
    links: [port],
    findings: [],
    extra: {
      [`/api/v1/config/links/${lanPort}`]: { version: '4', value: port },
      '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
      '/api/v1/status/offloads': {
        items: [{
          interface: 'enp1s0',
          permanentAddress: '52:54:00:AA:BB:01',
          offloads: {
            genericReceive: { active: false, fixed: false, default: true },
            genericReceiveHardware: { active: false, fixed: true, default: false },
            largeReceive: { active: false, fixed: true, default: false },
            tcpSegmentation: { active: true, fixed: false, default: true },
            ntupleFilter: { active: false, fixed: false },
          },
        }],
      },
      'POST /api/v1/config/changes': sent,
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  const panel = await screen.findByRole('dialog');

  const rowOf = (label: RegExp) => within(panel).getByLabelText(label).closest('.offload-row') as HTMLElement;
  const liveCellOf = (label: RegExp) => rowOf(label).querySelector('.offload-live') as HTMLElement;
  const defaultOptionText = (label: RegExp) => (within(panel).getByLabelText(label) as HTMLSelectElement).options[0]?.textContent;

  // Wait for live offloads to render their badges, card defaults, and accessible descriptions.
  const lroSelect = within(panel).getByLabelText(/^Large receive \(LRO\)/);
  await vi.waitFor(() => expect(lroSelect).toBeDisabled());
  expect(rowOf(/^Large receive \(LRO\)/)).toHaveTextContent('Not configurable');
  expect(liveCellOf(/^Large receive \(LRO\)/)).toHaveTextContent(/^Current:\s*Off$/);
  expect(lroSelect).toHaveAccessibleDescription('Current: Off Not configurable');
  expect(defaultOptionText(/^Large receive \(LRO\)/)).toBe('Default (off)');
  expect(panel).not.toHaveTextContent('fixed by the device');

  // A non-configurable offload with an existing saved override stays enabled so the user can return it to Default.
  const groHwSelect = within(panel).getByLabelText(/^Hardware generic receive \(GRO-HW\)/);
  expect(groHwSelect).not.toBeDisabled();
  expect(rowOf(/^Hardware generic receive \(GRO-HW\)/)).toHaveTextContent('Not configurable');
  expect(liveCellOf(/^Hardware generic receive \(GRO-HW\)/)).toHaveTextContent(/^Current:\s*Off$/);
  expect(defaultOptionText(/^Hardware generic receive \(GRO-HW\)/)).toBe('Default (off)');

  // Overridden GRO runs Off now, while its card default is On.
  expect(liveCellOf(/^Generic receive \(GRO\)/)).toHaveTextContent(/^Current:\s*Off$/);
  expect(within(panel).getByLabelText(/^Generic receive \(GRO\)/)).toHaveAccessibleDescription('Current: Off');
  expect(defaultOptionText(/^Generic receive \(GRO\)/)).toBe('Default (on)');

  // TSO runs On now with card default On; n-tuple has unknown default so shows plain Default; unreported shows Not reported.
  expect(liveCellOf(/^TCP segmentation \(TSO\)/)).toHaveTextContent(/^Current:\s*On$/);
  expect(defaultOptionText(/^TCP segmentation \(TSO\)/)).toBe('Default (on)');
  expect(liveCellOf(/^N-tuple filters/)).toHaveTextContent(/^Current:\s*Off$/);
  expect(defaultOptionText(/^N-tuple filters/)).toBe('Default');
  expect(liveCellOf(/^Receive checksum/)).toHaveTextContent(/^Current:\s*Not reported$/);

  await user.selectOptions(within(panel).getByLabelText(/^Generic receive \(GRO\)/), 'default');
  await user.selectOptions(groHwSelect, 'default');
  await user.selectOptions(within(panel).getByLabelText(/^TCP segmentation \(TSO\)/), 'off');
  await user.click(within(panel).getByRole('button', { name: 'Save interface' }));
  await vi.waitFor(() => expect(sent).toHaveBeenCalled());
  expect(JSON.parse(String(sent.mock.calls[0][0]?.body))).toEqual({
    operations: [
      { op: 'replace', collection: 'links', id: lanPort, expectedVersion: '4', value: { ...ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01'), offloads: { tcpSegmentation: false } } },
    ],
  });
});

it('says when the device of a saved Ethernet link is not present or live offloads fail', async () => {
  const user = userEvent.setup();
  const port = ethernet(lanPort, 'LAN port', '52:54:00:aa:bb:01');
  routes({
    links: [port],
    findings: [],
    extra: {
      [`/api/v1/config/links/${lanPort}`]: { version: '4', value: port },
      '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
      '/api/v1/status/offloads': { items: [] },
    },
  });
  const { unmount } = render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  let panel = await screen.findByRole('dialog');
  expect(await within(panel).findByText('The device is not present: its live state is unknown.')).toBeInTheDocument();
  expect(panel.querySelector('.offload-live')).toBeNull();
  expect((within(panel).getByLabelText(/^TCP segmentation \(TSO\)/) as HTMLSelectElement).options[0]?.textContent).toBe('Default');
  unmount();

  routes({
    links: [port],
    findings: [],
    extra: {
      [`/api/v1/config/links/${lanPort}`]: { version: '4', value: port },
      '/api/v1/config/segments/seg_lan': { version: '6', value: { id: 'seg_lan', name: 'LAN', link: lanPort, zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } } },
      '/api/v1/status/offloads': () => jsonResponse(503, { error: { code: 'INVENTORY_UNAVAILABLE', message: 'ethtool failed.' } }),
    },
  });
  render(<InterfacesScreen api={new ApiClient()} session={writer} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Edit LAN port' }));
  panel = await screen.findByRole('dialog');
  expect(await within(panel).findByText(/Live offload state is unavailable: ethtool failed\./)).toBeInTheDocument();
  expect(panel.querySelector('.offload-live')).toBeNull();
  expect((within(panel).getByLabelText(/^TCP segmentation \(TSO\)/) as HTMLSelectElement).options[0]?.textContent).toBe('Default');
});
