// SPDX-License-Identifier: AGPL-3.0-or-later
import { MantineProvider } from '@mantine/core';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { badgeColor } from '../test/badge';
import { emptyFlow, emptyState, emptyTopology } from '../test/fleet';
import { api, type Device, type NetworkState, type TargetConfig, type VLANFlow, type VLANFlowVLAN } from './api';
import { FleetWorkspace } from './FleetWorkspace';

const device = (id: string, name: string): Device => ({
  id, name, driver: 'openwrt', target_id: `t-${id}`, role: 'switch', macs: [], firmware: {}, uptime_sec: 1, online: true, last_seen: '2026-01-01T00:00:00Z', capabilities: [], system_stats: {}, sensors: [],
});
const target = (id: string, name: string): TargetConfig => ({ id, name, driver: 'openwrt', endpoint: 'x', enabled: true, poll_interval: 60e9, version: '1' });
const vlan = (id: number, ...devices: string[]): VLANFlowVLAN => ({ id, name: `net${id}`, devices, reached: devices, gateways: [], access_ports: [], ssids: [], hops: [], clients: 0 });
const router = device('router', 'Router');
const attic = device('attic', 'Attic');
const reading = { target_id: 't-attic', device_ids: [] as string[], failed: false };
const failed = { ...reading, failed: true };
const flow: VLANFlow = { ...emptyFlow, vlans: [vlan(10, 'router'), vlan(20, 'router', 'attic')] };

async function open(path: string, state: Partial<NetworkState>, { targets = [target('t-attic', 'Attic')], flow: report = flow, canWrite = true }: { targets?: TargetConfig[]; flow?: VLANFlow; canWrite?: boolean } = {}) {
  cleanup();
  vi.spyOn(api, 'getState').mockResolvedValue({ ...emptyState, ...state });
  vi.spyOn(api, 'getTopology').mockResolvedValue(emptyTopology);
  vi.spyOn(api, 'getVLANFlow').mockResolvedValue(state.devices?.length ? report : emptyFlow);
  vi.spyOn(api, 'listTargets').mockResolvedValue(targets);
  vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response('{"items":[]}', { status: 200 })));
  render(
    <MantineProvider>
      <MemoryRouter initialEntries={[path]}><FleetWorkspace csrfToken="" canReadTargets={targets.length > 0} canWrite={canWrite} onSessionLost={() => {}} overview /></MemoryRouter>
    </MantineProvider>,
  );
  await screen.findByRole('heading', { level: 2 });
}

const allGood = /^(✓.*|Clean|All VLANs clean|All clear|All online|Healthy|None)$|^No .*(detected|observed|polled|discovered|reported)/;

describe('the pages while not every device was read', () => {
  const pages = ['/', '/network/topology', '/network/vlans', '/network/vlans/flow', '/network/devices', '/network/clients'];

  it.each(pages)('says on %s that all is well, or that there is nothing, only once all were read', async (path) => {
    await open(path, { devices: [router, attic] });
    if (path !== '/network/topology') expect(screen.queryAllByText(allGood).length).toBeGreaterThan(0);
    expect(screen.queryByText(/could not read|not checked|not fully|still reading|devices that were read/i)).not.toBeInTheDocument();
    for (const devices of [[], [router]]) for (const unread of [reading, failed]) {
      await open(path, { devices, unread: [unread] });
      expect(screen.getAllByText(unread.failed ? 'Could not read Attic.' : 'Still reading Attic. The pages fill in as they answer.')).toHaveLength(1);
      expect(screen.queryAllByText(allGood).map((e) => e.textContent)).toEqual([]);
    }
  });

  it.each(['/network/topology', '/network/vlans', '/network/vlans/flow', '/network/clients'])('says on %s why it is empty', async (path) => {
    await open(path, { unread: [reading] });
    expect(screen.getAllByText('Still reading the devices. This page fills in as they answer.').length).toBeGreaterThan(0);
    await open(path, { unread: [failed] });
    expect(screen.getAllByText('No device could be read.').length).toBeGreaterThan(0);
    // One failed, and another may still answer.
    await open(path, { unread: [failed, { ...reading, target_id: 'b' }] });
    expect(screen.queryByText('No device could be read.')).not.toBeInTheDocument();
    await open(path, { devices: [router], unread: [failed] }, { flow: emptyFlow });
    if (path !== '/network/topology') expect(screen.getAllByText('None found on the devices that were read.').length).toBeGreaterThan(0);
  });

  it('shows no number on the Overview that nothing was read for, and says what one counts', async () => {
    const value = (title: string) => within(screen.getByText(title).closest('button')!);
    await open('/', { unread: [reading] });
    for (const title of ['Devices online', 'Active clients', 'Topology links']) {
      expect(value(title).getByText('—')).toBeInTheDocument();
      expect(value(title).getByText('Not known yet')).toBeInTheDocument();
    }
    await open('/', { unread: [failed] });
    expect(value('Active clients').getByText('—')).toBeInTheDocument();
    expect(value('Active clients').getByText('Could not be read')).toBeInTheDocument();
    // That it does not answer is known.
    expect(value('Devices online').getByText('0 / 1')).toBeInTheDocument();
    expect(value('Devices online').getByText('1 offline')).toBeInTheDocument();
    await open('/', { devices: [router], unread: [reading] });
    expect(value('Active clients').getByText('0')).toBeInTheDocument();
    for (const title of ['Devices online', 'Active clients', 'Topology links']) expect(value(title).getByText('On the devices that were read')).toBeInTheDocument();
  });

  it('says once at the numbers of the VLANs that they are of the devices that were read', async () => {
    const note = 'On the devices that were read';
    const health = () => screen.getByText('VLAN health').closest('button')!;
    const old = { ...failed, device_ids: ['attic'] };
    await open('/', { devices: [router], unread: [reading] });
    expect(health()).toHaveTextContent(`2 VLANs traced${note}`);
    await open('/network/vlans', { devices: [router], unread: [reading] });
    expect(screen.getByText('Configured VLANs (2)').parentElement).toHaveTextContent(note);
    expect(screen.getAllByText(note)).toHaveLength(1);
    await open('/network/vlans/flow?vlan=10', { devices: [router], unread: [reading] });
    expect(screen.getAllByText(note)).toHaveLength(1);

    // Only at the VLANs that a failed device had when it was last read.
    await open('/network/vlans/flow?vlan=20', { devices: [router, attic], unread: [old] });
    expect(screen.getAllByText(note)).toHaveLength(1);
    await open('/network/vlans/flow?vlan=10', { devices: [router, attic], unread: [old] });
    expect(screen.queryByText(note)).not.toBeInTheDocument();

    // The clients count on the pages of the VLANs, and not for how many VLANs there are.
    const lacks = (part: 'clients' | 'segments' | 'vpns') => ({ devices: [router, attic], missing_parts: [{ target_id: 't-attic', parts: [part] }] });
    for (const path of ['/network/vlans', '/network/vlans/flow?vlan=10']) {
      for (const part of ['clients', 'segments'] as const) {
        await open(path, lacks(part));
        expect(screen.getAllByText(note)).toHaveLength(1);
      }
      await open(path, lacks('vpns'));
      expect(screen.queryByText(note)).not.toBeInTheDocument();
    }
    await open('/', lacks('clients'));
    expect(health()).toHaveTextContent(/2 VLANs traced$/);

    // Nothing can be read now.
    const none = { devices: [router, attic], unread: [old, { ...failed, target_id: 't-router', device_ids: ['router'] }] };
    await open('/', none);
    expect(health()).not.toHaveTextContent('traced');
    for (const path of ['/network/vlans', '/network/vlans/flow?vlan=10', '/network/vlans/flow?vlan=20']) {
      await open(path, none);
      expect(screen.queryByText(note)).not.toBeInTheDocument();
      expect(screen.queryByText('Could not be read')).not.toBeInTheDocument();
    }
    // All were read, and there is none.
    await open('/', {});
    expect(health()).toHaveTextContent('No VLAN flow report yet');
    // The empty table says it itself.
    await open('/network/vlans', { devices: [router], unread: [failed] }, { flow: emptyFlow });
    expect(screen.queryByText(note)).not.toBeInTheDocument();
  });

  it('gives a failed device more weight than one that is still being read, in amber', async () => {
    await open('/network/vlans', { devices: [router], unread: [reading] });
    expect(screen.getAllByText('Not checked yet').map((e) => badgeColor(e))).toEqual(['gray', 'gray']);
    await open('/network/vlans', { devices: [router], unread: [reading, { ...failed, target_id: 'b' }] });
    expect(screen.getAllByText('Not fully checked').map((e) => badgeColor(e))).toEqual(['yellow', 'yellow']);
    expect(screen.getByText('Could not read 1 device.')).toBeInTheDocument();
    expect(screen.getByText('Still reading Attic. The pages fill in as they answer.')).toBeInTheDocument();
  });

  it('takes away only the verdicts on what a failed device had when it was last read', async () => {
    const old = { ...failed, device_ids: ['attic'] };
    await open('/network/vlans', { devices: [router, attic], unread: [old] });
    const row = (name: string) => within(screen.getAllByText(name)[0].closest('tr')!);
    expect(row('net10').getByText('✓ Clean')).toBeInTheDocument();
    expect(row('net20').getByText('Not fully checked')).toBeInTheDocument();
    await open('/network/vlans/flow?vlan=10', { devices: [router, attic], unread: [old] });
    expect(screen.getByText('✓ Clean end-to-end')).toBeInTheDocument();
    expect(screen.getAllByText('No problems found so far')).toHaveLength(2);
    await open('/network/vlans/flow?vlan=20', { devices: [router, attic], unread: [old] });
    expect(screen.getByText('VLAN 20 is not fully checked. Could not read Attic.')).toBeInTheDocument();
    await open('/network/vlans/flow?vlan=20', { devices: [router], unread: [reading] });
    expect(screen.getByText('VLAN 20 is not checked yet. Still reading Attic.')).toBeInTheDocument();
    await open('/network/devices', { devices: [router, attic], unread: [old] });
    expect(row('Router').getByText('None')).toBeInTheDocument();
    expect(row('Attic').getByText('Not fully checked')).toBeInTheDocument();
  });

  // Its VLANs and zones come from what could not be read, so it is missing from the VLAN itself.
  it.each([
    ['its configuration', { unread: [{ ...failed, device_ids: ['attic'], partial: true }] }],
    ['its radios', { missing_parts: [{ target_id: 't-attic', parts: ['radios' as const] }] }],
    ['something in its last reading, and does not answer any more', { unread: [{ ...failed, device_ids: ['attic'], incomplete: true }] }],
    ['its networks', { missing_parts: [{ target_id: 't-attic', parts: ['segments' as const] }] }],
  ])('calls no VLAN clean, nor without a gateway, when a device lacks %s', async (_, lacking) => {
    const state = { devices: [router, attic], ...lacking };
    await open('/network/vlans', state);
    expect(screen.getAllByText('Not fully checked')).toHaveLength(2);
    expect(screen.queryByText('L2 only')).not.toBeInTheDocument();
    await open('/network/vlans/flow?vlan=10', state);
    expect(screen.queryByText(/clean|L2 only/i)).not.toBeInTheDocument();
    await open('/network/vlans/flow?mode=all', state);
    expect(screen.queryByText(/✓/)).not.toBeInTheDocument();
    await open('/', state);
    expect(screen.queryByText('Healthy')).not.toBeInTheDocument();
    await open('/network/vlans', { devices: [router, attic] });
    expect(screen.getAllByText('L2 only')).toHaveLength(2);
  });

  it.each([[reading, 'gray', 'NOT CHECKED YET', 'Not checked yet'], [failed, 'yellow', 'NOT FULLY CHECKED', 'Not fully checked']])('shows it in the drawing, the pills and the badges: %o', async (unread, color, drawn, words) => {
    await open('/network/vlans/flow?mode=all', { devices: [router], unread: [unread] });
    expect(badgeColor(screen.getByText('No problems found so far', { selector: '.mantine-Badge-label' }))).toBe(color);
    expect(screen.getAllByText(new RegExp(drawn))).toHaveLength(2);
    expect(screen.getAllByText(words, { selector: 'text' })).toHaveLength(2); // the cards of the devices
    expect(screen.queryByText(/✓/)).not.toBeInTheDocument();
    expect(screen.getAllByRole('img', { name: words })).toHaveLength(2);
    // A clock for what is being read, a warning sign for what failed.
    const notice = screen.getAllByRole('status').find((e) => /Attic/.test(e.textContent))!;
    expect(notice.querySelectorAll('circle')).toHaveLength(unread.failed ? 0 : 1);
    expect(notice.getAttribute('style')).toContain(`--mantine-color-${color}-light`);
    await open('/network/vlans/flow?vlan=20', { devices: [router], unread: [unread] });
    expect(screen.getAllByText(words, { selector: 'text' }).length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText('L2 transit')).not.toBeInTheDocument();
    await open('/', { devices: [router], unread: [unread] });
    const health = screen.getByText('VLAN health').closest('button')!;
    expect(health).toHaveTextContent(words);
    expect(health.innerHTML).not.toContain('green');
  });

  // It was read before, so the state has it, and nothing that can be read now.
  it('has no number, and nothing read, when the only device fails', async () => {
    const old = { devices: [{ ...attic, online: false }], unread: [{ ...failed, device_ids: ['attic'] }] };
    await open('/', old, { flow: emptyFlow });
    for (const title of ['Active clients', 'Topology links']) expect(screen.getByText(title).closest('button')).toHaveTextContent('—Could not be read');
    await open('/network/clients', old, { flow: emptyFlow });
    expect(screen.getByText('No device could be read.')).toBeInTheDocument();
    await open('/network/vlans', old, { flow: emptyFlow });
    expect(screen.getByText('Configured VLANs (—)')).toBeInTheDocument();
    await open('/network/vlans/flow', old, { flow: emptyFlow });
    expect(screen.getByText('All detected findings (—)')).toBeInTheDocument();
    await open('/network/topology', old, { flow: emptyFlow });
    expect(screen.getByText('— devices')).toBeInTheDocument();
    expect(screen.getByText('— links')).toBeInTheDocument();
  });

  it('counts a missing part only where it tells something', async () => {
    const lacks = (part: 'zones' | 'vpns' | 'clients') => ({ devices: [router, attic], missing_parts: [{ target_id: 't-attic', parts: [part] }] });
    await open('/network/vlans/flow?vlan=20', lacks('zones'));
    expect(screen.getByText('VLAN 20 is not fully checked. Could not read all of Attic.')).toBeInTheDocument();
    expect(screen.queryByText(/^Could not read/)).not.toBeInTheDocument(); // the notice of the parts says it
    await open('/network/vlans/flow?vlan=20', lacks('vpns'));
    expect(screen.getByText('✓ Clean end-to-end')).toBeInTheDocument();
    await open('/network/clients', lacks('clients'));
    expect(screen.getByText('None found on the devices that were read.')).toBeInTheDocument();
    await open('/', lacks('vpns'));
    expect(screen.queryByText('All clear')).not.toBeInTheDocument();
    expect(screen.getAllByText('Healthy')).toHaveLength(1); // the other device
    await open('/network/devices', lacks('vpns'));
    expect(screen.getAllByText('None')).toHaveLength(2);
  });

  it('says of the ports of one device whether that one was read', async () => {
    await open('/network/vlans', { devices: [router, attic], unread: [{ ...failed, device_ids: ['attic'] }] });
    const shows = async (name: string, text: string) => {
      await userEvent.click(screen.getByRole('combobox', { name: 'Filter matrix by device' }));
      fireEvent.click(await screen.findByText(name, { selector: '[role=option] span' }));
      expect(await screen.findByText(text)).toBeInTheDocument();
    };
    await shows('Attic', 'No device could be read.');
    await shows('Router', 'No ports with VLAN memberships reported.');
  });

  // Solved from the devices as they were, they may lack one that the state already calls read.
  it('reads the state before what is solved from it', async () => {
    const order: string[] = [];
    await open('/network/vlans', { devices: [router] });
    cleanup();
    vi.mocked(api.getState).mockImplementation(async () => { await Promise.resolve(); order.push('state'); return { ...emptyState, devices: [router] }; });
    vi.mocked(api.getVLANFlow).mockImplementation(async () => { order.push('flow'); return flow; });
    vi.mocked(api.getTopology).mockImplementation(async () => { order.push('topology'); return emptyTopology; });
    render(<MantineProvider><MemoryRouter initialEntries={['/network/vlans']}><FleetWorkspace csrfToken="" canReadTargets canWrite onSessionLost={() => {}} overview /></MemoryRouter></MantineProvider>);
    await screen.findByRole('heading', { level: 2 });
    expect(order[0]).toBe('state');
  });

  it('always shows a problem that was found', async () => {
    const finding = { kind: 'leak' as const, severity: 'crit' as const, vlans: [20], edge_id: 'e', device_id: 'router', link: 'a', peer_id: 'attic', peer_link: 'b', stranded: [], message: 'Leaks.' };
    await open('/network/vlans', { devices: [router], unread: [failed] }, { flow: { ...flow, findings: [finding] } });
    expect(screen.getByText('⚠ Leak')).toBeInTheDocument();
    await open('/', { devices: [router], unread: [failed] }, { flow: { ...flow, findings: [finding] } });
    expect(screen.getByText('1 issue')).toBeInTheDocument();
  });

  it('calls no link to a failed device carried, and says which device alone reports a link', async () => {
    const hop = { edge_id: 'e', from_id: 'router', from_link: 'a', to_id: 'attic', to_link: 'b', from_mode: 'tagged' as const, to_mode: 'tagged' as const, from_tagged: [], to_tagged: [], state: 'carried' as const, kind: 'ethernet' as const };
    const report = { ...flow, vlans: [{ ...vlan(20, 'router', 'attic'), hops: [hop] }] } as unknown as VLANFlow;
    const show = async (unread: NetworkState['unread'], reported_by?: string) => {
      const topology = { ...emptyTopology, nodes: [router, attic].map(({ id, name }) => ({ id, label: name, kind: 'device', online: true })), edges: [{ id: 'e', from_id: 'router', from_link: 'a', to_id: 'attic', to_link: 'b', kind: 'ethernet', evidence: 'lldp', confidence: 1, reported_by, member_links: [] }] };
      await open('/network/devices', {});
      vi.spyOn(api, 'getTopology');
      cleanup();
      vi.mocked(api.getState).mockResolvedValue({ ...emptyState, devices: [router, attic], unread });
      vi.mocked(api.getVLANFlow).mockResolvedValue(report);
      vi.mocked(api.getTopology).mockResolvedValue(topology as never);
      render(<MantineProvider><MemoryRouter initialEntries={['/network/topology']}><FleetWorkspace csrfToken="" canReadTargets canWrite onSessionLost={() => {}} overview /></MemoryRouter></MantineProvider>);
      fireEvent.click(await screen.findByRole('button', { name: /Inspect link/ }));
    };
    await show([]);
    expect(screen.getByText(/· carried/)).toBeInTheDocument();
    expect(screen.queryByText(/^Only/)).not.toBeInTheDocument();
    await show([{ ...failed, device_ids: ['attic'] }], 'router');
    expect(screen.getByText(`Only ${router.name} reports this link.`)).toBeInTheDocument();
    expect(screen.getByText(/· unverified/)).toBeInTheDocument();
  });
});

describe('the notice of the devices that were not read', () => {
  const unread = (ids: string[]) => ids.map((id) => ({ target_id: id, device_ids: [], failed: true }));
  const named = ['A', 'B', 'C', 'D', 'E'].map((name) => target(name.toLowerCase(), name));

  it('names up to three devices, and else counts the rest and leads to the list', async () => {
    await open('/network/clients', { devices: [router], unread: unread(['a', 'b', 'c']) }, { targets: named });
    expect(screen.getByText('Could not read A, B, and C.')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'See all on Devices' })).not.toBeInTheDocument();
    await open('/network/clients', { devices: [router], unread: unread(['a', 'b', 'c', 'd', 'e']) }, { targets: named });
    expect(screen.getByText('Could not read A, B, C and 2 more.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'See all on Devices' })).toHaveAttribute('href', '/network/devices');
  });

  // The engine does not say how a device is called to whoever may not list them.
  it('counts the devices that this account may not know by name', async () => {
    await open('/network/clients', { devices: [router], unread: [{ ...failed, target_id: 't-router', device_ids: ['router'] }, ...unread(['x', 'y'])] }, { targets: [] });
    expect(screen.getByText('Could not read Router and 2 more.')).toBeInTheDocument();
  });

  it.each([
    ['for a day', '2025-12-31T00:00:00Z', {}, true],
    ['for less than a day', '2025-12-31T00:00:01Z', {}, false],
    ['for a day, but is this firewall itself', '2025-12-31T00:00:00Z', { version: undefined }, false],
    ['for a day, but not to who may not change it', '2025-12-31T00:00:00Z', {}, false, false],
  ])('says how to be rid of a device that fails %s', async (_, failing_since, own, says, canWrite = true) => {
    const report = { ...flow, generated_at: '2026-01-01T00:00:00Z' };
    await open('/network/clients', { devices: [router], unread: [{ ...failed, failing_since }] }, { targets: [{ ...target('t-attic', 'Attic'), ...own }], flow: report, canWrite });
    expect(screen.getByText(/^Could not read Attic\./).textContent).toBe(`Could not read Attic.${says ? ' Turn it off on Devices if it is gone.' : ''}`);
  });
});
