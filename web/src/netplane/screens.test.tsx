// SPDX-License-Identifier: AGPL-3.0-or-later
import { createTheme, MantineProvider } from '@mantine/core';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ComponentProps, ReactNode } from 'react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi, onTestFinished } from 'vitest';
import { api } from './api';
import type { Device, DiagnosticResult, Link, NetplaneEvent, NetworkState, TargetConfig, TopologyEdge, VLANFlow, VLANFlowFinding, VLANFlowHop } from './api';
import { App } from './App';
import { PortFaceplate } from './components/PortFaceplate';
import { TopologyView } from './components/TopologyView';
import { VlanFlowCanvas } from './components/VlanFlowCanvas';
import { FindingCallout } from './components/ui';
import { DiagnosticsScreen } from './screens/DiagnosticsScreen';
import { OverviewScreen } from './screens/OverviewScreen';
import { VlanFlowScreen } from './screens/VlanFlowScreen';
import { VlansScreen } from './screens/VlansScreen';
import { vlanFlowPath } from './routing';
import { computeAllVlansLayout } from './vlanFlowLayout';
import { findingKey } from './vlanUtils';
import { badgeColor } from '../test/badge';
import { emptyFlow, emptyState, emptyTopology } from '../test/fleet';
import { formatTimestamp, setTimeZone } from '../timezone';

const testTheme = createTheme({ primaryColor: 'teal', defaultRadius: 'sm' });

function wrap(ui: ReactNode, path = '/') {
  return render(
    <MantineProvider theme={testTheme}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </MantineProvider>,
  );
}

const device: Device = {
  id: 'sw1',
  driver: 'openwrt',
  target_id: 't1',
  name: 'Switch',
  role: 'switch',
  macs: [],
  firmware: {},
  uptime_sec: 1,
  online: true,
  last_seen: '2026-01-01T00:00:00Z',
  capabilities: [],
  system_stats: {},
  sensors: [],
};

describe('OverviewScreen', () => {
  it('shows VLAN health as unavailable until a flow report loads', () => {
    wrap(
      <OverviewScreen state={emptyState} topology={null} flow={null} events={[]} sseConnected devicesById={new Map()} />,
    );
    expect(screen.getByText('Unavailable')).toBeInTheDocument();
    expect(screen.queryByText('Clean')).not.toBeInTheDocument();
    expect(screen.queryByText('All clear')).not.toBeInTheDocument();
  });

  it('renders the keyed summary of an event', () => {
    wrap(<OverviewScreen state={emptyState} topology={null} flow={null} events={[linkDown]} sseConnected devicesById={new Map()} />);
    expect(screen.getByText('Link sw1/lan1 went down')).toBeInTheDocument();
  });

  it('renders no summary for an event whose text is empty', () => {
    const silent = { ...linkDown, type: 'link.up', summary: { message: '  ' } };
    wrap(<OverviewScreen state={emptyState} topology={null} flow={null} events={[silent]} sseConnected devicesById={new Map()} />);
    expect([...document.querySelectorAll('p')].filter((p) => !p.textContent?.trim())).toHaveLength(0);
  });

  it('calls nothing clean or online before a device was read', () => {
    wrap(<OverviewScreen state={emptyState} topology={emptyTopology} flow={emptyFlow} events={[]} sseConnected devicesById={new Map()} />);
    expect(screen.getByText('No devices polled yet.')).toBeInTheDocument();
    for (const text of ['Clean', 'All clear', 'All online', /updated/]) expect(screen.queryByText(text)).not.toBeInTheDocument();
  });

  it('says when the oldest reading it shows was made, not when the report was', () => {
    setTimeZone('Europe/Amsterdam');
    onTestFinished(() => setTimeZone('local'));
    const at = (id: string, last_seen: string, online = true) => ({ ...device, id, name: id, online, last_seen });
    const devices = [at('new', '2025-12-31T09:00:00Z'), at('old', '2025-12-31T03:00:00Z'), at('gone', '2025-01-01T00:00:00Z', false)];
    wrap(<OverviewScreen state={{ ...emptyState, devices }} topology={emptyTopology} flow={emptyFlow} events={[]} sseConnected devicesById={new Map()} />);
    expect(screen.getByRole('heading', { name: 'Overview' }).parentElement).toHaveTextContent(`updated ${formatTimestamp('2025-12-31T03:00:00Z', 'Europe/Amsterdam')}`);
  });

  it('reports a loaded report without findings as clean', () => {
    wrap(
      <OverviewScreen
        state={{ ...emptyState, devices: [device] }}
        topology={null}
        flow={emptyFlow}
        events={[]}
        sseConnected
        devicesById={new Map()}
      />,
    );
    expect(screen.getByText('Clean')).toBeInTheDocument();
    expect(screen.getByText('All clear')).toBeInTheDocument();
  });

  it.each([
    ['with a VLAN report', emptyFlow, 'No problems found, but some readings are not up to date.'],
    ['before the VLAN report', null, 'No problems found, but some readings are not up to date. VLAN flow analysis is not available yet.'],
  ])('does not call it all clear while readings are missing, %s', (_, flow, line) => {
    wrap(
      <OverviewScreen
        state={{ ...emptyState, devices: [device], missing_parts: [{ target_id: 't1', parts: ['fdb'] }] }}
        topology={null}
        flow={flow}
        events={[]}
        sseConnected
        devicesById={new Map()}
      />,
    );
    expect(badgeColor(screen.getByText('Some readings not up to date'))).toBe('gray');
    expect(screen.getByText(line)).toBeInTheDocument();
    expect(screen.getByText(flow ? 'No problems found' : 'Unavailable').getAttribute('style')).toContain('dimmed');
    for (const text of ['All clear', 'Clean']) expect(screen.queryByText(text)).not.toBeInTheDocument();
  });
});

// Keyed texts: each fallback message differs from the catalog's English, so the test sees the key rendered.
const linkDown: NetplaneEvent = {
  id: 'e1',
  type: 'link.down',
  severity: 'warn',
  timestamp: '2026-01-01T00:00:00Z',
  summary: { message: 'fallback', key: 'netplane.events.linkDown', params: { device: 'sw1', link: 'lan1' } },
};

describe('DiagnosticsScreen', () => {
  it('shows the last result alone, with keyed texts, and nothing for an empty text', async () => {
    const run: DiagnosticResult = {
      id: 'r1',
      kind: 'traceroute',
      target: 'example.com',
      ok: false,
      started_at: '2026-01-01T00:00:00Z',
      duration_ms: 5,
      summary: { message: 'fallback', key: 'netplane.diagnostics.tracerouteNotReached', params: { host: 'example.com', destination: '192.0.2.1', count: 1 } },
      error: { message: 'fallback', key: 'common.detail', params: { detail: 'traceroute: sendto: Network unreachable' } },
    };
    const blank: DiagnosticResult = { ...run, id: 'r2', kind: 'ping', summary: { message: '   ' }, error: { message: 'x', key: 'common.detail', params: { detail: '  ' } } };
    const silent = { ...linkDown, id: 'e2', type: 'link.up', summary: { message: '  ' } };
    const runDiagnostic = vi.spyOn(api, 'runDiagnostic').mockResolvedValueOnce(run).mockResolvedValueOnce(blank).mockRejectedValueOnce(new Error('HTTP 502'));
    wrap(<DiagnosticsScreen devices={[]} events={[linkDown, silent]} sseConnected />);
    fireEvent.change(screen.getByLabelText('Target (MAC, IP, or hostname)'), { target: { value: 'example.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('example.com (192.0.2.1) not reached within 1 hop')).toBeInTheDocument();
    expect(screen.getByText('traceroute: sendto: Network unreachable')).toBeInTheDocument();
    expect(screen.getByText('Link sw1/lan1 went down')).toBeInTheDocument();
    expect(screen.queryByText('fallback')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('ping · example.com')).toBeInTheDocument();
    expect(screen.queryByText('traceroute · example.com')).not.toBeInTheDocument();
    // An empty text renders no element: the blank run's card holds only its header, the silent event's its time.
    expect([...document.querySelectorAll('p')].filter((p) => !p.textContent?.trim())).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('HTTP 502')).toBeInTheDocument();
    expect(screen.queryByText('ping · example.com')).not.toBeInTheDocument();
    expect(runDiagnostic).toHaveBeenCalledTimes(3);
  });

  // Another operator points the target at another device, which is read under the same id and name.
  it('runs on the chosen device or asks to choose again', async () => {
    const runDiagnostic = vi.spyOn(api, 'runDiagnostic').mockRejectedValue(new Error('refused'));
    const screenOf = (version?: string) => (
      <MantineProvider>
        <DiagnosticsScreen devices={version ? [{ ...device, capabilities: ['cap:diag_ping'], target_version: version }] : []} events={[]} sseConnected />
      </MantineProvider>
    );
    const choose = (label: string, option: string) => {
      fireEvent.click(screen.getByRole('combobox', { name: label }));
      fireEvent.click(screen.getByText(option)); // by text: a list that is opened again stays hidden in jsdom
    };
    const { rerender } = render(screenOf('4'));
    choose('Type', 'Device ping');
    fireEvent.change(screen.getByLabelText('Target (IP or hostname)'), { target: { value: '192.0.2.1' } });
    choose('Device', 'Switch (openwrt)');
    const run = screen.getByRole('button', { name: 'Run' });
    fireEvent.click(run);
    expect(await screen.findByText('refused')).toBeInTheDocument();
    expect(runDiagnostic).toHaveBeenLastCalledWith(expect.objectContaining({ device_id: device.id, target_version: '4' }));

    rerender(screenOf()); // not read yet, which says nothing of a change
    expect(run).toBeDisabled();
    expect(screen.queryByText(/Choose it again/)).not.toBeInTheDocument();
    rerender(screenOf('5'));
    expect(screen.getByText('The device was changed since you chose it. Choose it again.')).toBeInTheDocument();
    expect(run).toBeDisabled();
    fireEvent.keyDown(screen.getByLabelText('Target (IP or hostname)'), { key: 'Enter' });
    expect(runDiagnostic).toHaveBeenCalledTimes(1);

    choose('Device', 'Switch (openwrt)');
    for (const old of [/Choose it again/, 'refused']) expect(screen.queryByText(old)).not.toBeInTheDocument();
    fireEvent.click(run);
    await waitFor(() => expect(runDiagnostic).toHaveBeenLastCalledWith(expect.objectContaining({ target_version: '5' })));
  });
});

describe('FindingCallout', () => {
  const finding: VLANFlowFinding = {
    kind: 'dead_end',
    severity: 'warn',
    vlans: [],
    edge_id: 'e1',
    device_id: 'sw1',
    link: 'p1',
    peer_id: 'sw2',
    peer_link: 'p2',
    message: 'VLAN stops here',
    stranded: [],
  };

  it('runs onAction without a title, even with no VLAN to trace', () => {
    const onAction = vi.fn();
    wrap(<FindingCallout finding={finding} actionLabel="Select" onAction={onAction} />);
    fireEvent.click(screen.getByRole('button', { name: 'Select' }));
    expect(onAction).toHaveBeenCalledOnce();
  });

  it('falls back to the trace link without onAction', () => {
    wrap(<FindingCallout finding={{ ...finding, vlans: [20] }} actionLabel="Trace" />);
    expect(screen.getByRole('link', { name: 'Trace' }).getAttribute('href')).toContain('vlan=20');
  });
});

describe('VlanFlowScreen', () => {
  const vlan = (id: number) => ({
    id,
    gateways: [],
    devices: [],
    reached: [],
    hops: [],
    access_ports: [],
    ssids: [],
    clients: 0,
  });
  const finding20: VLANFlowFinding = {
    kind: 'dead_end',
    severity: 'warn',
    vlans: [20],
    edge_id: 'e1',
    device_id: 'sw1',
    link: 'p1',
    peer_id: 'sw2',
    peer_link: 'p2',
    message: 'VLAN 20 stops here',
    stranded: [],
  };
  const flow = { generated_at: '2026-01-01T00:00:00Z', vlans: [vlan(10), vlan(20)], findings: [finding20] };
  const renderAt = (vlanId: number) =>
    wrap(
      <VlanFlowScreen
        flow={flow}
        state={null}
        topology={null}
        devicesById={new Map()}
        vlansById={new Map(flow.vlans.map((v) => [v.id, v]))}
        vlanColors={new Map()}
      />,
      vlanFlowPath({ mode: 'single', vlanId, findingKey: findingKey(finding20) }),
    );

  it('ignores a finding URL param for another VLAN in single mode', () => {
    renderAt(10);
    expect(screen.queryByText('Consequence')).not.toBeInTheDocument();
  });

  it('shows the finding when it belongs to the selected VLAN', () => {
    renderAt(20);
    expect(screen.getByText('Consequence')).toBeInTheDocument();
    // Its row in the list says so in words, not only by its colour.
    expect(screen.getByRole('button', { name: /↔/, pressed: true })).toBeInTheDocument();
  });
});

describe('PortFaceplate', () => {
  const port = (pvid: number, extra: Partial<Link> = {}): Link => ({
    device_id: 'sw1',
    index: 1,
    if_name: 'lan1',
    admin_up: true,
    link_up: true,
    oper_state: 'up',
    speed_mbps: 1000,
    media: 'copper',
    is_fiber: false,
    pvid,
    tagged_vlans: [],
    ...extra,
  });
  const faceplate = (links: Link[], extra: Partial<ComponentProps<typeof PortFaceplate>> = {}) => (
    <PortFaceplate
      device={device}
      links={links}
      lagGroups={[]}
      flow={null}
      state={null}
      topology={null}
      devicesById={new Map()}
      vlansById={new Map()}
      vlanColors={new Map()}
      selectedPort={null}
      onSelectPort={() => {}}
      onOpenDevice={() => {}}
      onOpenVlanFlow={() => {}}
      {...extra}
    />
  );

  const four = [1, 2, 3, 4].map((index) => port(10, { index, if_name: `lan${index}` }));
  const lag2 = { device_id: 'sw1', id: 'bond0', name: 'lag2', mode: 'lacp', member_links: ['lan8', 'lan3', 'lan4'], link_up: true, speed_mbps: 2000 };
  const pressed = () => screen.queryAllByRole('button', { pressed: true, name: /^lan/ }).map((tile) => tile.querySelector('.np-port-name')?.textContent);

  it('shows a port of the group that was asked for, and says so', () => {
    wrap(faceplate(four, { lagGroups: [lag2], selectedPort: 'lag2' }));
    expect(pressed()).toEqual(['lan3']);
    expect(screen.getByRole('status')).toHaveTextContent('lag2 is a group of lan8, lan3, and lan4. Showing lan3.');
  });

  it('shows no other port for one that the device does not have', () => {
    wrap(faceplate(four, { lagGroups: [lag2], selectedPort: 'lan9' }));
    expect(pressed()).toEqual([]);
    expect(screen.queryByText('On this port')).not.toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(`${device.name} has no port named lan9. Choose a port above.`);
  });

  it.each([[null, 'lan1'], ['lan2', 'lan2']])('says nothing about the port when %s is asked for', (selectedPort, shown) => {
    wrap(faceplate(four, { lagGroups: [lag2], selectedPort }));
    expect(pressed()).toEqual([shown]);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  const laptop = { id: 'e1', from_id: 'sw1', from_link: 'lan1', to_id: 'client:02:00:00:00:00:01', kind: 'wired', evidence: 'fdb_unique', confidence: 0.9, member_links: [] };
  const topology = {
    generated_at: '2026-01-01T00:00:00Z',
    root_ids: ['sw1'],
    nodes: [{ id: 'client:02:00:00:00:00:01', kind: 'client' as const, label: 'laptop', online: true }],
    edges: [laptop],
  };

  const onPort = () => screen.getAllByRole('listitem').map((item) => item.textContent);
  const clients = (names: string[]) => ({
    ...topology,
    nodes: names.map((label) => ({ id: `client:${label}`, kind: 'client' as const, label, online: true })),
    edges: names.map((label) => ({ ...laptop, id: `e-${label}`, to_id: `client:${label}` })),
  });

  it('names three on a port, and the first two of more until the rest is asked for', () => {
    const { rerender } = wrap(faceplate(four, { topology: clients(['tv', 'cam 10', 'cam 9']) }));
    expect(onPort()).toEqual(['cam 9', 'cam 10', 'tv']);
    expect(screen.queryByRole('button', { name: /^Show/ })).not.toBeInTheDocument();
    const show = (extra: Partial<ComponentProps<typeof PortFaceplate>> = {}) => rerender(
      <MantineProvider theme={testTheme}><MemoryRouter>{faceplate(four, { topology: clients(['tv', 'cam 10', 'cam 9', 'zither']), ...extra })}</MemoryRouter></MantineProvider>,
    );
    show();
    expect(onPort()).toEqual(['cam 9', 'cam 10']);
    fireEvent.click(screen.getByRole('button', { name: 'Show 2 more', expanded: false }));
    expect(onPort()).toEqual(['cam 9', 'cam 10', 'tv', 'zither']);
    fireEvent.click(screen.getByRole('button', { name: 'Show fewer', expanded: true }));
    expect(onPort()).toEqual(['cam 9', 'cam 10']);
    // Another port starts folded.
    fireEvent.click(screen.getByRole('button', { name: 'Show 2 more' }));
    show({ selectedPort: 'lan2' });
    show();
    expect(onPort()).toEqual(['cam 9', 'cam 10']);
  });

  it('names a connected client, which has no page to open', () => {
    wrap(faceplate(four, { topology, devicesById: new Map([['sw1', device]]) }));
    expect(screen.getByRole('list', { name: 'On this port' })).toHaveTextContent(/^laptop$/);
    expect(screen.queryByRole('button', { name: /laptop|client:/ })).not.toBeInTheDocument();
  });

  it('does not take the SSID of a wireless client for a port', () => {
    wrap(faceplate(four, { topology: { ...topology, edges: [{ ...laptop, kind: 'wireless_client' }] } }));
    expect(screen.getByText('Access / endpoint')).toBeInTheDocument();
  });

  it('opens the device on a port, and names the client behind it, too', () => {
    const uplink = { ...laptop, id: 'e2', from_id: 'sw2', from_link: 'lag7', to_id: 'sw1', to_link: 'lan1', evidence: 'lldp' };
    const onOpenDevice = vi.fn();
    wrap(faceplate(four, { onOpenDevice, topology: { ...topology, edges: [laptop, uplink] }, devicesById: new Map([['sw1', device], ['sw2', { ...device, id: 'sw2', name: 'Attic' }]]) }));
    fireEvent.click(screen.getByRole('button', { name: /^Attic:lag7/ }));
    expect(onOpenDevice).toHaveBeenCalledWith('sw2', 'lag7');
    expect(onPort()).toEqual([expect.stringMatching(/^Attic:lag7/), 'laptop']);
  });

  it('says that a port leads to an endpoint only once the topology is known', () => {
    const { rerender } = wrap(faceplate([port(10, { label: 'office' })]));
    expect(screen.queryByText('Access / endpoint')).not.toBeInTheDocument();
    expect(screen.getByText('On this port').parentElement).toHaveTextContent('On this port—');
    rerender(<MantineProvider theme={testTheme}><MemoryRouter>{faceplate([port(10, { label: 'office' })], { topology: emptyTopology })}</MemoryRouter></MantineProvider>);
    expect(screen.getByText('Access / endpoint')).toBeInTheDocument();
  });

  it('finds the peer of a group\'s port, whose link names the group', () => {
    const trunk = { ...laptop, from_link: 'lag2', to_id: 'sw2', to_link: 'lag7', evidence: 'lldp' };
    wrap(faceplate(four, { lagGroups: [lag2], selectedPort: 'lan4', topology: { ...topology, edges: [trunk] }, devicesById: new Map([['sw1', device], ['sw2', { ...device, id: 'sw2', name: 'Attic' }]]) }));
    expect(screen.getByRole('button', { name: /^Attic:lag7/ })).toBeInTheDocument();
  });

  it('marks each port of a group whose finding names the group, and no other', () => {
    const dead: VLANFlowFinding = { kind: 'dead_end', severity: 'warn', vlans: [10], edge_id: 'e1', device_id: 'sw1', link: 'lag2', peer_id: 'sw2', peer_link: 'p2', message: 'VLAN 10 stops here', stranded: [] };
    wrap(faceplate(four, { lagGroups: [lag2], selectedPort: 'lan4', flow: { ...emptyFlow, findings: [dead] } }));
    expect(screen.getAllByRole('button').filter((button) => button.textContent?.includes('⚠')).map((button) => button.querySelector('.np-port-name')?.textContent)).toEqual(['lan3', 'lan4']);
    // The port that is open says which.
    expect(screen.getAllByText(/VLAN 10 stops here/)).not.toHaveLength(0);
    expect(screen.getByText('LAG: lag2')).toBeInTheDocument();
  });

  it('lists the ports of a group with its finding in the table of ports, and none on a port of another device', () => {
    const finding: VLANFlowFinding = { kind: 'dead_end', severity: 'warn', vlans: [10], edge_id: 'e1', device_id: 'sw1', link: 'lag2', peer_id: 'sw2', peer_link: 'p2', message: 'VLAN 10 stops here', stranded: [] };
    const none = { pvid: undefined };
    // Another device has ports of the same names.
    const links = [port(20, { device_id: 'sw3', if_name: 'lan3' }), port(20, { device_id: 'sw3', if_name: 'lag2' }), port(10), port(0, { if_name: 'lag2', tagged_vlans: [10], ...none }), ...['lan3', 'lan4'].map((if_name) => port(0, { if_name, ...none }))];
    wrap(
      <VlansScreen
        flow={{ ...emptyFlow, vlans: [{ id: 10, name: 'Office', gateways: [], devices: [], reached: [], hops: [], access_ports: [], ssids: [], clients: 0 }], findings: [finding] }}
        state={{ ...emptyState, links, lag_groups: [lag2] }}
        devicesById={new Map([['sw1', device], ['sw3', { ...device, id: 'sw3', name: 'Attic' }]])}
        vlanColors={new Map()}
      />,
    );
    const rows = () => screen.getAllByRole('row').map((row) => row.textContent).filter((text) => text?.includes(':la'));
    const marked = ['Switch:lag2upT ⊘', 'Switch:lan3lag2upT ⊘', 'Switch:lan4lag2upT ⊘'];
    expect(rows()).toEqual(['Attic:lan3up·', 'Attic:lag2up·', 'Switch:lan1upU', ...marked]);
    expect(screen.getAllByTitle('VLAN 10 stops here')).toHaveLength(3);
    fireEvent.click(screen.getByRole('switch', { name: 'Anomalies only' }));
    expect(rows()).toEqual(marked);
  });

  it('clears the VLAN highlight when a refresh removes that VLAN', () => {
    const { rerender } = wrap(faceplate([port(20)]));
    fireEvent.click(screen.getByRole('button', { name: '20' }));
    expect(screen.getByRole('button', { name: '20' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: 'None' })).toHaveAttribute('aria-pressed', 'false');

    rerender(
      <MantineProvider theme={testTheme}>
        <MemoryRouter>{faceplate([port(10)])}</MemoryRouter>
      </MantineProvider>,
    );
    expect(screen.getByRole('button', { name: 'None' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('names a port as it is configured, keeping its device name in the tooltip', async () => {
    wrap(faceplate([port(10, { label: 'office' }), port(10, { index: 2, if_name: 'lan2' })]));
    expect(screen.getByRole('button', { name: /^office/ })).toBeInTheDocument();
    // Seen, the tile is the user's name; heard, it keeps the device's too, as names a user gives can repeat.
    expect(screen.getByRole('button', { name: /^office/ }).querySelector('.np-port-name')).toHaveTextContent(/^office$/);
    expect(screen.getByRole('button', { name: /^office/ })).toHaveAccessibleName(/^officelan1/);
    expect(screen.getByRole('button', { name: /^lan2/ })).toBeInTheDocument();
    fireEvent.mouseEnter(screen.getByRole('button', { name: /^office/ }));
    expect(await screen.findByText(/^lan1 \(copper\) — office/)).toBeInTheDocument();
  });

  const counters = { rx_bytes: 1, tx_bytes: 1, rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0 };

  it('shows every hardware counter a port reports', () => {
    wrap(faceplate([port(10, {
      counters: { ...counters, rx_pause: 1, tx_pause: 2, tx_collisions: 1234, late_collisions: 4, rx_fragments: 5, rx_jabbers: 6, symbol_errors: 7 },
    })]));
    expect(screen.getByText('Since start-up:')).toBeInTheDocument();
    for (const text of [
      'Pause frames received 1',
      'Pause frames sent 2',
      'Collisions 1,234',
      'Late collisions 4',
      'Damaged short frames 5',
      'Damaged long frames 6',
      'Signal errors 7',
    ]) expect(screen.getByText(text)).toBeInTheDocument();
    // One hint for the counters that point to the same thing.
    expect(screen.getAllByText(/cannot keep up/)).toHaveLength(1);
    expect(screen.getAllByText(/same speed and duplex/)).toHaveLength(1);
    expect(screen.getAllByText(/usually point to the cable/)).toHaveLength(1);
  });

  it.each([
    ['rx_pause', /cannot keep up/],
    ['tx_pause', /cannot keep up/],
    ['tx_collisions', /same speed and duplex/],
    ['late_collisions', /same speed and duplex/],
    ['rx_fragments', /usually point to the cable/],
    ['rx_jabbers', /usually point to the cable/],
    ['symbol_errors', /usually point to the cable/],
  ])('says what %s points to, and nothing else', (name, hint) => {
    wrap(faceplate([port(10, { counters: { ...counters, [name]: 1 } })]));
    const hints = [/cannot keep up/, /same speed and duplex/, /usually point to the cable/];
    expect(hints.filter((h) => screen.queryByText(h)).map(String)).toEqual([String(hint)]);
  });

  it('explains no hardware counter at 0 and leaves out one the device does not report', () => {
    wrap(faceplate([port(10, { counters: { ...counters, rx_pause: 0 } })]));
    expect(screen.getByText('Pause frames received 0')).toBeInTheDocument();
    expect(screen.queryByText(/cannot keep up/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Pause frames sent/)).not.toBeInTheDocument();
  });

  it('shows nothing of the hardware counters for a port without them', () => {
    wrap(faceplate([port(10, { counters })]));
    expect(screen.getByText('Err: 0 · Drop: 0')).toBeInTheDocument();
    expect(screen.queryByText('Since start-up:')).not.toBeInTheDocument();
  });

  it('shows a missing PoE draw as unknown, not 0 W', () => {
    wrap(faceplate([port(10, { poe: { supported: true, enabled: true } })]));
    expect(screen.getByText(/PoE —/)).toBeInTheDocument();
    expect(screen.queryByText(/PoE 0\.0W/)).not.toBeInTheDocument();
  });
});

describe('TopologyView', () => {
  const node = (id: string) => ({ id, kind: 'device' as const, label: id, online: true });
  const edge = (id: string, from: string, to: string): TopologyEdge => ({
    id,
    from_id: from,
    from_link: `${id}a`,
    to_id: to,
    to_link: `${id}b`,
    kind: 'ethernet',
    evidence: 'lldp',
    confidence: 1,
    member_links: [],
  });
  const hop = (edgeId: string, from: string, to: string) => ({
    edge_id: edgeId,
    from_id: from,
    to_id: to,
    kind: 'ethernet',
    from_mode: 'tagged' as const,
    to_mode: 'tagged' as const,
    state: 'carried' as const,
    from_tagged: [10],
    to_tagged: [10],
  });
  // Two roots put both devices on one layer, so their parallel links arch side by side.
  const graph = {
    generated_at: '2026-01-01T00:00:00Z',
    root_ids: ['a', 'b'],
    nodes: [node('a'), node('b')],
    edges: [edge('e1', 'a', 'b'), edge('e2', 'a', 'b')],
  };
  const flow = {
    generated_at: '2026-01-01T00:00:00Z',
    vlans: [
      {
        id: 10,
        gateways: [],
        devices: ['a', 'b'],
        reached: [],
        hops: [hop('e1', 'a', 'b'), hop('e2', 'a', 'b')],
        access_ports: [],
        ssids: [],
        clients: 0,
      },
    ],
    findings: [],
  };
  const renderView = () =>
    wrap(
      <TopologyView
        graph={graph}
        state={null}
        flow={flow}
        devicesById={new Map()}
        vlanOverlay={10}
        showClients={false}
        showEvidence
        selection={null}
        onSelect={() => {}}
      />,
    );

  it('keeps discovery evidence on links with a VLAN overlay badge', () => {
    renderView();
    expect(screen.getByText(/✓ T · e1a↔e1b · LLDP/)).toBeInTheDocument();
  });

  it('separates the labels of parallel links on one layer by a full label height', () => {
    renderView();
    const labelY = (id: string) =>
      Number(screen.getByText(new RegExp(`${id}a↔${id}b`)).previousElementSibling?.getAttribute('y'));
    expect(Math.abs(labelY('e1') - labelY('e2'))).toBeGreaterThanOrEqual(20);
  });

  it('renders a graph wider than the minimum layout at its natural width', () => {
    const ids = Array.from({ length: 10 }, (_, i) => `d${i}`);
    wrap(
      <TopologyView
        graph={{ ...graph, root_ids: ids, nodes: ids.map(node), edges: [] }}
        state={null}
        flow={null}
        devicesById={new Map()}
        vlanOverlay={null}
        showClients={false}
        showEvidence
        selection={null}
        onSelect={() => {}}
      />,
    );
    const svg = screen.getByRole('group', { name: /topology graph/ });
    const naturalW = Number(svg.getAttribute('viewBox')?.split(' ')[2]);
    expect(naturalW).toBeGreaterThan(760);
    expect(svg.style.minWidth).toBe(`${naturalW}px`);
  });
});

describe('VlanFlowCanvas', () => {
  const gateway = { device_id: 'fw', segment_id: 's', segment_name: 'seg', addresses: [] };
  const hop = (over: Partial<VLANFlowHop>): VLANFlowHop => ({
    edge_id: 'e1',
    from_id: 'fw',
    from_link: 'eth0',
    to_id: 'sw1',
    to_link: 'p1',
    kind: 'wired',
    from_mode: 'tagged',
    to_mode: 'tagged',
    state: 'carried',
    from_tagged: [],
    to_tagged: [],
    ...over,
  });
  const vlan = (id: number, hops: VLANFlowHop[]) => ({
    id,
    gateways: [{ ...gateway, segment_id: `s${id}` }],
    devices: ['fw', 'sw1'],
    reached: ['fw'],
    hops,
    access_ports: [],
    ssids: [],
    clients: 0,
  });
  const draw = (mode: 'single' | 'all', flow: VLANFlow) =>
    wrap(
      <VlanFlowCanvas
        mode={mode}
        flow={flow}
        selectedVlanId={flow.vlans[0].id}
        selectedFindingKey={null}
        devicesById={new Map()}
        topology={null}
        vlanColors={new Map()}
        onSelectVlan={() => {}}
        onSelectFinding={() => {}}
        onOpenDevice={() => {}}
      />,
    );

  it('gives each All-VLANs lane with a finding its own keyboard stop, and no duplicate pill stop', () => {
    const dead: VLANFlowFinding = { kind: 'dead_end', severity: 'warn', vlans: [10], edge_id: 'e1', device_id: 'sw1', link: 'p1', peer_id: 'fw', peer_link: 'eth0', message: 'VLAN 10 dead end', stranded: [] };
    const mism: VLANFlowFinding = { ...dead, kind: 'tag_mismatch', vlans: [20], message: 'VLAN 20 mismatch' };
    const flow: VLANFlow = {
      generated_at: '2026-01-01T00:00:00Z',
      vlans: [
        vlan(10, [hop({ from_mode: 'none', to_mode: 'tagged', state: 'dead_end' })]),
        vlan(20, [hop({ to_mode: 'untagged', state: 'mismatch' })]),
        vlan(30, [hop({})]),
      ],
      findings: [dead, mism],
    };
    const onSelectFinding = vi.fn();
    wrap(
      <VlanFlowCanvas
        mode="all" flow={flow} selectedVlanId={10} selectedFindingKey={null} devicesById={new Map()} topology={null}
        vlanColors={new Map()} onSelectVlan={() => {}} onSelectFinding={onSelectFinding} onOpenDevice={() => {}}
      />,
    );
    const lanes = screen.getAllByRole('button', { name: /VLAN (10 dead end|20 mismatch)/ });
    expect(lanes).toHaveLength(2); // one stop per finding lane; the bundle pill is pointer-only
    lanes.forEach((l) => expect(l).toHaveAttribute('tabindex', '0'));
    fireEvent.keyDown(lanes[1], { key: 'Enter' });
    expect(onSelectFinding).toHaveBeenCalledWith(expect.objectContaining({ message: lanes[1].getAttribute('aria-label') }));
  });

  it('gives a leak spanning two lanes a single keyboard stop', () => {
    const leak: VLANFlowFinding = { kind: 'leak', severity: 'crit', vlans: [10, 20], edge_id: 'e1', device_id: 'fw', link: 'eth0', peer_id: 'sw1', peer_link: 'p1', message: 'VLAN 10 leaks into 20', stranded: [] };
    const flow: VLANFlow = {
      generated_at: '2026-01-01T00:00:00Z',
      vlans: [vlan(10, [hop({ to_mode: 'none', state: 'leak' })]), vlan(20, [hop({ from_mode: 'none', state: 'leak' })])],
      findings: [leak],
    };
    draw('all', flow);
    expect(screen.getAllByRole('button', { name: 'VLAN 10 leaks into 20' })).toHaveLength(1);
  });

  it('dashes the half of an All-VLANs dead-end lane that lacks the VLAN', () => {
    // The gateway side does not carry VLAN 10; the switch side tags it.
    const flow: VLANFlow = {
      generated_at: '2026-01-01T00:00:00Z',
      vlans: [vlan(10, [hop({ from_mode: 'none', to_mode: 'tagged', state: 'dead_end' })])],
      findings: [],
    };
    const { container } = draw('all', flow);
    const { x1 } = computeAllVlansLayout(flow).edgeBundles[0];
    const dashed = Array.from(container.querySelectorAll('path[stroke-dasharray="4,3"]'));
    expect(dashed).toHaveLength(1);
    expect(dashed[0].getAttribute('d')).toMatch(new RegExp(`^M ${x1} `));
  });

  it('paints leak ribbons with a user-space gradient so horizontal ribbons stay visible', () => {
    const leak: VLANFlowFinding = {
      kind: 'leak',
      severity: 'crit',
      vlans: [10, 20],
      edge_id: 'e1',
      device_id: 'fw',
      link: 'eth0',
      peer_id: 'sw1',
      peer_link: 'p1',
      message: 'leak',
      stranded: [],
    };
    const flow: VLANFlow = {
      generated_at: '2026-01-01T00:00:00Z',
      vlans: [vlan(10, [hop({ from_mode: 'untagged', to_mode: 'untagged', state: 'leak' })]), vlan(20, [])],
      findings: [leak],
    };
    const { container } = draw('single', flow);
    const grad = container.querySelector('linearGradient');
    expect(grad).toHaveAttribute('gradientUnits', 'userSpaceOnUse');
    expect(container.querySelector(`path[stroke="url(#${grad?.id})"]`)).not.toBeNull();
    expect(screen.getByText('⚠ LEAK 10⇄20')).toBeInTheDocument();
  });

  it('keeps same-column dead-end Bezier control points to the right of the card edge', () => {
    const flow: VLANFlow = {
      generated_at: '2026-01-01T00:00:00Z',
      vlans: [
        {
          ...vlan(10, [
            hop({ edge_id: 'e1', from_id: 'fw', to_id: 'a' }),
            hop({ edge_id: 'e2', from_id: 'fw', to_id: 'b' }),
            hop({ edge_id: 'e3', from_id: 'a', to_id: 'b', from_mode: 'tagged', to_mode: 'none', state: 'dead_end' }),
          ]),
          devices: ['fw', 'a', 'b'],
          reached: ['fw', 'a', 'b'],
        },
      ],
      findings: [],
    };
    const { container } = draw('single', flow);
    const dashed = container.querySelector('path[stroke-dasharray="4,4"]');
    expect(dashed).not.toBeNull();
    const nums = (dashed?.getAttribute('d') ?? '').match(/-?\d+(?:\.\d+)?/g)?.map(Number) ?? [];
    // M mx my C q2x q2y, m23x m23y, x2 y2 -> every X control point must stay >= x2 (the card's right edge).
    const x2 = nums[6];
    expect(nums[0]).toBeGreaterThan(x2);
    expect(nums[2]).toBeGreaterThan(x2);
    expect(nums[4]).toBeGreaterThan(x2);
  });

  it('keeps All-VLANs trunk lane spacing usable and non-overlapping with 14 VLANs', () => {
    const vlans = Array.from({ length: 14 }, (_, i) => vlan(10 + i, [hop({})]));
    const flow: VLANFlow = { generated_at: '2026-01-01T00:00:00Z', vlans, findings: [] };
    const { container } = draw('all', flow);
    const hitPaths = Array.from(container.querySelectorAll('path[stroke="transparent"]'));
    expect(hitPaths).toHaveLength(14);
    const ys = hitPaths.map((p) => Number((p.getAttribute('d') ?? '').split(' ')[2]));
    for (let i = 1; i < ys.length; i++) {
      const gap = ys[i] - ys[i - 1];
      expect(gap).toBeGreaterThanOrEqual(5);
      expect(Number(hitPaths[i].getAttribute('stroke-width'))).toBeCloseTo(gap, 5);
    }
  });

  it('keeps outer lane endpoints inside both cards and hit targets non-overlapping with 50 VLANs', () => {
    const vlans = Array.from({ length: 50 }, (_, i) => vlan(10 + i, [hop({})]));
    const flow: VLANFlow = { generated_at: '2026-01-01T00:00:00Z', vlans, findings: [] };
    const layout = computeAllVlansLayout(flow);
    const [fromCard, toCard] = layout.deviceCards;
    const { container } = draw('all', flow);
    const hitPaths = Array.from(container.querySelectorAll('path[stroke="transparent"]'));
    expect(hitPaths).toHaveLength(50);
    const endpoints = hitPaths.map((p) => {
      const nums = (p.getAttribute('d') ?? '').match(/-?\d+(?:\.\d+)?/g)?.map(Number) ?? [];
      return { y1: nums[1], y2: nums[7], hitW: Number(p.getAttribute('stroke-width')) };
    });
    for (const ep of endpoints) {
      expect(ep.y1).toBeGreaterThanOrEqual(fromCard.y);
      expect(ep.y1).toBeLessThanOrEqual(fromCard.y + fromCard.height);
      expect(ep.y2).toBeGreaterThanOrEqual(toCard.y);
      expect(ep.y2).toBeLessThanOrEqual(toCard.y + toCard.height);
    }
    for (let i = 1; i < endpoints.length; i++) {
      expect(endpoints[i].hitW).toBeLessThanOrEqual(endpoints[i].y1 - endpoints[i - 1].y1 + 1e-6);
    }
  });
});

describe('App with a device that could not be read', () => {
  const failed: TargetConfig = {
    id: 't2', name: 'Attic', driver: 'snmp', endpoint: 'x', enabled: true, poll_interval: 60e9,
    status: { last_error: { message: 'fallback', key: 'netplane.poller.pollFailed', params: { detail: 'connection refused' } } },
  };
  function serve(state: NetworkState, targets: TargetConfig[]) {
    vi.spyOn(api, 'getState').mockResolvedValue(state);
    vi.spyOn(api, 'getTopology').mockResolvedValue(emptyTopology);
    vi.spyOn(api, 'getVLANFlow').mockResolvedValue(emptyFlow);
    vi.spyOn(api, 'listTargets').mockResolvedValue(targets);
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response('{"items":[]}', { status: 200 })));
  }

  it('counts it on the Overview and never says that all is well', async () => {
    serve({ ...emptyState, devices: [device] }, [{ ...failed, id: 't1', name: 'Switch', status: {} }, failed]);
    wrap(<App />);
    expect(await screen.findByText('Attic is unreachable')).toBeInTheDocument();
    expect(screen.getByText(/connection refused/)).toBeInTheDocument();
    expect(screen.getByText('1 / 2')).toBeInTheDocument();
    for (const text of ['All online', 'All clear']) expect(screen.queryByText(text)).not.toBeInTheDocument();
  });

  it('names it on the Devices page', async () => {
    serve(emptyState, [failed]);
    wrap(<App />, '/network/devices');
    expect(await screen.findByText(/Attic: .*connection refused/)).toBeInTheDocument();
  });

  it('leaves it to its last state when it was read before', async () => {
    serve({ ...emptyState, devices: [{ ...device, target_id: 't2', online: false }] }, [failed]);
    wrap(<App />);
    expect(await screen.findByText('Switch is unreachable')).toBeInTheDocument();
    expect(screen.queryByText('Attic is unreachable')).not.toBeInTheDocument();
    expect(screen.getByText('0 / 1')).toBeInTheDocument();
  });

  // The firewall that serves the page stays online. Whoever may not list the targets learns it too, without the error.
  it.each([[true, 1], [false, 0]])('says from when an old reading is; the targets are listed: %s', async (listed, errors) => {
    setTimeZone('Europe/Amsterdam');
    onTestFinished(() => setTimeZone('local'));
    const devices = [{ ...device, target_id: 't2', last_seen: '2025-12-31T03:00:00Z' }, { ...device, id: 'other', name: 'Other' }];
    serve({ ...emptyState, devices, old_readings: [devices[0]] }, listed ? [{ ...failed, id: 'a', status: { last_error: { message: 'of another' } } }, failed] : []);
    wrap(<App />, '/network/devices');
    expect(await screen.findByText('Switch could not be read')).toBeInTheDocument();
    expect(screen.getByText(`What the pages show of it is from ${formatTimestamp('2025-12-31T03:00:00Z', 'Europe/Amsterdam')} or earlier.`)).toBeInTheDocument();
    expect(screen.queryByText('of another')).not.toBeInTheDocument();
    expect(screen.queryAllByText(/connection refused/)).toHaveLength(errors);
    expect(screen.queryByText('Other could not be read')).not.toBeInTheDocument();
  });

  it('says it when only the configuration could not be read, without a time', async () => {
    const local = { ...device, target_id: 't2' };
    serve({ ...emptyState, devices: [local], old_readings: [{ ...local, partial: true }] }, [failed]);
    wrap(<App />, '/network/devices');
    expect(await screen.findByText('The configuration of Switch could not be read')).toBeInTheDocument();
    expect(screen.getByText('Its port names, networks, VLANs, zones and firewall rules may be missing or out of date.')).toBeInTheDocument();
    expect(screen.getByText(/connection refused/)).toBeInTheDocument();
    expect(screen.queryByText(/or earlier/)).not.toBeInTheDocument();
  });

  it('names the parts of each device that could not be read twice', async () => {
    serve({ ...emptyState, missing_parts: [{ target_id: 't2', parts: ['fdb', 'lldp', 'clients'] }, { target_id: 't3', parts: ['radios'] }, { target_id: 't4', parts: ['zones'] }], devices: [{ ...device, id: 'attic', target_id: 't3', name: 'Cellar' }] }, [failed]);
    wrap(<App />, '/network/devices');
    expect(await screen.findAllByText('Some readings could not be updated')).toHaveLength(1);
    expect(screen.getByText('Attic: MAC address table, LLDP neighbours, connected clients')).toBeInTheDocument();
    // Whoever may not list the targets sees the name of the device, or the target's ID when it has none or several.
    expect(screen.getByText('Cellar: Wi-Fi radios')).toBeInTheDocument();
    expect(screen.getByText('t4: zones')).toBeInTheDocument();
    expect(screen.getByText('Netplane could not read these items the last two times, so the values shown may be old or missing.')).toBeInTheDocument();
  });

  it('says that devices are still being read, until they were', async () => {
    serve({ ...emptyState, awaiting_first_read: true, missing_parts: [] }, []);
    wrap(<App />);
    expect(await screen.findByText(/Not every device has been read yet/)).toBeInTheDocument();
    expect(screen.queryByText('Some readings could not be updated')).not.toBeInTheDocument();
  });
});

describe('the first read of the fleet', () => {
  const nothingKnown = /clean|No topology nodes|No VLAN|none|0 \/ 0|No .* yet/i;
  const attic = { id: 't2', name: 'Attic', driver: 'openwrt', endpoint: 'x', enabled: true, poll_interval: 60, status: { last_error: { message: 'connection refused' } } };
  const mount = (path: string) => {
    const read = {} as { resolve: (state: NetworkState) => void; reject: (error: Error) => void };
    vi.spyOn(api, 'getState').mockReturnValue(new Promise((resolve, reject) => Object.assign(read, { resolve, reject })));
    vi.spyOn(api, 'getTopology').mockResolvedValue(emptyTopology);
    vi.spyOn(api, 'getVLANFlow').mockResolvedValue({ ...emptyFlow, vlans: [{ id: 10, name: 'LAN', devices: [], reached: [], gateways: [], access_ports: [], ssids: [], hops: [], clients: 0 }] });
    vi.spyOn(api, 'listTargets').mockResolvedValue([]);
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response('{"items":[]}', { status: 200 })));
    wrap(<App />, path);
    return read;
  };

  it.each([
    ['/', 'Overview'],
    ['/network/topology', 'Topology'],
    ['/network/vlans', 'VLANs & segments'],
    ['/network/vlans/flow', 'VLAN flow'],
    ['/network/devices', 'Devices'],
    ['/network/clients', 'Clients'],
  ])('says nothing about the fleet on %s before it ends, nor after it failed', async (path, heading) => {
    const read = mount(path);
    expect(await screen.findByLabelText('Loading the network')).toBeInTheDocument();
    expect(screen.queryByText(nothingKnown)).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: heading, level: 2 })).not.toBeInTheDocument();
    read.reject(new Error('The state could not be read.'));
    expect(await screen.findByRole('alert', { name: 'Fleet API error' })).toHaveTextContent('The state could not be read.');
    expect(screen.getByRole('heading', { name: heading, level: 2 })).toBeInTheDocument();
    expect(screen.queryByLabelText('Loading the network')).not.toBeInTheDocument();
    expect(screen.queryByText(nothingKnown)).not.toBeInTheDocument();
  });

  it('goes on loading while the engine still reads the first device, and lets the devices be repaired', async () => {
    const read = mount('/network/vlans/flow');
    await screen.findByLabelText('Loading the network');
    read.resolve({ ...emptyState, awaiting_first_read: true });
    expect(await screen.findByText(/Not every device has been read yet/)).toBeInTheDocument();
    expect(screen.getByLabelText('Loading the network')).toBeInTheDocument();
    expect(screen.queryByText(nothingKnown)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', { name: 'Devices' }));
    expect(await screen.findByRole('heading', { name: 'Devices', level: 2 })).toBeInTheDocument();
  });

  it.each([
    ['a device was read', [device], []],
    ['a device failed', [], [attic]],
  ])('shows the page while the engine still reads another device, once %s', async (_, devices, targets) => {
    const read = mount('/');
    vi.spyOn(api, 'listTargets').mockResolvedValue(targets);
    read.resolve({ ...emptyState, devices, awaiting_first_read: true });
    expect(await screen.findByRole('heading', { name: 'Overview', level: 2 })).toBeInTheDocument();
    expect(screen.queryAllByText('Attic is unreachable')).toHaveLength(targets.length);
  });

  it.each(['/network/topology', '/network/vlans', '/network/vlans/flow', '/network/clients'])('says nothing about the fleet on %s while a device is still being read and another failed', async (path) => {
    const read = mount(path);
    vi.spyOn(api, 'listTargets').mockResolvedValue([attic]);
    read.resolve({ ...emptyState, awaiting_first_read: true });
    expect(await screen.findByText(/Not every device has been read yet/)).toBeInTheDocument();
    expect(screen.getByLabelText('Loading the network')).toBeInTheDocument();
    expect(screen.queryByText(nothingKnown)).not.toBeInTheDocument();
  });

  it('keeps the page, and what was typed on it, when a later read fails', async () => {
    const read = mount('/network/clients');
    await screen.findByLabelText('Loading the network');
    read.resolve(emptyState);
    const search = await screen.findByRole('textbox', { name: 'Search clients' });
    fireEvent.change(search, { target: { value: 'printer' } });
    vi.spyOn(api, 'getState').mockRejectedValue(new Error('The state could not be read.'));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByRole('alert', { name: 'Fleet API error' })).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Search clients' })).toBe(search);
    expect(search).toHaveValue('printer');
  });

  it('calls nothing clean in a fleet without VLANs', () => {
    wrap(<VlanFlowScreen flow={emptyFlow} state={emptyState} topology={emptyTopology} devicesById={new Map()} vlansById={new Map()} vlanColors={new Map()} />);
    expect(screen.queryByText(/clean/i)).not.toBeInTheDocument();
  });

  it('calls a VLAN clean once it was read', async () => {
    const read = mount('/network/vlans/flow');
    await screen.findByLabelText('Loading the network');
    read.resolve(emptyState);
    expect(await screen.findByText('✓ Clean end-to-end')).toBeInTheDocument();
  });
});

describe('App poll all', () => {
  it('names the targets that failed to poll apart from refresh errors', async () => {
    const target = (id: string, name: string) => ({ id, name, driver: 'openwrt', endpoint: 'x', enabled: true, poll_interval: 60 });
    vi.spyOn(api, 'getState').mockResolvedValue(emptyState);
    vi.spyOn(api, 'getTopology').mockResolvedValue(emptyTopology);
    vi.spyOn(api, 'getVLANFlow').mockResolvedValue(emptyFlow);
    vi.spyOn(api, 'listTargets').mockResolvedValue([target('t1', 'Core'), target('t2', 'Attic')]);
    vi.spyOn(api, 'pollTarget').mockImplementation(async (id) => {
      if (id === 't2') throw new Error('HTTP 502: POLL_FAILED');
      return {};
    });

    // The access check on start: a server without a token answers it.
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response('{"items":[]}', { status: 200 })));

    wrap(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Poll all' }));
    await waitFor(() => expect(screen.getByText('Poll failed for: Attic (HTTP 502: POLL_FAILED)')).toBeInTheDocument());
    expect(screen.queryByText('Fleet API error')).not.toBeInTheDocument();
  });
});
