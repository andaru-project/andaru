import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { buildSetupOperations, defaultDhcpRange, holdsOnlyManagement, type SetupNetworkDraft } from '../setup';
import { fetchRoutes } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen } from '../test/render';
import { SetupWizardScreen } from './SetupWizardScreen';

const sampleLinks = [
  { name: 'lo', index: 1, operState: 'unknown', linkType: 'loopback', linkAddress: '00:00:00:00:00:00', mtu: 65536, addresses: [] },
  { name: 'docker0', index: 4, operState: 'up', linkType: 'ether', kind: 'bridge', linkAddress: '02:42:ac:11:00:01', permanentAddress: '02:42:ac:11:00:01', mtu: 1500, addresses: [] },
  { name: 'enp1s0', index: 2, operState: 'up', linkType: 'ether', linkAddress: '52:54:00:aa:bb:01', permanentAddress: '52:54:00:aa:bb:01', mtu: 1500, addresses: [{ family: 'ipv4', address: '192.168.1.1', prefixLength: 24 }] },
  { name: 'enp2s0', index: 3, operState: 'up', linkType: 'ether', linkAddress: '02:00:00:00:00:99', permanentAddress: '52:54:00:aa:bb:02', mtu: 1500, addresses: [] },
];

describe('SetupWizardScreen', () => {
  it('tells a configuration that holds the management network only from one that holds more', () => {
    const seeded = {
      links: [
        { id: 'p1', name: 'lan0', kind: 'ethernet' as const, permanentMac: '52:54:00:aa:bb:01', mtu: 1500, enabled: true },
        { id: 'v1', name: 'lan0.10', kind: 'vlan' as const, parent: 'p1', vlanId: 10, mtu: 1500, enabled: true },
      ],
      segments: [{ id: 's1', name: 'Management LAN', link: 'v1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.5.1/24'] }, ipv6: { mode: 'none' } } }],
      zones: [{ id: 'z1', name: 'LAN' }],
      aliases: { addresses: [{ id: 'a1', name: 'Admins', kind: 'group' as const, members: ['a2'] }, { id: 'a2', name: 'Laptop', kind: 'host' as const, address: '10.0.5.10' }], ports: [] },
      management: { segment: 's1', allowedSources: ['a1'] },
    };
    expect(holdsOnlyManagement({ links: [], segments: [], zones: [] })).toBe(true);
    expect(holdsOnlyManagement(seeded)).toBe(true);
    expect(holdsOnlyManagement({ ...seeded, nat: {} })).toBe(true);
    for (const more of [
      { links: [...seeded.links, { id: 'p2', name: 'wan0', kind: 'ethernet' as const, permanentMac: '52:54:00:aa:bb:02', mtu: 1500, enabled: true }] },
      { zones: [...seeded.zones, { id: 'z2', name: 'WAN' }] },
      { aliases: { ...seeded.aliases, addresses: [...seeded.aliases.addresses, { id: 'a3', name: 'Other', kind: 'host' as const, address: '10.0.5.11' }] } },
      { aliases: { ...seeded.aliases, ports: [{ id: 'o1', name: 'HTTPS' }] } },
      { dns: { mode: 'recursive' as const, segments: ['s1'] } },
      { nat: { outbound: { mode: 'automatic' } } },
      { ddns: [{ id: 'd1' }] },
    ]) expect(holdsOnlyManagement({ ...seeded, ...more } as Parameters<typeof holdsOnlyManagement>[0])).toBe(false);
  });

  it('walks through system, management, WAN, review, retry-safe apply, hostname, and confirmation', async () => {
    let previewCalls = 0;
    const fetchMock = fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': { savedVersion: '0', value: { links: [], segments: [], zones: [], roles: [] } },
      'POST /api/v1/config/changes': () => new Response(JSON.stringify({ savedVersion: '1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      '/api/v1/preview/network?savedVersion=1': () => {
        previewCalls++;
        if (previewCalls === 1) {
          return new Response(JSON.stringify({ savedVersion: '1', resolved: [], findings: [{ severity: 'error', code: 'TEST', message: 'Transient check error' }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(JSON.stringify({ savedVersion: '1', resolved: [], findings: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      },
      'POST /api/v1/applies': () => new Response(JSON.stringify({ id: '1', state: 'awaiting_confirmation', savedVersion: '1', deadline: '2026-11-24T17:03:00Z' }), { status: 201, headers: { 'Content-Type': 'application/json' } }),
      'POST /api/v1/system/hostname': () => new Response(JSON.stringify({ hostname: 'andaru-gw' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      'POST /api/v1/applies/1/confirmation': () => new Response(JSON.stringify({ id: '1', state: 'confirmed', savedVersion: '1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    });
    const onComplete = vi.fn();
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={onComplete} />);

    const hostInput = await screen.findByLabelText(/Appliance hostname/i);
    await userEvent.clear(hostInput);
    await userEvent.type(hostInput, 'andaru-gw');
    await userEvent.click(screen.getByRole('button', { name: /Next: Management LAN/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: WAN/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: Review & Apply/i }));

    // First click hits preview error; hostname must NOT be changed yet.
    await userEvent.click(screen.getByRole('button', { name: /Save and apply/i }));
    expect(await screen.findByText('Transient check error')).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([url]) => url === '/api/v1/system/hostname')).toHaveLength(0);

    // Retry reuses committedVersion without posting /api/v1/config/changes a second time.
    await userEvent.click(screen.getByRole('button', { name: /Retry apply/i }));
    expect(await screen.findByText(/Configuration applied — confirm connectivity/i)).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([url]) => url === '/api/v1/config/changes')).toHaveLength(1);
    expect(fetchMock.mock.calls.filter(([url]) => url === '/api/v1/system/hostname')).toHaveLength(1);
    // Ports are saved by their permanent address, and a bridge is no port to assign.
    const changes = JSON.parse(String(fetchMock.mock.calls.find(([url]) => url === '/api/v1/config/changes')?.[1]?.body)) as { operations: Array<{ collection: string; value: { permanentMac?: string } }> };
    expect(changes.operations.filter((op) => op.collection === 'links').map((op) => op.value.permanentMac)).toEqual(['52:54:00:aa:bb:01', '52:54:00:aa:bb:02']);

    await userEvent.click(screen.getByRole('button', { name: /Confirm apply/i }));
    await vi.waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
  });

  it('builds on the saved management segment of an installed or reset box instead of adding a second one', async () => {
    const fetchMock = fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': {
        savedVersion: '1',
        value: {
          links: [{ id: 'l1', name: 'lan0', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:01', mtu: 1500, enabled: true }],
          segments: [{ id: 's1', name: 'Management LAN', link: 'l1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.5.1/24'] }, ipv6: { mode: 'none' } } }],
          zones: [{ id: 'z1', name: 'LAN' }],
          management: { segment: 's1' },
          roles: [],
        },
      },
      'POST /api/v1/config/changes': () => new Response(JSON.stringify({ savedVersion: '2' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      '/api/v1/preview/network?savedVersion=2': { savedVersion: '2', resolved: [], findings: [] },
      'POST /api/v1/applies': () => new Response(JSON.stringify({ id: '2', state: 'awaiting_confirmation', savedVersion: '2', deadline: '2026-11-24T17:03:00Z' }), { status: 201, headers: { 'Content-Type': 'application/json' } }),
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    await screen.findByLabelText(/Appliance hostname/i);
    await userEvent.click(screen.getByRole('button', { name: /Next: Management LAN/i }));
    // The management port and address are shown, not offered for change.
    expect(await screen.findByText('10.0.5.1/24')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: /Management IPv4 address/i })).not.toBeInTheDocument();
    expect(screen.queryByText('IPv6 addressing')).not.toBeInTheDocument();
    expect(screen.getByLabelText('DHCP pool start')).toHaveValue('10.0.5.100');
    await userEvent.click(screen.getByRole('button', { name: /Next: WAN/i }));
    // The saved management port is no WAN choice.
    await userEvent.click(screen.getByLabelText(/^WAN interface/, { selector: 'input' }));
    expect(await screen.findByRole('option', { name: /^enp2s0/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^enp1s0/ })).not.toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    await userEvent.click(screen.getByRole('button', { name: /Next: Review & Apply/i }));
    await userEvent.click(screen.getByRole('button', { name: /Save and apply/i }));
    expect(await screen.findByText(/Configuration applied — confirm connectivity/i)).toBeInTheDocument();

    const sent = JSON.parse(String(fetchMock.mock.calls.find(([url]) => url === '/api/v1/config/changes')?.[1]?.body)) as { expectedSavedVersion: string; operations: Array<{ op: string; collection: string; localId?: string; value?: Record<string, unknown> }> };
    expect(sent.expectedSavedVersion).toBe('1');
    expect(sent.operations.filter((op) => op.collection === 'management')).toEqual([]);
    expect(sent.operations.filter((op) => ['zones', 'links', 'segments'].includes(op.collection)).map((op) => op.localId)).toEqual(['wan_zone', 'wan_link', 'wan_seg']);
    expect(sent.operations.find((op) => op.localId === 'wan_link')?.value?.permanentMac).toBe('52:54:00:aa:bb:02');
    expect(sent.operations.find((op) => op.collection === 'dhcp')?.value).toMatchObject({ segment: 's1', ranges: [{ first: '10.0.5.100', last: '10.0.5.199' }] });
    expect(sent.operations.find((op) => op.collection === 'dns')?.value).toEqual({ mode: 'recursive', segments: ['s1'] });
    for (const rule of sent.operations.filter((op) => op.collection === 'rules')) expect(rule.value?.from).toEqual({ zones: ['z1'], addresses: [] });
    expect(sent.operations.filter((op) => op.collection === 'rules').map((op) => op.value?.name)).toEqual(['Allow DNS on LAN', 'Allow LAN to WAN']);
    expect(sent.operations.filter((op) => op.collection === 'aliases.ports').map((op) => op.value?.name)).toEqual(['DNS (UDP)', 'DNS (TCP)']);
  });

  it('changes only the hostname when an installed or reset box serves nothing and adds no WAN', async () => {
    const fetchMock = fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': {
        savedVersion: '1',
        value: {
          links: [{ id: 'l1', name: 'lan0', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:01', mtu: 1500, enabled: true }],
          segments: [{ id: 's1', name: 'Management LAN', link: 'l1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.5.1/24'] }, ipv6: { mode: 'none' } } }],
          zones: [{ id: 'z1', name: 'LAN' }],
          management: { segment: 's1' },
          roles: [],
        },
      },
      'POST /api/v1/system/hostname': () => new Response(JSON.stringify({ hostname: 'andaru-gw' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    });
    const onComplete = vi.fn();
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={onComplete} />);

    const hostInput = await screen.findByLabelText(/Appliance hostname/i);
    await userEvent.clear(hostInput);
    await userEvent.type(hostInput, 'andaru-gw');
    await userEvent.click(screen.getByRole('button', { name: /Next: Management LAN/i }));
    await userEvent.click(await screen.findByLabelText('Serve DHCP on Management LAN'));
    await userEvent.click(screen.getByLabelText('Serve DNS on Management LAN'));
    await userEvent.click(screen.getByRole('button', { name: /Next: WAN/i }));
    await userEvent.click(screen.getByLabelText(/^WAN interface/, { selector: 'input' }));
    await userEvent.click(await screen.findByRole('option', { name: 'None yet (configure WAN later)' }));
    await userEvent.click(screen.getByRole('button', { name: /Next: Review & Apply/i }));
    // Nothing on the network changes, so there is no rollback timer to warn of.
    expect(screen.queryByText(/automatic rollback timer/)).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /Save and apply/i }));
    await vi.waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    // The engine refuses an empty batch: none is sent, nor any preview or apply.
    expect(fetchMock.mock.calls.filter(([url]) => String(url).startsWith('/api/v1/config/changes') || String(url).startsWith('/api/v1/preview') || String(url).startsWith('/api/v1/applies'))).toEqual([]);
    expect(JSON.parse(String(fetchMock.mock.calls.find(([url]) => url === '/api/v1/system/hostname')?.[1]?.body))).toMatchObject({ hostname: 'andaru-gw' });
  });

  it('keeps every port of a reset box\'s management network out of the WAN choice, and picks a port that is up', async () => {
    const links = [
      ...sampleLinks,
      { name: 'enp3s0', index: 5, operState: 'down', linkType: 'ether', linkAddress: '52:54:00:aa:bb:03', permanentAddress: '52:54:00:aa:bb:03', mtu: 1500, addresses: [] },
      { name: 'enp4s0', index: 6, operState: 'up', linkType: 'ether', linkAddress: '52:54:00:aa:bb:04', permanentAddress: '52:54:00:aa:bb:04', mtu: 1500, addresses: [] },
    ];
    fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: links },
      // Management on a VLAN of a bond of enp1s0 and enp2s0: no management port of its own.
      '/api/v1/config': {
        savedVersion: '1',
        value: {
          links: [
            { id: 'p1', name: 'lan0', kind: 'ethernet', permanentMac: '52:54:00:AA:BB:01', mtu: 1500, enabled: true },
            { id: 'p2', name: 'lan1', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:02', mtu: 1500, enabled: true },
            { id: 'b1', name: 'bond0', kind: 'bond', members: ['p1', 'p2'], mtu: 1500, enabled: true },
            { id: 'v1', name: 'bond0.10', kind: 'vlan', parent: 'b1', vlanId: 10, mtu: 1500, enabled: true },
          ],
          segments: [{ id: 's1', name: 'Management LAN', link: 'v1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.5.1/24'] }, ipv6: { mode: 'none' } } }],
          zones: [{ id: 'z1', name: 'LAN' }],
          // The reset keeps the address aliases management admits, a group's members too.
          aliases: { addresses: [{ id: 'a1', name: 'Admins', kind: 'group', members: ['a2'] }, { id: 'a2', name: 'Laptop', kind: 'host', address: '10.0.5.10' }], ports: [] },
          management: { segment: 's1', allowedSources: ['a1'] },
          roles: [],
        },
      },
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    await userEvent.click(await screen.findByRole('button', { name: /Next: Management LAN/i }));
    expect(await screen.findByText('bond0.10')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Next: WAN/i }));
    const wan = screen.getByLabelText(/^WAN interface/, { selector: 'input' });
    expect(wan).toHaveValue('enp4s0 (52:54:00:aa:bb:04) · up');
    await userEvent.click(wan);
    expect(await screen.findByRole('option', { name: /^enp3s0/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^enp1s0/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^enp2s0/ })).not.toBeInTheDocument();
  });

  it('stops on a box whose configuration holds more than the management network', async () => {
    fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': {
        savedVersion: '3',
        value: {
          links: [{ id: 'l1', name: 'lan0', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:01', mtu: 1500, enabled: true }],
          segments: [{ id: 's1', name: 'Management LAN', link: 'l1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.5.1/24'] }, ipv6: { mode: 'none' } } }],
          zones: [{ id: 'z1', name: 'LAN' }],
          management: { segment: 's1' },
          rules: [{ id: 'r1', name: 'Allow WebUI on LAN', enabled: true, action: 'accept', from: { zones: ['z1'], addresses: [] }, to: { zones: ['firewall'], addresses: [] }, ports: [], log: false }],
          roles: [],
        },
      },
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    expect(await screen.findByText('This appliance is already set up')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Next: Management LAN/i })).not.toBeInTheDocument();
  });

  it('asks for a DHCP pool when the saved management address is not a /24, and stops on a failed configuration read', async () => {
    let fail = true;
    fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': () => (fail
        ? new Response(JSON.stringify({ error: { code: 'STORE_UNAVAILABLE', message: 'The store is unavailable.', details: [] } }), { status: 503, headers: { 'Content-Type': 'application/json' } })
        : new Response(JSON.stringify({
          savedVersion: '1',
          value: {
            links: [{ id: 'l1', name: 'lan0', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:01', mtu: 1500, enabled: true }],
            segments: [{ id: 's1', name: 'Management LAN', link: 'l1', zone: 'z1', addressing: { ipv4: { mode: 'static', addresses: ['10.0.0.1/16'] }, ipv6: { mode: 'none' } } }],
            zones: [{ id: 'z1', name: 'LAN' }],
            management: { segment: 's1' },
            roles: [],
          },
        }), { status: 200, headers: { 'Content-Type': 'application/json' } })),
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    // A failed read is no empty box: the assistant offers a retry, not a management port to pick.
    expect(await screen.findByText('The store is unavailable.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Next: Management LAN/i })).not.toBeInTheDocument();
    fail = false;
    await userEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: Management LAN/i }));
    expect(await screen.findByText('10.0.0.1/16')).toBeInTheDocument();
    expect(screen.getByLabelText('DHCP pool start')).toHaveValue('');
    expect(screen.getByRole('button', { name: /Next: WAN/i })).toBeDisabled();
  });

  it('retains confirmation controls if setHostname fails and rejects terminal failed applies', async () => {
    let applyCount = 0;
    fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'localhost', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': { savedVersion: '0', value: { links: [], segments: [], zones: [], roles: [] } },
      'POST /api/v1/config/changes': () => new Response(JSON.stringify({ savedVersion: '1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      '/api/v1/preview/network?savedVersion=1': { savedVersion: '1', resolved: [], findings: [] },
      'POST /api/v1/applies': () => {
        applyCount++;
        if (applyCount === 1) {
          return new Response(JSON.stringify({ id: '1', state: 'failed', savedVersion: '1', reason: { message: 'fallback', key: 'generation.activateFailed', params: { detail: 'nftables syntax error' } } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(JSON.stringify({ id: '2', state: 'awaiting_confirmation', savedVersion: '1', deadline: '2026-11-24T17:03:00Z' }), { status: 201, headers: { 'Content-Type': 'application/json' } });
      },
      'POST /api/v1/system/hostname': () => new Response(JSON.stringify({ error: { code: 'HOSTNAME_FAILED', message: 'hostnamectl failed' } }), { status: 502, headers: { 'Content-Type': 'application/json' } }),
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    const hostInput = await screen.findByLabelText(/Appliance hostname/i);
    await userEvent.clear(hostInput);
    await userEvent.type(hostInput, 'andaru-gw');
    await userEvent.click(screen.getByRole('button', { name: /Next: Management LAN/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: WAN/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: Review & Apply/i }));

    // First apply returns state='failed' -> shows error, not confirmation banner.
    await userEvent.click(screen.getByRole('button', { name: /Save and apply/i }));
    expect(await screen.findByText('The apply failed: nftables syntax error.')).toBeInTheDocument();
    expect(screen.queryByText(/Configuration applied — confirm connectivity/i)).not.toBeInTheDocument();

    // Second apply succeeds, setHostname fails -> confirmation banner STILL shown with warning.
    await userEvent.click(screen.getByRole('button', { name: /Retry apply/i }));
    expect(await screen.findByText(/Configuration applied — confirm connectivity/i)).toBeInTheDocument();
    expect(await screen.findByText(/hostname could not be updated/i)).toBeInTheDocument();
  });

  it('builds singleton expectedVersion="0", forward DNS upstreams for static WAN, and a management segment without IPv6', () => {
    expect(defaultDhcpRange('10.20.30.1/24')).toEqual({ start: '10.20.30.100', end: '10.20.30.199' });
    expect(defaultDhcpRange('10.20.30.1/16')).toBeNull();
    // The pool would hold the appliance's own address.
    expect(defaultDhcpRange('10.20.30.150/24')).toBeNull();

    const base: SetupNetworkDraft = {
      mgmtMac: '52:54:00:AA:BB:01',
      mgmtName: 'enp1s0',
      mgmtIpv4Address: '192.168.1.1/24',
      serveDhcp: true,
      dhcpStart: '192.168.1.100',
      dhcpEnd: '192.168.1.199',
      serveDns: true,
      wanMac: '52:54:00:AA:BB:02',
      wanName: 'enp2s0',
      wanIpv4Mode: 'static',
      wanIpv4Address: '203.0.113.2/30',
      wanIpv4Gateway: '203.0.113.1',
      wanPppoeUsername: '',
      wanPppoePassword: '',
      wanPppoeVlanId: '',
      wanIpv6Mode: 'none',
      wanIpv6Address: '',
      wanIpv6Gateway: '',
      wanDhcp6PrefixLen: '56',
      wanDnsServers: '1.1.1.1, 9.9.9.9',
    };

    const ops = buildSetupOperations(base);
    const mgmtOp = ops.find((o) => o.collection === 'management');
    const dnsOp = ops.find((o) => o.collection === 'dns');
    const natOp = ops.find((o) => o.collection === 'nat.outbound');
    const wanSeg = ops.find((o) => o.localId === 'wan_seg');

    expect(mgmtOp?.expectedVersion).toBe('0');
    expect((ops.find((o) => o.localId === 'mgmt_seg')?.value?.addressing as Record<string, unknown>).ipv6).toEqual({ mode: 'none' });
    expect(natOp?.expectedVersion).toBe('0');
    expect(dnsOp?.expectedVersion).toBe('0');
    expect(dnsOp?.value).toEqual({
      mode: 'forward',
      upstreams: [{ address: '1.1.1.1', protocol: 'do53' }, { address: '9.9.9.9', protocol: 'do53' }],
      segments: ['@mgmt_seg'],
    });
    expect((wanSeg?.value?.addressing as Record<string, unknown>).dns).toBeUndefined();
    const ruleNames = ops.filter((o) => o.collection === 'rules').map((o) => o.value?.name);
    // The renderer admits the web interface on management itself (#430): no rule or alias opens a port for it.
    expect(ruleNames).toEqual(['Allow DNS on LAN', 'Allow LAN to WAN']);
    expect(ops.filter((o) => o.collection === 'aliases.ports').map((o) => o.value?.name)).toEqual(['DNS (UDP)', 'DNS (TCP)']);
  });

  it('builds PPPoE WAN operations (untagged and VLAN-tagged with IPv6 delegation) and completes the wizard PPPoE flow', async () => {
    const basePppoe: SetupNetworkDraft = {
      mgmtMac: '52:54:00:AA:BB:01',
      mgmtName: 'enp1s0',
      mgmtIpv4Address: '192.168.1.1/24',
      serveDhcp: true,
      dhcpStart: '192.168.1.100',
      dhcpEnd: '192.168.1.199',
      serveDns: true,
      wanMac: '52:54:00:AA:BB:02',
      wanName: 'enp2s0',
      wanIpv4Mode: 'pppoe',
      wanIpv4Address: '',
      wanIpv4Gateway: '',
      wanPppoeUsername: 'kpn@internet',
      wanPppoePassword: 'secret-pw',
      wanPppoeVlanId: '6',
      wanIpv6Mode: 'dhcp6',
      wanIpv6Address: '',
      wanIpv6Gateway: '',
      wanDhcp6PrefixLen: '56',
      wanDnsServers: '',
    };
    const taggedOps = buildSetupOperations(basePppoe, { existingSecrets: ['PPPOE_WAN_PASSWORD'] });
    expect(taggedOps.find((o) => o.localId === 'wan_port')?.value).toEqual({
      name: 'enp2s0', kind: 'ethernet', permanentMac: '52:54:00:aa:bb:02', mtu: 1500, enabled: true,
    });
    expect(taggedOps.find((o) => o.localId === 'wan_vlan')?.value).toEqual({
      name: 'enp2s0.6', kind: 'vlan', parent: '@wan_port', vlanId: 6, mtu: 1500, enabled: true,
    });
    expect(taggedOps.find((o) => o.localId === 'wan_link')?.value).toEqual({
      name: 'WAN PPPoE',
      kind: 'pppoe',
      parent: '@wan_vlan',
      mtu: 1492,
      enabled: true,
      username: 'kpn@internet',
      password: { secret: 'PPPOE_WAN_PASSWORD_2', set: 'secret-pw', expectedVersion: '0' },
    });
    expect(taggedOps.find((o) => o.localId === 'wan_seg')?.value).toEqual({
      name: 'WAN',
      link: '@wan_link',
      zone: '@wan_zone',
      addressing: { ipv4: { mode: 'ppp' }, ipv6: { mode: 'dhcp6', requestPrefixLength: 56 } },
    });
    // The WAN's delegated prefix is not put on management, which takes a static IPv4 address only.
    expect((taggedOps.find((o) => o.localId === 'mgmt_seg')?.value?.addressing as Record<string, unknown>).ipv6).toEqual({ mode: 'none' });

    // Untagged PPPoE omits wan_vlan, attaches directly to @wan_port, and ignores stale static IPv6 / wanDnsServers.
    const untaggedOps = buildSetupOperations({ ...basePppoe, wanPppoeVlanId: '', wanIpv6Mode: 'static', wanDnsServers: '1.1.1.1' });
    expect(untaggedOps.find((o) => o.localId === 'wan_vlan')).toBeUndefined();
    expect(untaggedOps.find((o) => o.localId === 'wan_link')?.value?.parent).toBe('@wan_port');
    expect((untaggedOps.find((o) => o.localId === 'wan_seg')?.value?.addressing as Record<string, unknown>).ipv6).toEqual({ mode: 'none' });
    expect(untaggedOps.find((o) => o.collection === 'dns')?.value).toEqual({ mode: 'recursive', segments: ['@mgmt_seg'] });

    // Interactive wizard PPPoE flow (including existing secret collision avoidance, static IPv6 reset, and VLAN ID validation).
    const fetchMock = fetchRoutes({
      '/api/v1/status/system': { version: '0.5.0-a.5', hostname: 'andaru-gw', time: '2026-11-24T17:00:00Z', bootedAt: null },
      '/api/v1/status/links': { items: sampleLinks },
      '/api/v1/config': { savedVersion: '0', unusedSecrets: ['PPPOE_WAN_PASSWORD'], value: { links: [], segments: [], zones: [], roles: [] } },
      'POST /api/v1/config/changes': () => new Response(JSON.stringify({ savedVersion: '1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      '/api/v1/preview/network?savedVersion=1': { savedVersion: '1', resolved: [], findings: [] },
      'POST /api/v1/applies': () => new Response(JSON.stringify({ id: '1', state: 'awaiting_confirmation', savedVersion: '1', deadline: '2026-11-24T17:03:00Z' }), { status: 201, headers: { 'Content-Type': 'application/json' } }),
    });
    const admin = session(['status.read', 'configuration.read', 'configuration.write', 'configuration.apply']);
    render(<SetupWizardScreen api={new ApiClient('csrf-tok')} session={admin} onComplete={vi.fn()} />);

    await screen.findByLabelText(/Appliance hostname/i);
    await userEvent.click(screen.getByRole('button', { name: /Next: Management LAN/i }));
    await userEvent.click(await screen.findByRole('button', { name: /Next: WAN/i }));

    // Selecting Static IPv6 then switching WAN IPv4 to PPPoE resets IPv6 to None and disables Static IPv6.
    const staticRadios = screen.getAllByRole('radio', { name: 'Static' });
    await userEvent.click(staticRadios[1]);
    await userEvent.click(screen.getByRole('radio', { name: 'PPPoE' }));
    expect(staticRadios[1]).toBeDisabled();
    const nextReview = screen.getByRole('button', { name: /Next: Review & Apply/i });
    expect(nextReview).toBeDisabled();

    await userEvent.type(screen.getByLabelText(/^PPPoE username/i), 'fiber@isp.example');
    await userEvent.type(screen.getByLabelText(/^PPPoE password/i), 'super-secret');
    const vlanInput = screen.getByLabelText(/^WAN VLAN ID/i);
    await userEvent.type(vlanInput, '006');
    expect(screen.getByText('A VLAN ID is a whole number from 1 to 4094.')).toBeInTheDocument();
    expect(nextReview).toBeDisabled();
    await userEvent.clear(vlanInput);
    await userEvent.type(vlanInput, '35');
    expect(nextReview).toBeEnabled();

    await userEvent.click(nextReview);
    expect(screen.getByText(/PPPoE \(fiber@isp\.example, VLAN 35\)/)).toBeInTheDocument();
    expect(screen.queryByText(/super-secret/)).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /Save and apply/i }));
    expect(await screen.findByText(/Configuration applied — confirm connectivity/i)).toBeInTheDocument();
    const sentBody = JSON.parse(String(fetchMock.mock.calls.find(([url]) => url === '/api/v1/config/changes')?.[1]?.body)) as { operations: Array<{ localId?: string; value?: Record<string, unknown> }> };
    expect(sentBody.operations.find((op) => op.localId === 'wan_link')?.value).toMatchObject({
      kind: 'pppoe',
      parent: '@wan_vlan',
      username: 'fiber@isp.example',
      password: { secret: 'PPPOE_WAN_PASSWORD_2', set: 'super-secret', expectedVersion: '0' },
    });
  });
});
