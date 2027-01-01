import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { apply, pointers } from '../test/fixtures';
import { render } from '../test/render';
import { trafficCodeText } from '../trafficDisplay';
import type { TrafficPrefill } from '../trafficPrefill';
import type { Snapshot, TrafficSimulateResponse } from '../types';
import { TrafficFlowScreen } from './TrafficFlowScreen';

afterEach(() => {
  vi.restoreAllMocks();
});

const savedSnapshot: Snapshot = {
  state: 'saved',
  savedVersion: '5',
  value: {
    links: [
      { id: 'lnk_wan', name: 'eth0', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_lan', name: 'eth1', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_guest', name: 'eth2', kind: 'ethernet', mtu: 1500, enabled: true },
    ],
    segments: [
      { id: 'seg_lan', name: 'LAN', link: 'lnk_lan', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } },
      { id: 'seg_wan', name: 'WAN', link: 'lnk_wan', zone: 'zon_wan', addressing: { ipv4: { mode: 'static', addresses: ['203.0.113.2/24'], gateway: '203.0.113.1' }, ipv6: { mode: 'none' } } },
      { id: 'seg_guest', name: 'Guest', link: 'lnk_guest', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.50.1/24'] }, ipv6: { mode: 'none' } } },
    ],
    zones: [
      { id: 'zon_lan', name: 'LAN', color: 'green' },
      { id: 'zon_wan', name: 'WAN', color: 'red' },
    ],
    management: { segment: 'seg_lan' },
    rules: [
      { id: 'rul_allow', name: 'Allow LAN HTTPS', enabled: true, action: 'accept', from: { zones: ['zon_lan'], addresses: [] }, to: { zones: ['zon_wan'], addresses: [] }, ports: [], log: false },
    ],
    nat: { outbound: { mode: 'automatic' } },
  },
};

const liveConfigValue: Snapshot['value'] = {
  ...savedSnapshot.value,
  segments: savedSnapshot.value.segments.filter((s) => s.id !== 'seg_guest'),
  rules: [],
};

const allowedResponse: TrafficSimulateResponse = {
  mode: 'saved',
  version: '6',
  targetKind: 'address',
  target: '1.1.1.1',
  verdict: 'accept',
  verdictCode: 'label.allowed',
  chain: 'forward',
  originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
  finalTuple: 'TCP 203.0.113.2 → 1.1.1.1:443',
  decidedBy: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 },
  warnings: [],
  steps: [
    { id: 'ingress', stage: 'ingress', status: 'pass', code: 'ingress.entersVia', params: { segment: 'LAN', link: 'eth1', zone: 'LAN' }, ref: { collection: 'segments', id: 'seg_lan', name: 'LAN' }, zone: { id: 'zon_lan', name: 'LAN', color: 'green' }, tuple: 'TCP 192.168.1.50 → 1.1.1.1:443' },
    { id: 'prerouting', stage: 'prerouting', status: 'info', code: 'prerouting.none' },
    { id: 'routing', stage: 'routing', status: 'pass', code: 'routing.defaultGateway', params: { segment: 'WAN', gateway: '203.0.113.1', zone: 'WAN' }, ref: { collection: 'segments', id: 'seg_wan', name: 'WAN' }, zone: { id: 'zon_wan', name: 'WAN', color: 'red' }, noteCode: 'routing.chain', noteParams: { chain: 'forward' } },
    { id: 'filter', stage: 'filter', status: 'accept', code: 'filter.rule', params: { number: 1, name: 'Allow LAN HTTPS', action: 'accept' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
    { id: 'postrouting', stage: 'postrouting', status: 'transform', code: 'postrouting.outbound', params: { address: '203.0.113.2', segment: 'WAN' }, ref: { collection: 'nat.outbound' }, tuple: '192.168.1.50 → 203.0.113.2' },
    { id: 'verdict', stage: 'verdict', status: 'accept', code: 'verdict.forwarded', params: { segment: 'WAN' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 }, tuple: 'TCP 203.0.113.2 → 1.1.1.1:443' },
  ],
};

const droppedLiveResponse: TrafficSimulateResponse = {
  mode: 'live',
  version: '4',
  targetKind: 'address',
  target: '1.1.1.1',
  verdict: 'drop',
  verdictCode: 'label.dropped',
  chain: 'forward',
  originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
  finalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
  decidedBy: { collection: 'policy', id: 'forward', kind: 'defaultPolicy' },
  warnings: [],
  steps: [
    { id: 'ingress', stage: 'ingress', status: 'pass', code: 'ingress.entersVia', params: { segment: 'LAN', link: 'eth1', zone: 'LAN' }, ref: { collection: 'segments', id: 'seg_lan', name: 'LAN' } },
    { id: 'prerouting', stage: 'prerouting', status: 'info', code: 'prerouting.none' },
    { id: 'routing', stage: 'routing', status: 'pass', code: 'routing.defaultGateway', params: { segment: 'WAN', gateway: '203.0.113.1', zone: 'WAN' }, ref: { collection: 'segments', id: 'seg_wan', name: 'WAN' } },
    { id: 'filter', stage: 'filter', status: 'drop', code: 'filter.defaultPolicy', params: { chain: 'forward' }, ref: { collection: 'policy', id: 'forward', kind: 'defaultPolicy' } },
    { id: 'verdict', stage: 'verdict', status: 'drop', code: 'verdict.dropped', ref: { collection: 'policy', id: 'forward', kind: 'defaultPolicy' } },
  ],
};

function savedAndLiveRoutes(onSimulate: (body: Record<string, unknown>) => Response) {
  return fetchRoutes({
    '/api/v1/config': savedSnapshot,
    '/api/v1/applies': {
      pointers: { ...pointers, live: 'app_live', confirmed: 'app_live' },
      unapplied: true,
      items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed' })],
    },
    '/api/v1/versions/4': {
      state: 'saved',
      id: '4',
      createdAt: '2026-11-26T10:00:00Z',
      actor: 'admin',
      changedObjectCount: 1,
      value: liveConfigValue,
      changes: [],
    },
    'POST /api/v1/traffic/simulate': (init) => onSimulate(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>),
  });
}

function renderSimulator(onSessionLost = vi.fn(), canWrite = false) {
  render(
    <MemoryRouter>
      <TrafficFlowScreen api={new ApiClient('csrf')} onSessionLost={onSessionLost} canWrite={canWrite} />
    </MemoryRouter>,
  );
  return { onSessionLost };
}

describe('TrafficFlowScreen', () => {
  it.each([true, false])('shows change advice only for writers (canWrite=%s)', async (canWrite) => {
    const user = userEvent.setup();
    savedAndLiveRoutes(() => jsonResponse(200, {
      ...allowedResponse,
      changes: [{ layer: 'rules', code: 'add_rule', action: 'drop', entry: '192.168.1.50', destination: '1.1.1.1', above: allowedResponse.decidedBy }],
    }));
    renderSimulator(vi.fn(), canWrite);
    await screen.findByText('Connection to test');
    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await screen.findByText('Allowed');
    const advice = screen.queryByRole('button', { name: 'Not what you expected? Click here.' });
    expect(Boolean(advice)).toBe(canWrite);
  });

  // Guest has an IPv6 network. WAN is the uplink for IPv4, and LAN for IPv6.
  const ingressSnapshot = (change: (segments: Snapshot['value']['segments']) => Snapshot['value']['segments'] = (all) => all): Snapshot => ({ ...savedSnapshot, value: { ...savedSnapshot.value,
    segments: change(savedSnapshot.value.segments.map((s) => ({ ...s, addressing: { ...s.addressing, ipv6: { seg_lan: { mode: 'slaac' }, seg_wan: { mode: 'none' }, seg_guest: { mode: 'static', addresses: ['fd00:50::1/64'] } }[s.id]! } }))),
    routes: [
      { id: 'rte_2', name: 'All sites', destination: '10.0.0.0/8', target: { kind: 'segment', id: 'seg_lan' }, gateway: '192.168.1.2', enabled: true },
      { id: 'rte_1', name: 'Site', destination: '10.5.0.0/16', target: { kind: 'segment', id: 'seg_guest' }, gateway: '192.168.50.2', enabled: true },
      { id: 'rte_3', name: 'Off', destination: '172.16.0.0/12', target: { kind: 'segment', id: 'seg_lan' }, gateway: '192.168.1.2', enabled: false },
    ] } });
  const openLink = async (probe: Pick<TrafficPrefill, 'source'> & Partial<TrafficPrefill>, snapshot: Snapshot = ingressSnapshot()) => {
    const fetchMock = fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      '/api/v1/preview/network': { resolved: [{ link: 'lnk_guest', interface: 'ens22' }], findings: [] },
    });
    render(<MemoryRouter><TrafficFlowScreen api={new ApiClient()} prefill={{ protocol: 'tcp', destination: '1.1.1.1', ...probe }} onSessionLost={vi.fn()} /></MemoryRouter>);
    const ingress: HTMLInputElement = await screen.findByLabelText(/^Ingress/, { selector: 'input' });
    return { fetchMock, ingress };
  };

  it('fills the form from a link, and waits for a press', async () => {
    const { fetchMock } = await openLink({ source: '192.168.50.9', sourcePort: 5353, protocol: 'udp', port: 53 });
    expect(screen.getByLabelText(/^Source address/)).toHaveValue('192.168.50.9');
    expect(screen.getByLabelText(/^Source port/)).toHaveValue('5353');
    expect(screen.getByLabelText(/^Destination address/)).toHaveValue('1.1.1.1');
    expect(screen.getByLabelText('Protocol')).toHaveValue('udp');
    expect(screen.getByLabelText(/^Destination port/)).toHaveValue('53');
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes('/traffic/simulate'))).toBe(false);
  });

  it('keeps upstream resolution off when submitting a DNS log prefill', async () => {
    const simulate = vi.fn((body: Record<string, unknown>) => jsonResponse(200, { ...allowedResponse, target: body.destination }));
    savedAndLiveRoutes(simulate);
    render(<MemoryRouter><TrafficFlowScreen api={new ApiClient()} onSessionLost={vi.fn()} prefill={{ source: '192.168.1.50', destination: 'www.example.test', protocol: 'tcp', port: 443, resolveUpstream: false }} /></MemoryRouter>);
    await screen.findByText('Connection to test');
    expect(simulate).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(simulate).toHaveBeenCalledWith(expect.objectContaining({ destination: 'www.example.test', resolveUpstream: false })));
  });

  it('keeps unspecified ports empty', async () => {
    await openLink({ source: '192.168.50.9' });
    expect(screen.getByLabelText('Protocol')).toHaveValue('tcp');
    expect(screen.getByLabelText(/^Source port/)).toHaveValue('');
    expect(screen.getByLabelText(/^Destination port/)).toHaveValue('');
  });

  it.each([
    ['a host of a segment', { source: '192.168.50.9' }, /^Guest/],
    ['an IPv6 host of a segment', { source: 'fd00:50::9' }, /^Guest/],
    ['a network behind a router, by the longest route', { source: '10.5.1.1' }, /^Guest/],
    ['a network whose route is off', { source: '172.16.1.1' }, /^WAN/],
    ['the internet', { source: '8.8.8.8' }, /^WAN/],
    ['the internet, IPv6', { source: '2001:db8::9' }, /^LAN/],
    ['a packet whose interface is known', { source: '8.8.8.8', ingressInterface: 'ens22' }, /^Guest/],
    ['an interface that is no segment, such as a VPN', { source: '8.8.8.8', ingressInterface: 'wg0' }, /^$/],
  ])('chooses where a packet enters: %s', async (_, probe, expected) => {
    expect((await openLink(probe)).ingress.value).toMatch(expected);
  });

  it('leaves it to the user where a packet enters while the configuration does not say', async () => {
    const delegated = ingressSnapshot((all) => all.map((s) => s.id === 'seg_guest' ? { ...s, addressing: { ...s.addressing, ipv6: { mode: 'delegated', from: 'seg_lan' } } } : s));
    const { ingress } = await openLink({ source: '2001:db8::9' }, delegated);
    expect(ingress).toHaveValue('');
    expect(ingress).toHaveAttribute('placeholder', 'Choose an interface');
    cleanup();
    const twoUplinks = ingressSnapshot((all) => all.map((s) => s.id === 'seg_guest' ? { ...s, addressing: { ...s.addressing, ipv4: { mode: 'dhcp' } } } : s));
    expect((await openLink({ source: '8.8.8.8' }, twoUplinks)).ingress).toHaveValue('');
  });

  it('updates the suggested ingress when the linked source is edited', async () => {
    const { ingress } = await openLink({ source: '192.168.50.9' });
    expect(ingress.value).toMatch(/^Guest/);
    const source = screen.getByLabelText(/^Source address/);
    await userEvent.clear(source);
    await userEvent.type(source, '192.168.1.50');
    expect(ingress.value).toMatch(/^LAN/);
  });

  it('does not suggest a disabled interface when its subnet covers the source', async () => {
    const enabled = ingressSnapshot();
    const disabled = { ...enabled, value: {
      ...enabled.value,
      links: enabled.value.links.map((link) => link.id === 'lnk_guest' ? { ...link, enabled: false } : link),
    } };
    expect((await openLink({ source: '192.168.50.9' }, disabled)).ingress.value).not.toMatch(/^Guest/);
  });

  it('prefers the lower-metric route with the same prefix length', async () => {
    const snapshot = ingressSnapshot();
    snapshot.value.routes = [
      { id: 'rte_backup', name: 'Backup', destination: '10.5.0.0/16', target: { kind: 'segment', id: 'seg_lan' }, metric: 300, enabled: true },
      { id: 'rte_primary', name: 'Primary', destination: '10.5.0.0/16', target: { kind: 'segment', id: 'seg_guest' }, metric: 100, enabled: true },
    ];
    expect((await openLink({ source: '10.5.1.1' }, snapshot)).ingress.value).toMatch(/^Guest/);
  });

  it('leaves ingress unselected for a network reached through a VPN route', async () => {
    const snapshot = ingressSnapshot();
    snapshot.value.routes = [{ id: 'rte_remote', name: 'Remote', destination: '10.5.0.0/16', target: { kind: 'wireguard', id: 'wg_remote' }, enabled: true }];
    expect((await openLink({ source: '10.5.1.1' }, snapshot)).ingress).toHaveValue('');
  });

  it('finds a recorded interface in Live when Saved has removed it', async () => {
    const link = { link: 'lnk_guest', interface: 'ens22' };
    const saved = { ...savedSnapshot, value: {
      ...savedSnapshot.value,
      links: savedSnapshot.value.links.filter(({ id }) => id !== link.link),
      segments: savedSnapshot.value.segments.filter(({ id }) => id !== 'seg_guest'),
    } };
    fetchRoutes({
      '/api/v1/config': saved,
      '/api/v1/applies': { pointers: { ...pointers, live: 'app_live' }, items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed' })], unapplied: true },
      '/api/v1/versions/4': { value: savedSnapshot.value },
      '/api/v1/preview/network?savedVersion=5': { resolved: [], findings: [] },
      '/api/v1/preview/network?savedVersion=4': { resolved: [link], findings: [] },
    });
    render(<MemoryRouter><TrafficFlowScreen api={new ApiClient()} onSessionLost={vi.fn()} prefill={{ source: '192.168.1.50', destination: '1.1.1.1', protocol: 'tcp', port: 443, ingressInterface: 'ens22' }} /></MemoryRouter>);
    const ingress = await screen.findByLabelText(/^Ingress/, { selector: 'input' });
    expect(ingress).toHaveValue('');
    await userEvent.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    expect(ingress).toHaveValue('Guest (LAN · eth2)');
  });

  it('shows the same ingress that comparing a submitted probe uses', async () => {
    const saved = ingressSnapshot();
    const live = { ...saved.value, routes: saved.value.routes!.map((route) => route.id === 'rte_1' ? { ...route, target: { ...route.target, id: 'seg_lan' } } : route) };
    const requests: Record<string, unknown>[] = [];
    fetchRoutes({
      '/api/v1/config': saved,
      '/api/v1/applies': { pointers: { ...pointers, live: 'app_live' }, items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed' })], unapplied: true },
      '/api/v1/versions/4': { value: live },
      'POST /api/v1/traffic/simulate': (init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        requests.push(body);
        return jsonResponse(200, body.mode === 'live' ? droppedLiveResponse : allowedResponse);
      },
    });
    render(<MemoryRouter><TrafficFlowScreen api={new ApiClient()} onSessionLost={vi.fn()} prefill={{ source: '10.5.1.1', destination: '1.1.1.1', protocol: 'tcp', port: 443 }} /></MemoryRouter>);
    const ingress = await screen.findByLabelText(/^Ingress/, { selector: 'input' });
    await userEvent.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText('Allowed')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    await waitFor(() => expect(requests.at(-1)).toMatchObject({ mode: 'live', ingressSegmentId: 'seg_guest' }));
    expect(ingress).toHaveValue('Guest (LAN · eth2)');
  });

  it('has words for what the engine says about a VPN and about the firewall as the source', () => {
    expect(trafficCodeText('verdict.unknown.vpn')).toBe('This traffic may go through a VPN, which the simulator cannot check yet.');
    expect(trafficCodeText('warning.sourceIsFirewall', { address: '203.0.113.2' })).toBe('203.0.113.2 is an address of this firewall, and this simulation covers incoming traffic only.');
  });

  it('renders server 422 field errors, clears submitted probe on 422, normalizes malformed/overflow ports, and toggles protocol', async () => {
    const user = userEvent.setup();
    const requests: Record<string, unknown>[] = [];
    savedAndLiveRoutes((body) => {
      requests.push(body);
      if (body.srcIp === 'bad') {
        return jsonResponse(422, {
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Traffic simulation request is not valid.',
            key: 'api.traffic.validationFailed',
            details: [{ path: '/srcIp', message: 'Enter a valid IPv4 or IPv6 source address.', key: 'api.traffic.field.srcIp' }],
          },
        });
      }
      return jsonResponse(200, allowedResponse);
    });
    renderSimulator();
    await screen.findByText('Connection to test');

    const srcInput = screen.getByLabelText(/^Source address/);
    await user.type(srcInput, 'bad');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText('Enter a valid IPv4 or IPv6 source address.')).toBeInTheDocument();
    expect(srcInput).toHaveFocus();

    // Switching mode after a 422 clears stale field errors and does not re-submit the invalid request.
    const countAfter422 = requests.length;
    await user.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    expect(requests).toHaveLength(countAfter422);
    expect(screen.queryByText('Enter a valid IPv4 or IPv6 source address.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: 'Saved (v5)' }));

    // Non-numeric and huge ports send 0 so the server returns its catalogued 422 instead of 400 JSON error.
    await user.clear(srcInput);
    await user.type(srcInput, '192.168.1.50');
    const srcPortInput = screen.getByLabelText(/^Source port/);
    await user.type(srcPortInput, '9999999999999');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(requests.at(-1)?.srcPort).toBe(0));
    await user.clear(srcPortInput);
    await user.type(srcPortInput, 'abc');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(requests.at(-1)?.srcPort).toBe(0));

    // Protocol toggle to ICMP hides port inputs and shows ICMP type.
    await user.selectOptions(screen.getByLabelText('Protocol'), 'icmp');
    expect(screen.queryByLabelText(/^Destination port/)).not.toBeInTheDocument();
    expect(screen.getByLabelText('ICMP type')).toHaveValue('echo-request');
  });

  it('renders diagram, saved/live switch, stale ingress notice, and clear without duplicating the trace list', async () => {
    const user = userEvent.setup();
    const requests: Record<string, unknown>[] = [];
    savedAndLiveRoutes((body) => {
      requests.push(body);
      return jsonResponse(200, body.mode === 'live' ? droppedLiveResponse : allowedResponse);
    });
    renderSimulator();
    await screen.findByText('Connection to test');

    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));

    expect(await screen.findByText('Allowed')).toBeInTheDocument();
    // Uses the engine-reported version (v6) rather than the page-load snapshot version (v5).
    expect(screen.getByText('Evaluated against Saved (v6)')).toBeInTheDocument();
    expect(screen.getByText('Final: TCP 203.0.113.2 → 1.1.1.1:443')).toBeInTheDocument();
    expect(requests.at(-1)).toMatchObject({ mode: 'saved', ingressSegmentId: 'seg_lan', srcIp: '192.168.1.50', destination: '1.1.1.1', dstPort: 443, resolveUpstream: true });

    const diagram = screen.getByRole('region', { name: 'Flow diagram' });
    const items = within(diagram).getAllByRole('listitem');
    expect(items).toHaveLength(6);
    expect(within(diagram).getAllByRole('link', { name: 'Rule #1 (Allow LAN HTTPS)' })[0]).toHaveAttribute('href', '/firewall/rules#rul_allow');
    expect(diagram).toHaveTextContent('Outbound NAT masqueraded source address to 203.0.113.2 on WAN.');
    // Ingress and Routing show only the interface link without "Decided by".
    expect(items[0]).not.toHaveTextContent('Decided by');
    expect(within(items[0]).getByRole('link', { name: 'Interface LAN' })).toHaveAttribute('href', '/network/interfaces');
    expect(items[2]).not.toHaveTextContent('Decided by');
    expect(within(items[2]).getByRole('link', { name: 'Interface WAN' })).toHaveAttribute('href', '/network/interfaces');
    expect(screen.queryByRole('region', { name: 'Step-by-step trace' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Refresh' })).not.toBeInTheDocument();

    // Switch to Live (v4) -> re-queries API with mode=live and renders Dropped.
    await user.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    expect(await screen.findByText('Dropped')).toBeInTheDocument();
    expect(screen.getByText('Evaluated against Live (v4)')).toBeInTheDocument();
    expect(requests.at(-1)).toMatchObject({ mode: 'live', ingressSegmentId: 'seg_lan' });

    // Switch back to Saved, simulate on Guest (not present in Live), verify seg_guest was sent, then switch to Live -> stale-ingress notice without posting.
    await user.click(screen.getByRole('radio', { name: 'Saved (v5)' }));
    await waitFor(() => expect(requests.at(-1)?.mode).toBe('saved'));
    await user.click(screen.getByLabelText(/^Ingress interface/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: /Guest/ }));
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(requests.at(-1)).toMatchObject({ mode: 'saved', ingressSegmentId: 'seg_guest' }));

    const countBeforeStale = requests.length;
    await user.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    expect(await screen.findByText('Ingress interface not present in selected configuration')).toBeInTheDocument();
    expect(requests).toHaveLength(countBeforeStale);

    // Clear resets notice.
    await user.click(screen.getByRole('button', { name: 'Clear result' }));
    expect(screen.queryByText('Ingress interface not present in selected configuration')).not.toBeInTheDocument();
  });

  it('renders pfBlockerNG unknown verdict (address and domain Core-down) and never Allowed', async () => {
    const user = userEvent.setup();
    const coreDownAddressResponse: TrafficSimulateResponse = {
      mode: 'saved',
      targetKind: 'address',
      target: '198.51.100.1',
      verdict: 'unknown',
      verdictCode: 'label.unknown',
      chain: 'forward',
      originalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
      finalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
      decidedBy: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' },
      warnings: [],
      steps: [
        { id: 'ingress', stage: 'ingress', status: 'pass', code: 'ingress.enters', params: { segment: 'LAN', zone: 'LAN' } },
        { id: 'filter', stage: 'filter', status: 'unknown', code: 'unknown.coreUnavailable', params: { list: 'BadList' }, ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
        { id: 'verdict', stage: 'verdict', status: 'unknown', code: 'verdict.unknown.coreUnavailable', params: { list: 'BadList' }, ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
      ],
    };

    const coreDownDomainResponse: TrafficSimulateResponse = {
      mode: 'saved',
      targetKind: 'domain',
      target: 'down.example',
      verdict: 'unknown',
      verdictCode: 'label.unknown',
      chain: 'none',
      warnings: [],
      steps: [
        { id: 'dns_answer', stage: 'dns', status: 'unknown', code: 'dns.coreUnavailable', params: { target: 'down.example' } },
        { id: 'verdict', stage: 'verdict', status: 'unknown', code: 'verdict.coreUnavailable' },
      ],
    };

    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      'POST /api/v1/traffic/simulate': (init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonResponse(200, body.destination === 'down.example' ? coreDownDomainResponse : coreDownAddressResponse);
      },
    });
    renderSimulator();
    await screen.findByText('Connection to test');

    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    const dstInput = screen.getByLabelText(/^Destination address/);
    await user.type(dstInput, '198.51.100.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));

    expect(await screen.findAllByText('Unknown')).not.toHaveLength(0);
    expect(screen.queryByText('Allowed')).not.toBeInTheDocument();
    expect(screen.getAllByText('pfBlockerNG did not answer, so its lists could not be checked.').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Could not check:/).length).toBeGreaterThan(0);
    expect(screen.queryByText(/Decided by/)).not.toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'pfBlockerNG IP list (BadList)' })[0]).toHaveAttribute('href', '/pfblockerng/ip');

    // Domain Core-down (with omitted tuples) renders Unknown with DNS wording and never Allowed.
    await user.clear(dstInput);
    await user.type(dstInput, 'down.example');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findAllByText('pfBlockerNG did not answer, so the domain lookup could not be checked.')).not.toHaveLength(0);
    expect(screen.queryByText('Allowed')).not.toBeInTheDocument();
  });

  it('renders multi-target domain DNS steps, target switching, and domain-level verdict overrides', async () => {
    const user = userEvent.setup();
    const domainResponse: TrafficSimulateResponse = {
      mode: 'saved',
      targetKind: 'domain',
      target: 'example.com',
      verdict: 'drop',
      verdictCode: 'label.someBlocked',
      chain: 'forward',
      originalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
      finalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
      decidedBy: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' },
      warnings: [{ code: 'warning.liveDns' }, { code: 'warning.noManagement' }],
      steps: [
        { id: 'dns_access', stage: 'dns', status: 'pass', code: 'dns.access.allowed' },
        { id: 'dns_answer', stage: 'dns', status: 'pass', code: 'dns.answer.answered', params: { rcode: 'NOERROR', addresses: '198.51.100.1, 1.1.1.1' } },
        { id: 'filter', stage: 'filter', status: 'reject', code: 'filter.pfbDenyOutbound', params: { name: 'BadList', entry: '198.51.100.0/24', feeds: 'Spamhaus' }, ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
        { id: 'verdict', stage: 'verdict', status: 'reject', code: 'verdict.rejected', ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
      ],
      targets: [
        {
          address: '198.51.100.1',
          verdict: 'reject',
          verdictCode: 'label.rejected',
          chain: 'forward',
          originalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
          finalTuple: 'TCP 192.168.1.50 → 198.51.100.1:443',
          decidedBy: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' },
          warnings: [{ code: 'warning.noManagement' }],
          steps: [
            { id: 'filter', stage: 'filter', status: 'reject', code: 'filter.pfbDenyOutbound', params: { name: 'BadList', entry: '198.51.100.0/24', feeds: 'Spamhaus' }, ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
            { id: 'verdict', stage: 'verdict', status: 'reject', code: 'verdict.rejected', ref: { collection: 'pfblockerng.ipLists', id: 'ipl_bad', name: 'BadList' } },
          ],
        },
        {
          address: '1.1.1.1',
          verdict: 'accept',
          verdictCode: 'label.allowed',
          chain: 'forward',
          originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
          finalTuple: 'TCP 203.0.113.2 → 1.1.1.1:443',
          decidedBy: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 },
          warnings: [],
          steps: [
            { id: 'filter', stage: 'filter', status: 'accept', code: 'filter.rule', params: { number: 1, name: 'Allow LAN HTTPS', action: 'accept' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
            { id: 'verdict', stage: 'verdict', status: 'accept', code: 'verdict.forwarded', params: { segment: 'WAN' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
          ],
        },
      ],
    };

    const truncatedDomainResponse: TrafficSimulateResponse = {
      mode: 'saved',
      targetKind: 'domain',
      target: 'cdn.example',
      verdict: 'unknown',
      verdictCode: 'label.unknown',
      chain: 'forward',
      originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
      finalTuple: 'TCP 203.0.113.2 → 1.1.1.1:443',
      warnings: [{ code: 'warning.targetsTruncated', params: { limit: 16 } }],
      steps: [
        { id: 'dns_answer', stage: 'dns', status: 'pass', code: 'dns.answer.answered' },
        { id: 'filter', stage: 'filter', status: 'accept', code: 'filter.rule', params: { number: 1, name: 'Allow LAN HTTPS', action: 'accept' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
        { id: 'verdict', stage: 'verdict', status: 'unknown', code: 'verdict.targetsTruncated', params: { limit: 16 } },
      ],
      targets: [
        {
          address: '1.1.1.1',
          verdict: 'accept',
          verdictCode: 'label.allowed',
          chain: 'forward',
          originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
          finalTuple: 'TCP 203.0.113.2 → 1.1.1.1:443',
          decidedBy: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 },
          warnings: [],
          steps: [
            { id: 'filter', stage: 'filter', status: 'accept', code: 'filter.rule', params: { number: 1, name: 'Allow LAN HTTPS', action: 'accept' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
            { id: 'verdict', stage: 'verdict', status: 'accept', code: 'verdict.forwarded', params: { segment: 'WAN' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
          ],
        },
        {
          address: '1.0.0.1',
          verdict: 'accept',
          verdictCode: 'label.allowed',
          chain: 'forward',
          originalTuple: 'TCP 192.168.1.50 → 1.0.0.1:443',
          finalTuple: 'TCP 203.0.113.2 → 1.0.0.1:443',
          decidedBy: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 },
          warnings: [],
          steps: [
            { id: 'filter', stage: 'filter', status: 'accept', code: 'filter.rule', params: { number: 1, name: 'Allow LAN HTTPS', action: 'accept' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
            { id: 'verdict', stage: 'verdict', status: 'accept', code: 'verdict.forwarded', params: { segment: 'WAN' }, ref: { collection: 'rules', id: 'rul_allow', name: 'Allow LAN HTTPS', number: 1 } },
          ],
        },
      ],
    };

    const dnsBlockedMultiResponse: TrafficSimulateResponse = {
      mode: 'saved',
      targetKind: 'domain',
      target: 'ads.example',
      verdict: 'drop',
      verdictCode: 'label.dnsBlocked',
      chain: 'forward',
      originalTuple: 'TCP 192.168.1.50 → 1.1.1.1:443',
      finalTuple: 'TCP 203.0.113.2 → 1.1.1.1:443',
      decidedBy: { collection: 'dns' },
      warnings: [],
      steps: [
        { id: 'dns_layers', stage: 'dns', status: 'blocked', code: 'dns.layers.block' },
        { id: 'verdict', stage: 'verdict', status: 'blocked', code: 'verdict.dnsBlocked', params: { target: 'ads.example' }, ref: { collection: 'dns' } },
      ],
      targets: truncatedDomainResponse.targets,
    };

    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      'POST /api/v1/traffic/simulate': (init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        if (body.destination === 'cdn.example') return jsonResponse(200, truncatedDomainResponse);
        if (body.destination === 'ads.example') return jsonResponse(200, dnsBlockedMultiResponse);
        return jsonResponse(200, domainResponse);
      },
    });
    renderSimulator();
    await screen.findByText('Connection to test');

    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    const dstInput = screen.getByLabelText(/^Destination address/);
    await user.type(dstInput, 'example.com');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));

    expect(await screen.findByText('Some addresses blocked')).toBeInTheDocument();
    expect(screen.getByText('Resolved addresses (2)')).toBeInTheDocument();
    expect(screen.getAllByText(/pfB-DNS would return a DNS answer/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/DNS checks ask the live pfB-DNS service/i)).toBeInTheDocument();
    // Primary target's per-target warning is visible on target 1, but must NOT leak onto target 2.
    expect(screen.getByText(/No usable management segment is configured/i)).toBeInTheDocument();

    const firstTargetBtn = screen.getByRole('button', { name: /198\.51\.100\.1/ });
    const secondTargetBtn = screen.getByRole('button', { name: /1\.1\.1\.1/ });
    expect(firstTargetBtn).toHaveAttribute('aria-pressed', 'true');
    expect(secondTargetBtn).toHaveAttribute('aria-pressed', 'false');

    await user.click(secondTargetBtn);
    expect(secondTargetBtn).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('Showing trace for 1.1.1.1')).toBeInTheDocument();
    expect(screen.getByText('Final: TCP 203.0.113.2 → 1.1.1.1:443')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Flow diagram' })).toHaveTextContent('Matched rule #1 "Allow LAN HTTPS": accept.');
    expect(screen.queryByText(/No usable management segment is configured/i)).not.toBeInTheDocument();
    expect(screen.getByText(/DNS checks ask the live pfB-DNS service/i)).toBeInTheDocument();

    // Multi-target domain with verdict.targetsTruncated shows overall Unknown + reason in header while keeping the selected target's trace intact.
    await user.clear(dstInput);
    await user.type(dstInput, 'cdn.example');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText(/only the first 16 were traced/i)).toBeInTheDocument();
    expect(screen.getByText(/Cannot confirm verdict because only the first 16 resolved addresses were traced/i)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Flow diagram' })).toHaveTextContent('Traffic is forwarded out WAN.');

    // Multi-target domain with verdict.dnsBlocked hides withheld targets so the UI never shows them as Resolved/Allowed.
    await user.clear(dstInput);
    await user.type(dstInput, 'ads.example');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText('Blocked by DNS')).toBeInTheDocument();
    expect(screen.queryByText(/Resolved addresses/i)).not.toBeInTheDocument();
    expect(screen.queryByText('Allowed')).not.toBeInTheDocument();
    const blockedDiagram = screen.getByRole('region', { name: 'Flow diagram' });
    expect(blockedDiagram).toHaveTextContent('pfB-DNS would block ads.example.');
    expect(blockedDiagram).not.toHaveTextContent('Traffic is forwarded out WAN.');
  });

  it('guards out-of-order responses and clears stale verdict while switching mode', async () => {
    const user = userEvent.setup();
    const pending: Array<(resp: Response) => void> = [];

    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': {
        pointers: { ...pointers, live: 'app_live', confirmed: 'app_live' },
        unapplied: true,
        items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed' })],
      },
      '/api/v1/versions/4': {
        state: 'saved',
        id: '4',
        createdAt: '2026-11-26T10:00:00Z',
        actor: 'admin',
        changedObjectCount: 1,
        value: liveConfigValue,
        changes: [],
      },
      'POST /api/v1/traffic/simulate': () => new Promise<Response>((resolve) => {
        pending.push(resolve);
      }),
    });
    renderSimulator();
    await screen.findByText('Connection to test');

    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(pending).toHaveLength(1));

    // Resolve Saved first so Allowed is rendered, then switch to Live while Live is still pending -> Allowed must clear immediately.
    pending[0](jsonResponse(200, allowedResponse));
    expect(await screen.findByText('Allowed')).toBeInTheDocument();
    expect(screen.getByText('Evaluated against Saved (v6)')).toBeInTheDocument();

    await user.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    await waitFor(() => expect(pending).toHaveLength(2));
    expect(screen.queryByText('Allowed')).not.toBeInTheDocument();

    // Switch back to Saved while Live (#2) is still in flight; resolve Saved (#3) first, then let stale Live (#2) finish its JSON decode.
    await user.click(screen.getByRole('radio', { name: 'Saved (v5)' }));
    await waitFor(() => expect(pending).toHaveLength(3));
    pending[2](jsonResponse(200, allowedResponse));
    expect(await screen.findByText('Allowed')).toBeInTheDocument();
    expect(screen.getByText('Evaluated against Saved (v6)')).toBeInTheDocument();

    let markStaleRead!: () => void;
    const staleRead = new Promise<void>((resolve) => {
      markStaleRead = resolve;
    });
    const staleResp = jsonResponse(200, droppedLiveResponse);
    const origText = staleResp.text.bind(staleResp);
    staleResp.text = async () => {
      const text = await origText();
      markStaleRead();
      return text;
    };
    const origJson = staleResp.json.bind(staleResp);
    staleResp.json = async () => {
      const value: unknown = await origJson();
      markStaleRead();
      return value;
    };

    pending[1](staleResp);
    await act(async () => {
      await staleRead;
      await Promise.resolve();
    });

    expect(screen.getByText('Allowed')).toBeInTheDocument();
    expect(screen.queryByText('Dropped')).not.toBeInTheDocument();
    expect(screen.getByText('Evaluated against Saved (v6)')).toBeInTheDocument();

    // Live response without version (standby) uses unversioned label rather than cached Live (v4).
    await user.click(screen.getByRole('radio', { name: 'Live (v4)' }));
    await waitFor(() => expect(pending).toHaveLength(4));
    pending[3](jsonResponse(200, { ...droppedLiveResponse, version: undefined }));
    expect(await screen.findByText('Dropped')).toBeInTheDocument();
    expect(screen.getByText('Evaluated against Live configuration')).toBeInTheDocument();

    // Editing a field while a request is pending invalidates a delayed 422 for the previous draft.
    const srcInput = screen.getByLabelText(/^Source address/);
    await user.clear(srcInput);
    await user.type(srcInput, 'bad');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(pending).toHaveLength(5));
    await user.clear(srcInput);
    await user.type(srcInput, '192.168.1.50');

    let mark422Read!: () => void;
    const err422Read = new Promise<void>((resolve) => {
      mark422Read = resolve;
    });
    const stale422 = jsonResponse(422, {
      error: {
        code: 'VALIDATION_FAILED',
        message: 'Traffic simulation request is not valid.',
        details: [{ path: '/srcIp', message: 'Enter a valid IPv4 or IPv6 source address.', key: 'api.traffic.field.srcIp' }],
      },
    });
    const origErrText = stale422.text.bind(stale422);
    stale422.text = async () => {
      const text = await origErrText();
      mark422Read();
      return text;
    };
    const origErrJson = stale422.json.bind(stale422);
    stale422.json = async () => {
      const value: unknown = await origErrJson();
      mark422Read();
      return value;
    };
    pending[4](stale422);
    await act(async () => {
      await err422Read;
      await Promise.resolve();
    });
    expect(screen.queryByText('Enter a valid IPv4 or IPv6 source address.')).not.toBeInTheDocument();
  });

  it('shows empty-config prompt, hidden-field 422 alert, API errors, and propagates 401 session loss on load and submit', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [] } },
      '/api/v1/applies': { pointers, unapplied: true, items: [] },
    });
    renderSimulator();
    expect(await screen.findByText('No segments configured')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Interfaces' })).toHaveAttribute('href', '/network/interfaces');
    cleanup();

    // 422 on a non-rendered field (/mode) shows the error alert rather than failing silently.
    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      'POST /api/v1/traffic/simulate': () => jsonResponse(422, {
        error: {
          code: 'VALIDATION_FAILED',
          message: 'Traffic simulation request is not valid.',
          details: [{ path: '/mode', message: 'Choose saved or live configuration.' }],
        },
      }),
    });
    renderSimulator();
    await screen.findByText('Connection to test');
    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText('Simulation failed')).toBeInTheDocument();
    expect(screen.getByText('Choose saved or live configuration.')).toBeInTheDocument();
    cleanup();

    // 503 on simulate shows an error alert (never Allowed).
    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      'POST /api/v1/traffic/simulate': () => jsonResponse(503, { error: { code: 'TRAFFIC_UNAVAILABLE', message: 'Traffic simulation is unavailable.' } }),
    });
    renderSimulator();
    await screen.findByText('Connection to test');
    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    expect(await screen.findByText('Simulation failed')).toBeInTheDocument();
    expect(screen.getByText('Traffic simulation is unavailable.')).toBeInTheDocument();
    cleanup();

    // 401 on POST /api/v1/traffic/simulate propagates session loss.
    const onSubmitSessionLost = vi.fn();
    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': { pointers, unapplied: false, items: [] },
      'POST /api/v1/traffic/simulate': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Expired.' } }),
    });
    renderSimulator(onSubmitSessionLost);
    await screen.findByText('Connection to test');
    await user.type(screen.getByLabelText(/^Source address/), '192.168.1.50');
    await user.type(screen.getByLabelText(/^Destination address/), '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Simulate traffic' }));
    await waitFor(() => expect(onSubmitSessionLost).toHaveBeenCalledTimes(1));
    cleanup();

    // 401 on initial config load propagates session loss.
    const onLoadSessionLost = vi.fn();
    fetchRoutes({
      '/api/v1/config': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Expired.' } }),
      '/api/v1/applies': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Expired.' } }),
    });
    renderSimulator(onLoadSessionLost);
    await waitFor(() => expect(onLoadSessionLost).toHaveBeenCalledTimes(1));
  });

  it('treats saved and live as synced when applies.unapplied is false and shows standby badge on standby nodes', async () => {
    const fetchMock = fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': {
        pointers: { ...pointers, live: 'app_live', confirmed: 'app_live' },
        unapplied: false,
        items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed' })],
      },
    });
    renderSimulator();
    expect(await screen.findByText('Saved & live (v5)')).toBeInTheDocument();
    expect(screen.queryByRole('radiogroup', { name: 'Configuration to evaluate' })).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/v1/versions/4')).toBe(false);
    cleanup();

    fetchRoutes({
      '/api/v1/config': savedSnapshot,
      '/api/v1/applies': {
        pointers: { ...pointers, live: 'app_live', confirmed: 'app_live' },
        unapplied: true,
        items: [apply({ id: 'app_live', savedVersion: '4', state: 'confirmed', standby: true })],
      },
    });
    renderSimulator();
    expect(await screen.findByText('Saved (v5); live runs the standby configuration')).toBeInTheDocument();
    expect(screen.queryByRole('radiogroup', { name: 'Configuration to evaluate' })).not.toBeInTheDocument();
  });
});
