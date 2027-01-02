import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { newRowKey } from '../dhcpEdit';
import {
  checkDns, defaultDnsSegments, dnsDraftOf, dnsErrors, dnsListenAddresses, dnsPayload, isDnsEligibleSegment, pruneDnsDraft, servedDnsIpv6,
} from '../dnsEdit';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { DnsService, Segment, Snapshot } from '../types';
import { DnsScreen } from './DnsScreen';

const rwCaps = ['configuration.read', 'configuration.write'];
const roCaps = ['configuration.read'];

const lanSeg: Segment = {
  id: 'seg_lan',
  name: 'lan',
  link: 'lnk_lan',
  zone: 'zon_lan',
  addressing: {
    ipv4: { mode: 'static', addresses: ['192.168.10.1/24'] },
    ipv6: { mode: 'static', addresses: ['fd00:10::1/64'] },
  },
};

const guestSeg: Segment = {
  id: 'seg_guest',
  name: 'guest',
  link: 'lnk_guest',
  zone: 'zon_guest',
  addressing: {
    ipv4: { mode: 'static', addresses: ['192.168.20.1/24'] },
    ipv6: { mode: 'delegated', from: 'seg_wan', subnetId: '2' },
  },
};

const wanSeg: Segment = {
  id: 'seg_wan',
  name: 'wan',
  link: 'lnk_wan',
  zone: 'zon_wan',
  addressing: {
    ipv4: { mode: 'dhcp' },
    ipv6: { mode: 'dhcp6', requestPrefixLength: 56 },
  },
};

const sampleSnapshot: Snapshot = {
  state: 'saved',
  savedVersion: '8',
  value: {
    links: [],
    segments: [wanSeg, lanSeg, guestSeg],
    zones: [
      { id: 'zon_wan', name: 'wan' },
      { id: 'zon_lan', name: 'lan' },
      { id: 'zon_guest', name: 'guest' },
    ],
    management: { segment: 'seg_lan' },
    dhcp: [{ id: 'dhp_lan', name: 'lan', segment: 'seg_lan', ranges: [{ first: '192.168.10.100', last: '192.168.10.200' }] }],
    virtualAddresses: [{ id: 'vip_dns', name: 'dns-vip', address: '172.16.53.53' }],
  },
};

const existingDns: DnsService = {
  mode: 'forward',
  upstreams: [{ address: '1.1.1.1', protocol: 'dot', tlsName: 'cloudflare-dns.com' }],
  segments: ['seg_lan'],
  localDomain: 'home.arpa',
  searchDomains: ['home.arpa', 'lab.example'],
  registerLeases: true,
};

const encryptedOff = {
  dot: false, doh: false, doq: false, encryptedName: '', certificate: '', dohPort: '4443', dnr: false, dnrDohPort: '',
  resolverVip4Mode: 'none' as const, resolverVip4Address: '', resolverVip4Id: '',
  resolverVip6Mode: 'none' as const, resolverVip6Address: '', resolverVip6Id: '',
  resolverVipOnly: false,
};

function renderDns(caps = rwCaps, onSaved = vi.fn(), onSessionLost = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(
    <MemoryRouter>
      <DnsScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={onSessionLost} />
    </MemoryRouter>,
  );
}

describe('DnsScreen', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('says DHCP default only for a ticked segment with an address that DHCP can hand out', async () => {
    const dhcp6 = [{ id: 'd6', name: 'guest', segment: 'seg_guest', ranges: [] }];
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dhcp6 } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '1', value: { ...existingDns, segments: ['seg_lan', 'seg_guest'] } },
    });
    renderDns();
    const lan = await screen.findByRole('checkbox', { name: /lan/ });
    // The guest segment has no fixed IPv6 address, so its DHCPv6 server has none to hand out.
    expect(screen.getAllByText('DHCP default')).toHaveLength(1);
    fireEvent.click(lan);
    expect(screen.queryByText('DHCP default')).not.toBeInTheDocument();
  });

  it('does not say DHCP default for a segment that this node has no link for', async () => {
    const segments = sampleSnapshot.value.segments.map((s) => (s.id === 'seg_lan' ? { ...s, link: undefined, addressing: undefined } : s));
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, segments } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '1', value: existingDns },
    });
    renderDns();
    expect(await screen.findByRole('checkbox', { name: /lan/ })).toBeChecked();
    expect(screen.queryByText('DHCP default')).not.toBeInTheDocument();
  });

  it('says DHCP default for a ticked segment that only DHCPv6 hands the address out on', async () => {
    const dhcp6 = [{ id: 'd6', name: 'lan', segment: 'seg_lan', ranges: [] }];
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dhcp: [], dhcp6 } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '1', value: existingDns },
    });
    renderDns();
    expect(await screen.findByText('DHCP default')).toBeInTheDocument();
  });

  it('reads again when the first read failed', async () => {
    let fails = true;
    fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': () => (fails
        ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Temporary read error.', details: [] } })
        : jsonResponse(200, { state: 'saved', savedVersion: '8', version: '1', value: existingDns })),
    });
    renderDns();
    expect(await screen.findByText('Temporary read error.')).toBeInTheDocument();
    fails = false;
    fireEvent.click(screen.getByRole('button', { name: 'Reload' }));
    expect(await screen.findByText('Enabled')).toBeInTheDocument();
  });

  it('enables DNS service from off state in recursive mode with If-Match dns.0', async () => {
    let putBody: Record<string, unknown> | undefined;
    let putHeaders: HeadersInit | undefined;
    let savedDns: DnsService | null = null;
    fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': () => (savedDns
        ? jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: savedDns })
        : unsetSingleton()),
      'PUT /api/v1/config/dns': (init) => {
        putHeaders = init?.headers;
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        savedDns = putBody as unknown as DnsService;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: savedDns });
      },
    });
    const onSaved = vi.fn();
    renderDns(rwCaps, onSaved);

    expect(await screen.findByText('DNS service is off')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Enable DNS service' }));

    // Nothing is saved yet.
    expect(screen.getByText('Configuring')).toBeInTheDocument();
    expect(screen.queryByText('Enabled')).not.toBeInTheDocument();
    // Eligible non-WAN segments are pre-selected with their listen addresses shown.
    expect(screen.getByText('192.168.10.1, fd00:10::1').parentElement).toHaveTextContent('DNS address 192.168.10.1, fd00:10::1');
    expect(screen.getByText('192.168.20.1').parentElement).toHaveTextContent('DNS address 192.168.20.1');
    fireEvent.click(screen.getByRole('checkbox', { name: /guest/ }));
    expect(screen.getByText('192.168.20.1').parentElement).not.toHaveTextContent('DNS address');
    fireEvent.click(screen.getByRole('checkbox', { name: /guest/ }));
    fireEvent.click(screen.getByRole('checkbox', { name: /dns-vip/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Enable DNS' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(new Headers(putHeaders).get('If-Match')).toBe('"dns.0"');
    expect(putBody).toEqual({
      mode: 'recursive',
      segments: ['seg_guest', 'seg_lan'],
      localDomain: 'home.arpa',
      registerLeases: true,
      virtualAddresses: ['vip_dns'],
    });
  });

  it('edits forwarding DNS over TLS upstreams, prunes blank rows, and maps 422 errors', async () => {
    let putBody: Record<string, unknown> | undefined;
    let attempt = 0;
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
      'PUT /api/v1/config/dns': (init) => {
        attempt += 1;
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        if (attempt === 1) {
          return jsonResponse(422, {
            error: {
              code: 'VALIDATION_FAILED',
              message: 'Validation failed.',
              details: [{ path: '/dns/upstreams/1/address', message: 'The DNS service itself listens on this address; it would ask itself.' }],
            },
          });
        }
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    const onSaved = vi.fn();
    renderDns(rwCaps, onSaved);

    expect(await screen.findByDisplayValue('cloudflare-dns.com')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Resolver mode' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Served segments' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Local names & DHCP leases' })).toBeInTheDocument();
    // Add a blank upstream row before a populated row to verify blank-row pruning aligns 422 indices.
    fireEvent.click(screen.getByRole('button', { name: 'Add upstream' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add upstream' }));
    fireEvent.change(screen.getByLabelText('Upstream 3 address'), { target: { value: '192.168.10.1' } });
    fireEvent.change(screen.getByLabelText('Upstream 3 TLS server name'), { target: { value: 'dns.quad9.net' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('The DNS service itself listens on this address; it would ask itself.')).toBeInTheDocument();
    // Blank row 2 was pruned so the second populated row is now Upstream 2.
    expect(screen.getByLabelText('Upstream 2 address')).toHaveValue('192.168.10.1');

    fireEvent.change(screen.getByLabelText('Upstream 2 address'), { target: { value: '9.9.9.9' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(putBody?.upstreams).toEqual([
      { address: '1.1.1.1', protocol: 'dot', tlsName: 'cloudflare-dns.com' },
      { address: '9.9.9.9', protocol: 'dot', tlsName: 'dns.quad9.net' },
    ]);
  });

  it.each([
    ['HTTPS', 'doh', 'DNS over HTTPS. The server has to answer at the path /dns-query. The port is 443 unless the address has another.'],
    ['QUIC', 'doq', 'DNS over QUIC. The port is UDP 853 unless the address has another.'],
  ])('switches the upstreams to %s, which needs the TLS server name', async (label, protocol, help) => {
    let putBody: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    const onSaved = vi.fn();
    renderDns(rwCaps, onSaved);

    const name = await screen.findByLabelText('Upstream 1 TLS server name');
    fireEvent.click(screen.getByRole('radio', { name: label }));
    expect(screen.getByRole('radiogroup', { name: 'Upstream protocol' })).toHaveAccessibleDescription(help);
    fireEvent.change(name, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText("Enter the name on the server's certificate.")).toBeInTheDocument();
    expect(putBody).toBeUndefined();

    fireEvent.change(screen.getByLabelText('Upstream 1 TLS server name'), { target: { value: 'dns.example' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(putBody?.upstreams).toEqual([{ address: '1.1.1.1', protocol, tlsName: 'dns.example' }]);
  });

  it('checks, saves and reloads an Oblivious DNS server and relay pair', async () => {
    let checked: unknown;
    let saved: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': () => jsonResponse(200, {
        state: 'saved', savedVersion: saved ? '9' : '8', version: saved ? '5' : '4', value: saved ?? existingDns,
      }),
      'POST /api/v1/pfblockerng/upstream-check': (init) => {
        checked = JSON.parse(String(init?.body));
        return jsonResponse(200, { works: true });
      },
      'PUT /api/v1/config/dns': (init) => {
        saved = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: saved });
      },
    });
    const onSaved = vi.fn();
    renderDns(rwCaps, onSaved);
    fireEvent.click(await screen.findByRole('radio', { name: 'Oblivious DNS over HTTPS (ODoH)' }));
    expect(screen.queryByLabelText('Upstream 1 address')).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Upstream 1 DNS server hostname'), { target: { value: 'target.example' } });
    expect(screen.getByRole('button', { name: 'Check server and relay' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Upstream 1 relay URL'), { target: { value: 'https://relay.example/proxy' } });

    fireEvent.click(screen.getByRole('button', { name: 'Check server and relay' }));
    expect(await screen.findByText('Query answered through this relay.')).toBeInTheDocument();
    expect(checked).toEqual({ host: 'target.example', relay: 'https://relay.example/proxy' });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(saved?.upstreams).toEqual([{ protocol: 'odoh', tlsName: 'target.example', relay: 'https://relay.example/proxy' }]);
    expect(screen.getByLabelText('Upstream 1 relay URL')).toHaveValue('https://relay.example/proxy');
  });

  it('displays an Oblivious DNS check diagnostic and handles session expiry', async () => {
    const value = { ...existingDns, upstreams: [{ protocol: 'odoh', tlsName: 'target.example', relay: 'https://relay.example/proxy' }] };
    let expired = false;
    fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value },
      'POST /api/v1/pfblockerng/upstream-check': () => expired
        ? jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Session expired', details: [] } })
        : jsonResponse(200, {
          works: false, reason: { key: 'pfblockerng.upstreamCheckFailed', message: 'The DNS check failed.', params: { detail: 'The relay did not answer.' } },
        }),
    });
    const onSessionLost = vi.fn();
    renderDns(rwCaps, vi.fn(), onSessionLost);
    const check = await screen.findByRole('button', { name: 'Check server and relay' });
    fireEvent.click(check);
    expect(await screen.findByText('The DNS check failed. The relay did not answer.')).toHaveAttribute('role', 'status');
    expired = true;
    fireEvent.click(check);
    await waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
  });

  it('names pfB-DNS, which answers in both modes', async () => {
    const saved = (value: DnsService) => fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value },
    });
    saved({ ...existingDns, mode: 'recursive', upstreams: undefined });
    const { unmount } = renderDns();
    expect(await screen.findByText('Powered by pfB-DNS')).toBeInTheDocument();
    unmount();
    saved(existingDns);
    renderDns();
    expect(await screen.findByDisplayValue('1.1.1.1')).toBeInTheDocument();
    expect(screen.getByText('Powered by pfB-DNS')).toBeInTheDocument();
  });

  it('says in both modes that a segment with link-local IPv4 addresses only cannot be served', async () => {
    const segment: Segment = { ...lanSeg, addressing: { ipv4: { mode: 'static', addresses: ['169.254.7.1/24'] }, ipv6: { mode: 'none' } } };
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, segments: [segment] } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
    });
    renderDns();
    expect(await screen.findByText('Needs an IPv4 address outside 169.254.x.x')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('radio', { name: 'Recursive' }));
    expect(screen.getByText('Needs an IPv4 address outside 169.254.x.x')).toBeInTheDocument();
    expect(screen.queryByText('169.254.7.1')).not.toBeInTheDocument();
  });

  it('turns encrypted DNS on with a certificate, and shows the whole address to enter on a device', async () => {
    let putBody: DnsService | undefined;
    const pki = { certificates: [{ id: 'crt_dns', name: 'dns', certPem: '' }] };
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns, pki } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as DnsService;
        return jsonResponse(422, {
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Validation failed.',
            details: [{ path: '/dns/encrypted/dohPort', message: 'Port 8443/tcp is taken by the web interface.' }, { path: '/dns/encrypted/doq', message: 'Port 853/udp is taken by WireGuard.' }],
          },
        });
      },
    });
    renderDns();
    const section = within(await screen.findByRole('region', { name: 'Encrypted DNS for devices' }));
    expect(section.queryByLabelText('Hostname')).not.toBeInTheDocument();
    fireEvent.click(section.getByRole('switch', { name: /^DNS over HTTPS/ }));
    fireEvent.click(section.getByRole('switch', { name: /^DNS over QUIC/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await section.findByText('Enter a hostname that is on the certificate.')).toBeInTheDocument();
    expect(section.getByText('Choose the certificate to use.')).toBeInTheDocument();
    expect(putBody).toBeUndefined();

    fireEvent.change(section.getByLabelText('Hostname'), { target: { value: ' DNS.example.com ' } });
    fireEvent.change(section.getByLabelText('Port for DNS over HTTPS'), { target: { value: '8443' } });
    fireEvent.click(section.getByRole('combobox', { name: 'Certificate' }));
    fireEvent.click(await screen.findByRole('option', { name: 'dns' }));
    expect(section.getByRole('button', { name: 'Copy https://dns.example.com:8443/dns-query' })).toBeInTheDocument();
    expect(section.getByRole('button', { name: 'Copy dns.example.com' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await section.findByText('Port 8443/tcp is taken by the web interface.')).toBeInTheDocument();
    expect(section.getByText('Port 853/udp is taken by WireGuard.')).toBeInTheDocument();
    expect(putBody?.encrypted).toEqual({ dot: false, doh: true, doq: true, dohPort: 8443, name: 'dns.example.com', certificate: 'crt_dns' });
  });

  it('disables DNS service with two-step confirmation and If-Match header', async () => {
    let deleteHeaders: HeadersInit | undefined;
    let deleted = false;
    fetchRoutes({
      '/api/v1/config': () => jsonResponse(200, {
        ...sampleSnapshot,
        value: { ...sampleSnapshot.value, ...(deleted ? {} : { dns: existingDns }) },
      }),
      '/api/v1/config/dns': () => (deleted
        ? unsetSingleton()
        : jsonResponse(200, { state: 'saved', savedVersion: '8', version: '4', value: existingDns })),
      'DELETE /api/v1/config/dns': (init) => {
        deleteHeaders = init?.headers;
        deleted = true;
        return new Response(null, { status: 204 });
      },
    });
    const onSaved = vi.fn();
    renderDns(rwCaps, onSaved);

    fireEvent.click(await screen.findByRole('button', { name: 'Disable DNS…' }));
    expect(screen.getByText('Disable the DNS service?')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Disable DNS' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(new Headers(deleteHeaders).get('If-Match')).toBe('"dns.4"');
    expect(await screen.findByText('DNS service is off')).toBeInTheDocument();
  });

  it('warns when a segment declares per-segment DNS and hides write controls for read-only users', async () => {
    const segWithHostDns: Segment = {
      ...lanSeg,
      addressing: { ...lanSeg.addressing, dns: { servers: ['1.1.1.1'] } },
    };
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, segments: [wanSeg, segWithHostDns], dns: existingDns } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
    });
    renderDns(roCaps);

    expect(await screen.findByText('Per-segment DNS servers must be moved first')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disable DNS…' })).not.toBeInTheDocument();
  });

  it('hides Enable button in off state for read-only accounts', async () => {
    fetchRoutes({
      '/api/v1/config': sampleSnapshot,
      '/api/v1/config/dns': unsetSingleton,
    });
    renderDns(roCaps);

    expect(await screen.findByText('DNS service is off')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Enable DNS service' })).not.toBeInTheDocument();
  });

  it('excludes proxyArp virtual addresses from DNS listener choices', async () => {
    const withProxySnapshot: Snapshot = {
      ...sampleSnapshot,
      value: {
        ...sampleSnapshot.value,
        virtualAddresses: [
          { id: 'vip_dns', name: 'dns-vip', address: '172.16.53.53' },
          { id: 'vip_proxy', name: 'wan-proxy', kind: 'proxyArp', segment: 'seg_wan', address: '203.0.113.50' },
        ],
      },
    };
    fetchRoutes({
      '/api/v1/config': withProxySnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
    });
    renderDns();

    expect(await screen.findByRole('checkbox', { name: 'dns-vip' })).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'wan-proxy' })).not.toBeInTheDocument();
    expect(screen.queryByText('203.0.113.50')).not.toBeInTheDocument();
  });

  it('hides the virtual addresses listener section when only proxyArp entries exist', async () => {
    const onlyProxySnapshot: Snapshot = {
      ...sampleSnapshot,
      value: {
        ...sampleSnapshot.value,
        virtualAddresses: [
          { id: 'vip_proxy', name: 'wan-proxy', kind: 'proxyArp', segment: 'seg_wan', address: '203.0.113.50' },
        ],
        dns: { ...existingDns, virtualAddresses: [] },
      },
    };
    fetchRoutes({
      '/api/v1/config': onlyProxySnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: { ...existingDns, virtualAddresses: [] } },
    });
    renderDns();

    expect(await screen.findByRole('checkbox', { name: /lan/i })).toBeInTheDocument();
    expect(screen.queryByText('Optional firewall virtual addresses that the DNS service also listens on.')).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'wan-proxy' })).not.toBeInTheDocument();
  });

  it('retains an already-referenced proxyArp virtual address with a warning so it can be unchecked', async () => {
    const dnsWithProxy: DnsService = { ...existingDns, virtualAddresses: ['vip_proxy'] };
    const snapshotWithRetainedProxy: Snapshot = {
      ...sampleSnapshot,
      value: {
        ...sampleSnapshot.value,
        virtualAddresses: [
          { id: 'vip_proxy', name: 'wan-proxy', kind: 'proxyArp', segment: 'seg_wan', address: '203.0.113.50' },
        ],
        dns: dnsWithProxy,
      },
    };
    let putBody: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': snapshotWithRetainedProxy,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: dnsWithProxy },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    renderDns();

    const checkbox = await screen.findByRole('checkbox', { name: 'wan-proxy' });
    expect(checkbox).toBeChecked();
    expect(screen.getByText('Proxy ARP (cannot listen)')).toBeInTheDocument();
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(putBody).toBeDefined());
    expect(putBody).not.toHaveProperty('virtualAddresses');
  });

  it('excludes held routed blocks from DNS listener choices and retains an already-referenced block with a warning', async () => {
    const withBlocksSnapshot: Snapshot = {
      ...sampleSnapshot,
      value: {
        ...sampleSnapshot.value,
        virtualAddresses: [
          { id: 'vip_dns', name: 'dns-vip', address: '172.16.53.53' },
          { id: 'vip_blk4', name: 'routed-v4', address: '198.51.100.0/29' },
          { id: 'vip_blk6', name: 'routed-v6', address: '2001:db8:53::/64' },
        ],
      },
    };
    fetchRoutes({
      '/api/v1/config': withBlocksSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
    });
    const firstRender = renderDns();

    expect(await screen.findByRole('checkbox', { name: 'dns-vip' })).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'routed-v4' })).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'routed-v6' })).not.toBeInTheDocument();
    firstRender.unmount();

    // Hides the virtual addresses listener section when only held blocks exist.
    const onlyBlocksSnapshot: Snapshot = {
      ...withBlocksSnapshot,
      value: {
        ...withBlocksSnapshot.value,
        virtualAddresses: [
          { id: 'vip_blk4', name: 'routed-v4', address: '198.51.100.0/29' },
        ],
        dns: { ...existingDns, virtualAddresses: [] },
      },
    };
    fetchRoutes({
      '/api/v1/config': onlyBlocksSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: { ...existingDns, virtualAddresses: [] } },
    });
    const secondRender = renderDns();
    expect(await screen.findByRole('checkbox', { name: /lan/i })).toBeInTheDocument();
    expect(screen.queryByText('Optional firewall virtual addresses that the DNS service also listens on.')).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'routed-v4' })).not.toBeInTheDocument();
    secondRender.unmount();

    const dnsWithBlock: DnsService = { ...existingDns, virtualAddresses: ['vip_blk4'] };
    let putBody: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': { ...withBlocksSnapshot, value: { ...withBlocksSnapshot.value, dns: dnsWithBlock } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: dnsWithBlock },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    renderDns();

    const checkbox = await screen.findByRole('checkbox', { name: 'routed-v4' });
    expect(checkbox).toBeChecked();
    expect(screen.getByText('Block (cannot listen)')).toBeInTheDocument();
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(putBody).toBeDefined());
    expect(putBody).not.toHaveProperty('virtualAddresses');
  });

  it('excludes proxyNdp virtual addresses from DNS listener choices and retains an already-referenced one with a warning', async () => {
    const withNdpSnapshot: Snapshot = {
      ...sampleSnapshot,
      value: {
        ...sampleSnapshot.value,
        virtualAddresses: [
          { id: 'vip_dns', name: 'dns-vip', address: '172.16.53.53' },
          { id: 'vip_ndp', name: 'lan-host-v6', kind: 'proxyNdp', segment: 'seg_wan', hostSegment: 'seg_lan', address: '2001:db8:1::50' },
        ],
      },
    };
    fetchRoutes({
      '/api/v1/config': withNdpSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: existingDns },
    });
    const firstRender = renderDns();

    expect(await screen.findByRole('checkbox', { name: 'dns-vip' })).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'lan-host-v6' })).not.toBeInTheDocument();
    firstRender.unmount();

    const dnsWithNdp: DnsService = { ...existingDns, virtualAddresses: ['vip_ndp'] };
    let putBody: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': { ...withNdpSnapshot, value: { ...withNdpSnapshot.value, dns: dnsWithNdp } },
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: dnsWithNdp },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    renderDns();

    const checkbox = await screen.findByRole('checkbox', { name: 'lan-host-v6' });
    expect(checkbox).toBeChecked();
    expect(screen.getByText('Proxy NDP (cannot listen)')).toBeInTheDocument();
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(putBody).toBeDefined());
    expect(putBody).not.toHaveProperty('virtualAddresses');
  });

  it('renders dangling segment and virtual address IDs for removal and warns when management segment is missing', async () => {
    const dnsWithDangling: DnsService = {
      mode: 'recursive',
      segments: ['seg_lan', 'seg_deleted'],
      virtualAddresses: ['vip_deleted'],
      localDomain: 'home.arpa',
      registerLeases: true,
    };
    const noMgmtSnapshot: Snapshot = {
      ...sampleSnapshot,
      value: { ...sampleSnapshot.value, management: undefined, virtualAddresses: [], dns: dnsWithDangling },
    };
    let putBody: Record<string, unknown> | undefined;
    fetchRoutes({
      '/api/v1/config': noMgmtSnapshot,
      '/api/v1/config/dns': { state: 'saved', savedVersion: '8', version: '4', value: dnsWithDangling },
      'PUT /api/v1/config/dns': (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '5', value: putBody });
      },
    });
    renderDns();

    expect(await screen.findByText('Virtual addresses require a management segment')).toBeInTheDocument();
    expect(screen.getByText('Missing segment')).toBeInTheDocument();
    expect(screen.getByText('Missing virtual address')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'seg_deleted' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'vip_deleted' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(putBody).toBeDefined());
    expect(putBody).toEqual({
      mode: 'recursive',
      segments: ['seg_lan'],
      localDomain: 'home.arpa',
      registerLeases: true,
    });
  });

  it('surfaces cross-collection 422 errors in the top banner and warns on remote version change while dirty', async () => {
    let version = '4';
    fetchRoutes({
      '/api/v1/config': { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns } },
      '/api/v1/config/dns': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version, value: existingDns }),
      'PUT /api/v1/config/dns': () => jsonResponse(422, {
        error: {
          code: 'VALIDATION_FAILED',
          message: 'Validation failed.',
          details: [{ path: '/segments/0/addressing/dns', message: 'The DNS service is declared: move these servers to its upstreams.' }],
        },
      }),
    });
    renderDns();

    const domainInput = await screen.findByLabelText('Local domain');
    fireEvent.change(domainInput, { target: { value: 'lan.example' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('The DNS service is declared: move these servers to its upstreams.')).toBeInTheDocument();

    // Simulate a remote update arriving on Refresh while edits are dirty.
    version = '5';
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Saved DNS configuration changed elsewhere')).toBeInTheDocument();
  });

  it('keeps newly enabled DNS state visible even if an earlier refresh resolves during PUT and post-PUT reload fails', async () => {
    let configCalls = 0;
    let releaseOverlapRefresh!: () => void;
    let releasePut!: () => void;
    fetchRoutes({
      '/api/v1/config': () => {
        configCalls += 1;
        if (configCalls === 1) return jsonResponse(200, sampleSnapshot);
        if (configCalls === 2) {
          return new Promise<Response>((resolve) => {
            releaseOverlapRefresh = () => resolve(jsonResponse(200, sampleSnapshot));
          });
        }
        return jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Temporary read error.', details: [] } });
      },
      '/api/v1/config/dns': unsetSingleton,
      'PUT /api/v1/config/dns': (init) => new Promise<Response>((resolve) => {
        const body = JSON.parse(String(init?.body)) as DnsService;
        releasePut = () => resolve(jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: body }));
      }),
    });
    renderDns();

    fireEvent.click(await screen.findByRole('button', { name: 'Enable DNS service' }));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(releaseOverlapRefresh).toBeDefined());
    fireEvent.click(screen.getByRole('button', { name: 'Enable DNS' }));
    await waitFor(() => expect(releasePut).toBeDefined());

    // Finish the earlier refresh while PUT is in flight, then complete PUT (whose follow-up reload fails with 503).
    releaseOverlapRefresh();
    await waitFor(() => expect(configCalls).toBe(2));
    releasePut();

    expect(await screen.findByText('Temporary read error.')).toBeInTheDocument();
    await waitFor(() => expect(configCalls).toBe(3));
    // The page knows the saved settings, not whether DNS answers.
    expect(badgeColor(screen.getByText('Enabled'))).toBe('blue');
    expect(screen.queryByText('DNS service is off')).not.toBeInTheDocument();
  });

  it('keeps disabled DNS state visible even if an earlier refresh resolves during DELETE and post-DELETE reload fails', async () => {
    let configCalls = 0;
    let releaseOverlapRefresh!: () => void;
    let releaseDelete!: () => void;
    fetchRoutes({
      '/api/v1/config': () => {
        configCalls += 1;
        if (configCalls === 1) return jsonResponse(200, { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns } });
        if (configCalls === 2) {
          return new Promise<Response>((resolve) => {
            releaseOverlapRefresh = () => resolve(jsonResponse(200, { ...sampleSnapshot, value: { ...sampleSnapshot.value, dns: existingDns } }));
          });
        }
        return jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Temporary read error.', details: [] } });
      },
      '/api/v1/config/dns': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version: '4', value: existingDns }),
      'DELETE /api/v1/config/dns': () => new Promise<Response>((resolve) => {
        releaseDelete = () => resolve(new Response(null, { status: 204 }));
      }),
    });
    renderDns();

    fireEvent.click(await screen.findByRole('button', { name: 'Disable DNS…' }));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(releaseOverlapRefresh).toBeDefined());
    fireEvent.click(screen.getByRole('button', { name: 'Disable DNS' }));
    await waitFor(() => expect(releaseDelete).toBeDefined());

    // Finish the earlier refresh while DELETE is in flight, then complete DELETE (whose follow-up reload fails with 503).
    releaseOverlapRefresh();
    await waitFor(() => expect(configCalls).toBe(2));
    releaseDelete();

    expect(await screen.findByText('Temporary read error.')).toBeInTheDocument();
    await waitFor(() => expect(configCalls).toBe(3));
    expect(screen.getByText('DNS service is off')).toBeInTheDocument();
    expect(screen.queryByText('Enabled')).not.toBeInTheDocument();
  });
});

describe('dnsEdit helpers', () => {
  it('offers by default the segments that do not reach out, whatever their zones are called', () => {
    // A static uplink with a gateway in a zone not called WAN, and a LAN in a zone called WAN.
    const uplink: Segment = { ...guestSeg, id: 'seg_up', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['198.51.100.2/24'], gateway: '198.51.100.1' }, ipv6: { mode: 'none' } } };
    const lanInWan: Segment = { ...lanSeg, zone: 'zon_wan' };
    expect(defaultDnsSegments({ ...sampleSnapshot, value: { ...sampleSnapshot.value, segments: [uplink, lanInWan, wanSeg] } })).toEqual(['seg_lan']);
  });

  it('computes eligible segments and listen addresses strictly matching engine rules', () => {
    expect(isDnsEligibleSegment(wanSeg)).toBe(false);
    const unserved: Segment = { ...lanSeg, addressing: { ipv4: { mode: 'static', addresses: ['169.254.7.1/24'] }, ipv6: { mode: 'none' } } };
    expect(defaultDnsSegments({ ...sampleSnapshot, value: { ...sampleSnapshot.value, segments: [unserved] } })).toEqual([]);
    expect(dnsListenAddresses(lanSeg)).toEqual(['192.168.10.1', 'fd00:10::1']);
    const linkLocal = (...addresses: string[]) => dnsListenAddresses({ ...lanSeg, addressing: { ipv4: { mode: 'static', addresses }, ipv6: { mode: 'none' } } });
    expect(linkLocal('192.168.10.1/24', '169.254.7.1/24')).toEqual(['192.168.10.1']);
    expect(linkLocal('169.254.7.1/24')).toEqual(['169.254.7.1']);
    const delegatedWithUla: Segment = {
      ...guestSeg,
      addressing: {
        ipv4: { mode: 'none' },
        ipv6: { mode: 'delegated', from: 'seg_wan', subnetId: '2', addresses: ['fe80::1/64', '::1/128', 'ff02::1/64', 'not-an-ip/64', 'fd00:20::1/64'] },
      },
    };
    expect(servedDnsIpv6(delegatedWithUla)).toBe('fd00:20::1');
    expect(isDnsEligibleSegment(delegatedWithUla)).toBe(true);
  });

  it('prunes do53 rows with residual tlsName, strips tlsName in do53 payload, and omits upstreams in recursive payload', () => {
    const draft = {
      mode: 'forward' as const,
      protocol: 'do53' as const,
      upstreams: [
        { key: newRowKey(), address: '', tlsName: 'leftover.example' },
        { key: newRowKey(), address: '1.1.1.1', tlsName: 'leftover.example' },
      ],
      segments: ['seg_lan'],
      virtualAddresses: [],
      localDomain: 'home.arpa',
      searchDomains: 'home.arpa, lab.example',
      registerLeases: false,
      ...encryptedOff,
    };
    const pruned = pruneDnsDraft(draft);
    expect(pruned.upstreams).toHaveLength(1);
    expect(checkDns(pruned).size).toBe(0);
    expect(dnsPayload(pruned).upstreams).toEqual([{ address: '1.1.1.1', protocol: 'do53' }]);
    expect(dnsPayload({ ...draft, mode: 'recursive' })).toEqual({
      mode: 'recursive',
      segments: ['seg_lan'],
      localDomain: 'home.arpa',
      searchDomains: ['home.arpa', 'lab.example'],
      registerLeases: false,
    });
  });

  it.each(['dot', 'doh', 'doq'] as const)('keeps a %s row that has only a TLS name, and asks for its address', (protocol) => {
    const draft = {
      mode: 'forward' as const,
      protocol,
      upstreams: [
        { key: newRowKey(), address: '1.1.1.1', tlsName: 'dns.example' },
        { key: newRowKey(), address: '', tlsName: 'dns.example' },
      ],
      segments: ['seg_lan'],
      virtualAddresses: [],
      localDomain: 'home.arpa',
      searchDomains: '',
      registerLeases: false,
      ...encryptedOff,
    };
    expect([...checkDns(pruneDnsDraft(draft)).keys()]).toEqual(['upstreams/1/address']);
  });

  it('lets go of the certificate when encrypted DNS goes off, and refuses a port that Core cannot open', () => {
    const encrypted = { dot: true, doh: false, doq: false, dohPort: 4443, name: 'dns.example.com', certificate: 'crt_dns' };
    const draft = dnsDraftOf({ ...existingDns, encrypted }, sampleSnapshot);
    expect(dnsPayload(draft).encrypted).toEqual(encrypted);
    expect(dnsPayload({ ...draft, dot: false }).encrypted).toBeUndefined();
    expect(dnsDraftOf({ ...existingDns, encrypted: { dot: true, doh: false, doq: false, dohPort: 0 } }, sampleSnapshot).dohPort).toBe('4443');
    for (const dohPort of ['443', '65536', '', 'x']) {
      expect([...checkDns({ ...draft, doh: true, dohPort }).keys()]).toEqual(['encrypted/dohPort']);
      expect(checkDns({ ...draft, dot: true, dohPort }).size).toBe(0);
    }
    expect(dnsPayload({ ...draft, doh: true, dnr: true, dnrDohPort: '443' }).encrypted).toEqual({
      ...encrypted, doh: true, dnr: true, dnrDohPort: 443,
    });
    expect(dnsPayload({ ...draft, doh: true, dnr: true, dnrDohPort: '' }).encrypted).toEqual({
      ...encrypted, doh: true, dnr: true,
    });
    for (const badPort of ['0', '65536', 'x']) {
      expect([...checkDns({ ...draft, doh: true, dnr: true, dnrDohPort: badPort }).keys()]).toEqual(['encrypted/dnrDohPort']);
    }
    expect(dnsPayload({
      ...draft, resolverVip4Mode: 'auto', resolverVip4Address: '10.255.255.53',
      resolverVip6Mode: 'vip', resolverVip6Id: 'vip_dns6', resolverVipOnly: true,
    }).resolverVip).toEqual({
      ipv4: { mode: 'auto', address: '10.255.255.53' },
      ipv6: { mode: 'vip', virtualAddressId: 'vip_dns6' },
      vipOnly: true,
    });
    expect([...checkDns({ ...draft, resolverVip4Mode: 'vip', resolverVip4Id: '' }).keys()]).toEqual(['resolverVip/ipv4/virtualAddressId']);
  });

  it('maps server DNS error pointers and falls back unrendered paths to top-level banner', () => {
    const err = new ApiError(422, 'VALIDATION_FAILED', 'Validation failed.', [
      { path: '/dns/upstreams/0/tlsName', message: 'Bad TLS name' },
      { path: '/dns/upstreams/0/protocol', message: 'Mixed protocol' },
      { path: '/dns/searchDomains/2', message: 'Invalid search domain.' },
      { path: '/dns/segments/0', message: 'Expected static segment.' },
      { path: '/dns/virtualAddresses/0', message: 'Unknown virtual address.' },
      { path: '/segments/0/addressing/dns', message: 'Move per-segment DNS.' },
    ]);
    const mapped = dnsErrors(err, 'dot');
    expect(mapped.get('upstreams/0/tlsName')).toBe('Bad TLS name');
    expect(mapped.get('upstreams')).toBe('Mixed protocol');
    expect(mapped.get('searchDomains')).toBe('Invalid search domain.');
    expect(mapped.get('segments')).toBe('Expected static segment.');
    expect(mapped.get('virtualAddresses')).toBe('Unknown virtual address.');
    expect(mapped.get('')).toBe('Move per-segment DNS.');
  });
});
