import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { ddnsDraftOf, ddnsErrors, ddnsPayload, ddnsSecretNames, isPrivateIPv4 } from '../ddnsEdit';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { DdnsEntry, DdnsStatus, Segment, Snapshot } from '../types';
import { DdnsScreen } from './DdnsScreen';

const allCaps = ['configuration.read', 'configuration.write', 'status.read'];

const wan: Segment = { id: 'seg_wan', name: 'wan', link: 'lnk_wan', zone: 'zon_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'dhcp6' } } };
const lan: Segment = {
  id: 'seg_lan', name: 'lan', link: 'lnk_lan', zone: 'zon_lan',
  addressing: { ipv4: { mode: 'static', addresses: ['192.168.10.1/24'] }, ipv6: { mode: 'delegated' } },
};
const guest: Segment = {
  id: 'seg_guest', name: 'guest', link: 'lnk_guest', zone: 'zon_lan',
  addressing: { ipv4: { mode: 'static', addresses: ['192.168.20.1/24'] }, ipv6: { mode: 'none' } },
};

const snapshot: Snapshot = {
  state: 'saved',
  savedVersion: '8',
  value: {
    links: [
      { id: 'lnk_wan', name: 'wan0', kind: 'ethernet', mtu: 1500, enabled: true, permanentMac: '52:54:00:aa:bb:01' },
      { id: 'lnk_lan', name: 'lan0', kind: 'ethernet', mtu: 1500, enabled: true, permanentMac: '52:54:00:aa:bb:02' },
      { id: 'lnk_guest', name: 'guest0', kind: 'ethernet', mtu: 1500, enabled: true, permanentMac: '52:54:00:aa:bb:03' },
    ],
    segments: [wan, lan, guest],
    zones: [{ id: 'zon_wan', name: 'wan' }, { id: 'zon_lan', name: 'lan' }],
  },
};

const token = { secret: 'ddns_apiToken_0a1b2c', isSet: true, updatedAt: '2026-11-29T10:00:00Z', version: '2' };

const home: DdnsEntry = {
  id: 'ddn_1', name: 'home', enabled: true, provider: 'cloudflare', hostname: 'home.example.com',
  ipv4: { publish: true, source: 'interface', segment: 'seg_wan' },
  ipv6: { publish: true, source: 'host', segment: 'seg_lan', interfaceId: '::10' },
  settings: { ttl: 120, proxied: true },
  secrets: { apiToken: token },
};
const duck: DdnsEntry = {
  id: 'ddn_2', name: 'duck', enabled: true, provider: 'duckdns', hostname: 'box.duckdns.org',
  ipv4: { publish: true, source: 'check', segment: 'seg_wan', service: 'noip' }, ipv6: { publish: false },
  secrets: { token: { ...token, secret: 'ddns_token_1' } },
};

const status: DdnsStatus = {
  entries: [
    {
      id: 'ddn_1', name: 'home', hostname: 'home.example.com', provider: 'cloudflare', enabled: true, updating: false, held: false, failures: 2,
      nextTry: '2026-11-30T10:05:00Z',
      ipv4: { source: 'interface', current: '81.2.69.2', published: '81.2.69.2', publishedAt: '2026-11-30T09:00:00Z', result: 'unchanged', message: '1 other A record left as it is', at: '2026-11-30T09:00:00Z' },
      ipv6: { source: 'host', current: '2001:db8:1:2::10', published: '2001:db8:1:1::10', result: 'failed', error: 'Cloudflare answered 500.', at: '2026-11-30T10:00:00Z' },
    },
    {
      id: 'ddn_2', name: 'duck', hostname: 'box.duckdns.org', provider: 'duckdns', enabled: true, updating: false, held: false, failures: 0, nextTry: null,
      ipv4: { source: 'check', waiting: 'the uplink has no address yet' }, ipv6: null,
    },
  ],
};

const list = (...entries: DdnsEntry[]) => ({ state: 'saved', savedVersion: '8', items: entries.map((value) => ({ value, version: '3' })) });
const liveWan = (address: string) => ({ items: [{
  ifIndex: 2, name: 'enp1s0', linkType: 'ether', mtu: 1500, operState: 'UP', flags: [], linkAddress: '52:54:00:aa:bb:01', permanentAddress: '52:54:00:aa:bb:01',
  addresses: [{ family: 'ipv4', address, prefixLength: 24, scope: 'global' }],
}] });

function renderDdns(caps = allCaps, onSaved = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(
    <MemoryRouter>
      <DdnsScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} />
    </MemoryRouter>,
  );
}

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/ddns': list(home, duck),
  '/api/v1/status/ddns': status,
  '/api/v1/status/links': liveWan('81.2.69.2'),
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

describe('ddnsEdit', () => {
  it('round-trips a saved entry, keeping its stored secret as {}', () => {
    // toEqual takes an undefined id as none: the write carries no id.
    expect(ddnsPayload(ddnsDraftOf(home, snapshot.value.segments, snapshot.value.links), home)).toEqual({ ...home, id: undefined, secrets: { apiToken: {} } });
    expect(ddnsPayload(ddnsDraftOf(duck, snapshot.value.segments, snapshot.value.links), duck)).toEqual({ ...duck, id: undefined, secrets: { token: {} } });
  });

  it('names Custom secrets from its authentication and templates, and never moves a secret to another provider', () => {
    const draft = { ...ddnsDraftOf(undefined, snapshot.value.segments, snapshot.value.links), provider: 'custom' as const, auth: 'basic' as const,
      url: 'https://dyn.example.com/u?k={secret.apiKey}', headers: [{ key: 1, name: 'X-Sig', value: '{secret.sig}' }] };
    expect(ddnsSecretNames(draft)).toEqual(['password', 'apiKey', 'sig']);
    // The saved entry is Cloudflare's: its apiToken is not kept for Hetzner.
    const moved = ddnsPayload({ ...ddnsDraftOf(home, snapshot.value.segments, snapshot.value.links), provider: 'hetzner' }, home);
    expect(moved.secrets).toBeUndefined();
  });

  it('maps engine paths onto fields and spots private uplink addresses', () => {
    const fields = ddnsErrors(new ApiError(422, 'VALIDATION_FAILED', 'Validation failed.', [
      { path: '/ddns/0/ipv6/segment', message: 'Expected a LAN segment.' },
      { path: '/settings/headers/X-Sig', message: 'Bad header.' },
      { path: '/secrets/apiToken', message: 'This secret is required.' },
      { path: '/ipv4', message: 'Required.' },
    ]));
    expect(fields.get('ipv6/segment')).toBe('Expected a LAN segment.');
    expect(fields.get('settings/headers')).toBe('Bad header.');
    expect(fields.get('secrets/apiToken')).toBe('This secret is required.');
    expect(fields.get('ipv4/publish')).toBe('Required.');
    expect(['10.1.2.3', '172.20.0.1', '192.168.1.5', '100.64.0.1', '100.127.255.254'].every(isPrivateIPv4)).toBe(true);
    expect(['81.2.69.2', '100.128.0.1', '172.32.0.1'].some(isPrivateIPv4)).toBe(false);
  });
});

describe('DdnsScreen', () => {
  afterEach(() => vi.restoreAllMocks());

  it('lists each entry with its families as badges, addresses, times and messages', async () => {
    routes();
    renderDdns();
    const table = await screen.findByRole('table', { name: 'Dynamic DNS entries' });
    const [homeRow, duckRow] = within(table).getAllByRole('row').slice(1);
    expect(within(homeRow).getByText('home.example.com')).toBeInTheDocument();
    expect(within(homeRow).getByText('Cloudflare')).toBeInTheDocument();
    expect(await within(homeRow).findByLabelText('IPv4 Published')).toBeInTheDocument();
    expect(within(homeRow).getByText('81.2.69.2')).toBeInTheDocument();
    expect(within(homeRow).getByText('1 other A record left as it is')).toBeInTheDocument();
    expect(within(homeRow).getByText(/^Updated: 2026-11-30/)).toBeInTheDocument();
    expect(within(homeRow).getByLabelText('IPv6 Failed')).toBeInTheDocument();
    expect(within(homeRow).getByText('2001:db8:1:1::10')).toBeInTheDocument();
    expect(within(homeRow).getByText('Current: 2001:db8:1:2::10')).toBeInTheDocument();
    expect(within(homeRow).getByText('Cloudflare answered 500.')).toBeInTheDocument();
    expect(within(homeRow).getByText('Failures: 2')).toBeInTheDocument();
    expect(within(duckRow).getByLabelText('IPv4 Waiting')).toBeInTheDocument();
    expect(within(duckRow).getByText('the uplink has no address yet')).toBeInTheDocument();
    expect(within(duckRow).getByLabelText('IPv6 Off')).toBeInTheDocument();
  });

  it('asks an update now, and says why a refused one was not asked', async () => {
    let asked = 0;
    routes({
      'POST /api/v1/ddns/ddn_1/update': () => {
        asked++;
        return asked === 1 ? jsonResponse(202, { ok: true })
          : jsonResponse(429, { error: { code: 'RATE_LIMITED', message: 'An update of this entry was asked for in the last 10 seconds.', details: [] } });
      },
      'POST /api/v1/ddns/ddn_2/update': jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'No enabled dynamic DNS entry has this ID.', details: [] } }),
    });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Update home now' }));
    expect(await screen.findByText('Update requested for home.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Update home now' }));
    expect(await screen.findByText('An update of this entry was asked for in the last 10 seconds.')).toBeInTheDocument();
    expect(asked).toBe(2);

    fireEvent.click(screen.getByRole('button', { name: 'Update duck now' }));
    expect(await screen.findByText('This entry is disabled or was deleted.')).toBeInTheDocument();
  });

  it('shows only the chosen provider\'s fields', async () => {
    routes();
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Add entry' }));
    const provider = await screen.findByLabelText('Provider');
    expect(screen.getByLabelText(/^API token/)).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: /Proxied/ })).toBeInTheDocument();

    fireEvent.change(provider, { target: { value: 'porkbun' } });
    expect(screen.getByLabelText(/^API key/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Secret API key/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^API token/)).not.toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: /Proxied/ })).not.toBeInTheDocument();

    fireEvent.change(provider, { target: { value: 'duckdns' } });
    expect(screen.getByLabelText(/^Token/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^TTL/)).not.toBeInTheDocument();

    fireEvent.change(provider, { target: { value: 'rfc2136' } });
    expect(screen.getByLabelText(/^Server/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^TSIG key \(base64\)/)).toBeInTheDocument();

    fireEvent.change(provider, { target: { value: 'custom' } });
    expect(screen.getByLabelText(/^URL/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Server/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Password/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('radio', { name: 'Basic' }));
    expect(screen.getByLabelText(/^Password/)).toBeInTheDocument();
    expect(screen.getByLabelText('User name')).toBeInTheDocument();
  });

  it('warns of a private uplink address for an interface source, and not for a check source', async () => {
    routes({ '/api/v1/status/links': liveWan('100.64.3.4') });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    expect(await screen.findByText('Private uplink address')).toBeInTheDocument();
    fireEvent.change(screen.getAllByLabelText('Source')[0], { target: { value: 'check' } });
    expect(screen.queryByText('Private uplink address')).not.toBeInTheDocument();
  });

  it('saves a Custom entry with per-family sources, check services and its secrets', async () => {
    let body: unknown;
    const onSaved = vi.fn();
    routes({ 'POST /api/v1/config/ddns': (init: RequestInit | undefined) => { body = JSON.parse(String(init?.body)); return jsonResponse(201, { value: { id: 'ddn_3', ...(body as object) }, version: '1' }); } });
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((a) => a);
    renderDdns(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('button', { name: 'Add entry' }));
    fireEvent.change(await screen.findByLabelText(/^Name/), { target: { value: 'custom' } });
    fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'custom' } });
    fireEvent.change(screen.getByLabelText(/^Host name/), { target: { value: 'Home.Example.com' } });
    fireEvent.change(screen.getByLabelText('Method'), { target: { value: 'POST' } });
    fireEvent.change(screen.getByLabelText(/^URL/), { target: { value: 'https://dyn.example.com/update' } });
    fireEvent.change(screen.getByLabelText('Body'), { target: { value: '{"ip":"{ip}","key":"{secret.apiKey}"}' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add header' }));
    fireEvent.change(screen.getByLabelText('Header 1 name'), { target: { value: 'Content-Type' } });
    fireEvent.change(screen.getByLabelText('Header 1 value'), { target: { value: 'application/json' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Bearer' }));
    fireEvent.change(screen.getByLabelText(/^Bearer token/), { target: { value: 'tok' } });
    fireEvent.change(screen.getByLabelText(/^\{secret\.apiKey\}/), { target: { value: 'k' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Regex' }));
    fireEvent.change(screen.getByLabelText('Success regex'), { target: { value: '^(good|nochg)' } });
    fireEvent.click(screen.getByRole('switch', { name: /Allow a private server address/ }));

    // IPv4 from a check service, No-IP's; IPv6 for a LAN host, then from a dual-stack check URL instead.
    fireEvent.change(screen.getAllByLabelText('Source')[0], { target: { value: 'check' } });
    fireEvent.change(screen.getAllByLabelText('Service')[0], { target: { value: 'noip' } });
    expect(screen.getByText(/Plain http: anyone on the path/)).toBeInTheDocument();
    fireEvent.change(screen.getAllByLabelText('Source')[1], { target: { value: 'host' } });
    expect(screen.getByLabelText(/^Interface ID/)).toBeInTheDocument();
    fireEvent.change(screen.getAllByLabelText('Source')[1], { target: { value: 'check' } });
    fireEvent.change(screen.getAllByLabelText('Service')[1], { target: { value: 'url' } });
    fireEvent.change(screen.getByLabelText(/^Service URL/), { target: { value: 'https://api64.ipify.org' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save entry' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(body).toEqual({
      name: 'custom', enabled: true, provider: 'custom', hostname: 'home.example.com',
      ipv4: { publish: true, source: 'check', segment: 'seg_wan', service: 'noip' },
      ipv6: { publish: true, source: 'check', segment: 'seg_wan', service: 'https://api64.ipify.org' },
      settings: {
        method: 'POST', url: 'https://dyn.example.com/update', headers: { 'Content-Type': 'application/json' }, body: '{"ip":"{ip}","key":"{secret.apiKey}"}',
        auth: 'bearer', requests: 'perFamily', success: { regex: '^(good|nochg)' }, allowPrivateAddress: true,
      },
      secrets: {
        token: { secret: 'ddns_token_000000000000', set: 'tok', expectedVersion: '0' },
        apiKey: { secret: 'ddns_apiKey_000000000000', set: 'k', expectedVersion: '0' },
      },
    });
  });

  it('saves a stored secret kept or replaced, and shows refused fields where they are', async () => {
    const bodies: unknown[] = [];
    let ifMatch: string | null = null;
    routes({
      'PUT /api/v1/config/ddns/ddn_1': (init: RequestInit | undefined) => {
        bodies.push(JSON.parse(String(init?.body)));
        ifMatch = new Headers(init?.headers).get('If-Match');
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/ddns/0/ipv6/interfaceId', message: 'Expected a 64-bit interface ID, such as ::10.' }] } });
      },
    });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    const save = await screen.findByRole('button', { name: 'Save entry' });
    expect(screen.getByLabelText(/^API token/)).toHaveAttribute('placeholder', 'Leave blank to keep the stored one');
    fireEvent.click(save);
    expect(await screen.findByText('Expected a 64-bit interface ID, such as ::10.')).toBeInTheDocument();
    expect(ifMatch).toBe('"ddn_1.3"');
    expect((bodies[0] as DdnsEntry).secrets).toEqual({ apiToken: {} });

    fireEvent.change(screen.getByLabelText(/^API token/), { target: { value: 'new-token' } });
    fireEvent.click(save);
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect((bodies[1] as DdnsEntry).secrets).toEqual({ apiToken: { secret: 'ddns_apiToken_0a1b2c', set: 'new-token', expectedVersion: '2' } });
  });

  it('is read-only without write', async () => {
    routes();
    renderDdns(['configuration.read', 'status.read']);
    expect(await screen.findByRole('table', { name: 'Dynamic DNS entries' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add entry' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Update / })).not.toBeInTheDocument();
  });
});
