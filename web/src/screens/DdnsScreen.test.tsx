import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { checkDdns, ddnsDraftOf, ddnsErrors, ddnsPayload, ddnsSecretNames, hasUla64, isPrivateIPv4, type DdnsDraft } from '../ddnsEdit';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { setTimeZone } from '../timezone';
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
      ipv4: { source: 'interface', current: '81.2.69.2', published: '81.2.69.2', publishedAt: '2026-11-30T09:00:00Z', result: 'unchanged', message: { message: 'fallback', key: 'ddns.outcome.otherRecords', params: { count: 2, type: 'A' } }, at: '2026-11-30T09:00:00Z' },
      ipv6: { source: 'host', current: '2001:db8:1:2::10', published: '2001:db8:1:1::10', result: 'failed', error: { message: 'fallback', key: 'ddns.outcome.status', params: { status: 500 } }, waiting: { message: 'fallback', key: 'ddns.waiting.noPrefix' }, at: '2026-11-30T10:00:00Z' },
    },
    {
      id: 'ddn_2', name: 'duck', hostname: 'box.duckdns.org', provider: 'duckdns', enabled: true, updating: false, held: false, failures: 0, nextTry: null,
      ipv4: { source: 'check', waiting: { message: 'fallback', key: 'ddns.waiting.noAddress' } }, ipv6: null,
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

const segs = snapshot.value.segments;
const lnks = snapshot.value.links;
const draftOf = (entry?: DdnsEntry) => ddnsDraftOf(entry, segs, lnks);
const customDraft = (change: Partial<DdnsDraft> = {}): DdnsDraft => ({ ...draftOf(), name: 'c', hostname: 'c.example.com', provider: 'custom', url: 'https://x.example/', ...change });
// The cell of a row's column, by its data-label.
const cell = (row: HTMLElement, label: string) => row.querySelector<HTMLElement>(`[data-label="${label}"]`)!;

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
    // A family turned off keeps the source and segment its draft holds.
    expect(ddnsPayload(ddnsDraftOf(duck, snapshot.value.segments, snapshot.value.links), duck))
      .toEqual({ ...duck, id: undefined, ipv6: { publish: false, source: 'interface' }, secrets: { token: {} } });
  });

  it('round-trips a description, forceAfter and an RFC 2136 port', () => {
    const rfc: DdnsEntry = {
      id: 'ddn_4', name: 'ns', description: 'At the office', enabled: true, provider: 'rfc2136', hostname: 'home.example.com', forceAfter: 30,
      ipv4: { publish: true, source: 'interface', segment: 'seg_wan' }, ipv6: { publish: false, source: 'interface' },
      settings: { server: 'ns1.example.com', port: 5353, zone: 'example.com', keyName: 'ddns', algorithm: 'hmac-sha512', ttl: 60 },
      secrets: { tsigKey: token },
    };
    expect(ddnsPayload(draftOf(rfc), rfc)).toEqual({ ...rfc, id: undefined, secrets: { tsigKey: {} } });
  });

  // The segment goes: the engine checks a stored one exists, and an off family shows none to clear.
  it('keeps a family turned off without its segment, and restores the rest turned back on', () => {
    const off = ddnsPayload({ ...draftOf(home), ipv6: { ...draftOf(home).ipv6, publish: false } }, home);
    expect(off.ipv6).toEqual({ publish: false, source: 'host', interfaceId: '::10' });
    const back = draftOf({ ...home, ipv6: off.ipv6 });
    expect(back.ipv6).toMatchObject({ source: 'host', interfaceId: '::10' });
  });

  // ipify is the default check service, and the choice is always sent by name.
  it('defaults a check source to ipify and sends each named service', () => {
    const v4 = { ...draftOf().ipv4, source: 'check' as const };
    expect(v4.check).toBe('ipify');
    expect(ddnsPayload({ ...draftOf(duck), ipv4: v4 }, duck).ipv4).toMatchObject({ source: 'check', service: 'ipify' });
    expect(ddnsPayload({ ...draftOf(duck), ipv4: { ...v4, check: 'icanhazip' } }, duck).ipv4).toMatchObject({ service: 'icanhazip' });
    expect(draftOf({ ...duck, ipv4: { publish: true, source: 'check', segment: 'seg_wan' } }).ipv4.check).toBe('ipify');
  });

  // A split-horizon entry asks for the segment's unique local /64; only a host source sends the choice.
  it('round-trips a host source asking for the unique local address', () => {
    const split: DdnsEntry = { ...home, ipv6: { ...home.ipv6, ula: true } };
    expect(ddnsPayload(draftOf(split), split).ipv6).toEqual({ publish: true, source: 'host', segment: 'seg_lan', interfaceId: '::10', ula: true });
    const check = ddnsPayload({ ...draftOf(split), ipv6: { ...draftOf(split).ipv6, source: 'check' } }, split);
    expect(check.ipv6).not.toHaveProperty('ula');
    expect(hasUla64({ ...lan, addressing: { ...lan.addressing, ipv6: { mode: 'delegated', addresses: ['fd00:1::1/64'] } } })).toBe(true);
    expect(hasUla64({ ...lan, addressing: { ...lan.addressing, ipv6: { mode: 'static', addresses: ['2001:db8::1/64', 'fc00::1/64', 'fd::1/64'] } } })).toBe(false);
  });

  // Trimmed: a pasted token's stray space would fail authentication with no sign of why.
  it('sends a secret trimmed, and needs one that is not stored or does not resolve', () => {
    const typed = ddnsPayload({ ...draftOf(home), secrets: { apiToken: '  tok en ' } }, home);
    expect(typed.secrets).toEqual({ apiToken: { secret: token.secret, set: 'tok en', expectedVersion: '2' } });
    expect(ddnsPayload({ ...draftOf(home), secrets: { apiToken: '   ' } }, home).secrets).toEqual({ apiToken: {} });

    expect(checkDdns({ ...draftOf(), name: 'n', hostname: 'h.example.com' }).get('secrets/apiToken')).toBe('Enter this secret.');
    const unresolved: DdnsEntry = { ...home, secrets: { apiToken: { secret: token.secret, isSet: false, unresolved: true, version: '2' } } };
    expect(checkDdns(draftOf(unresolved), unresolved).get('secrets/apiToken')).toBe('Enter this secret.');
    expect(ddnsPayload(draftOf(unresolved), unresolved).secrets).toBeUndefined();
    expect(checkDdns(draftOf(home), home).has('secrets/apiToken')).toBe(false);
  });

  // A placeholder named like an Object property is still a secret the user must type, not the prototype's function.
  it('reads a secret named like an Object property as its own', () => {
    const draft = customDraft({ url: 'https://x.example/?k={secret.constructor}' });
    expect(checkDdns({ ...draft, name: 'n', hostname: 'h.example.com' }).get('secrets/constructor')).toBe('Enter this secret.');
    expect(ddnsPayload({ ...draft, secrets: { constructor: 'v' } }).secrets?.constructor).toMatchObject({ set: 'v' });
  });

  it('names only the secrets of the templates a Custom request sends', () => {
    const draft = customDraft({
      url: 'https://x.example/?u={secret.u}', method: 'GET', body: '{secret.b}', successMode: 'any', success: '{secret.s}',
      headers: [{ key: 1, name: ' ', value: '{secret.blank}' }, { key: 2, name: 'X', value: '{secret.h}' }],
    });
    expect(ddnsSecretNames(draft)).toEqual(['u', 'h']);
    expect(ddnsSecretNames({ ...draft, method: 'POST', successMode: 'contains' })).toEqual(['u', 'b', 's', 'h']);
  });

  it('drops a GET request\'s body, and refuses a header name twice', () => {
    expect(ddnsPayload(customDraft({ method: 'GET', body: 'x' })).settings?.body).toBeUndefined();
    const found = checkDdns(customDraft({ headers: [{ key: 1, name: 'X-A', value: '1' }, { key: 2, name: 'x-a ', value: '2' }, { key: 3, name: 'X-B', value: '3' }] }));
    expect(found.get('headers/1')).toBe('Each header name once.');
    expect(found.has('headers/0') || found.has('headers/2')).toBe(false);
  });

  it('checks a TTL against the provider\'s minimum', () => {
    expect(checkDdns({ ...draftOf(), provider: 'porkbun', ttl: '300' }).get('settings/ttl')).toBe('Enter 600 to 86400 seconds.');
    expect(checkDdns({ ...draftOf(), provider: 'hetzner', ttl: '60' }).has('settings/ttl')).toBe(false);
    expect(checkDdns({ ...draftOf(), provider: 'cloudflare', ttl: '1' }).has('settings/ttl')).toBe(false);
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
      { path: '/ddns/1/name', message: 'Name already exists in this collection.' },
      { path: '/settings/headers/X-Sig', message: 'Bad header.' },
      { path: '/secrets/apiToken', message: 'This secret is required.' },
      { path: '/ipv4', message: 'Required.' },
    ]), 0);
    // Another entry's refusal is the form's, not this entry's field's.
    expect(fields.get('')).toBe('Name already exists in this collection.');
    expect(fields.has('name')).toBe(false);
    expect(fields.get('ipv6/segment')).toBe('Expected a LAN segment.');
    expect(fields.get('settings/headers')).toBe('Bad header.');
    expect(fields.get('secrets/apiToken')).toBe('This secret is required.');
    expect(fields.get('ipv4/publish')).toBe('Required.');
    expect(['10.1.2.3', '172.20.0.1', '192.168.1.5', '100.64.0.1', '100.127.255.254'].every(isPrivateIPv4)).toBe(true);
    expect(['81.2.69.2', '100.128.0.1', '172.32.0.1'].some(isPrivateIPv4)).toBe(false);
  });
});

describe('DdnsScreen', () => {
  // Times are shown in the configured zone: pinned, so the dates read the same on any machine.
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => { vi.restoreAllMocks(); setTimeZone('local'); });

  it('lists each entry with its families as badges, addresses, times and messages', async () => {
    routes();
    renderDdns();
    const table = await screen.findByRole('table', { name: 'Dynamic DNS entries' });
    const [homeRow, duckRow] = within(table).getAllByRole('row').slice(1);
    expect(within(homeRow).getByText('home.example.com')).toBeInTheDocument();
    expect(within(homeRow).getByText('Cloudflare')).toBeInTheDocument();
    expect(await within(cell(homeRow, 'IPv4')).findByText('Published')).toBeInTheDocument();
    expect(within(homeRow).getByText('81.2.69.2')).toBeInTheDocument();
    expect(within(homeRow).getByText('2 other A records left as they are.')).toBeInTheDocument();
    expect(within(homeRow).getByText(/^Published: 2026-11-30/)).toBeInTheDocument();
    expect(within(cell(homeRow, 'IPv6')).getByText('Failed')).toBeInTheDocument();
    expect(within(homeRow).getByText('2001:db8:1:1::10')).toBeInTheDocument();
    expect(within(homeRow).getByText('Current: 2001:db8:1:2::10')).toBeInTheDocument();
    // An error wins over a waiting reason on the same family, and shows in red.
    expect(within(homeRow).getByText('The provider answered with status 500.')).toHaveClass('error-text');
    expect(within(homeRow).queryByText('The segment has no prefix yet.')).not.toBeInTheDocument();
    expect(within(homeRow).getByText('Failures: 2')).toBeInTheDocument();
    expect(within(homeRow).getByText(/^Next try: 2026-11-30/)).toBeInTheDocument();
    expect(within(homeRow).queryByText('Paused')).not.toBeInTheDocument();
    expect(within(cell(homeRow, 'Actions')).getByRole('button', { name: 'Update home now' })).toBeInTheDocument();
    expect(within(cell(duckRow, 'IPv4')).getByText('Waiting')).toBeInTheDocument();
    expect(within(duckRow).getByText('The uplink has no address yet.')).toBeInTheDocument();
    expect(within(cell(duckRow, 'IPv6')).getByText('Off')).toBeInTheDocument();
    expect(within(table).queryByText('fallback')).not.toBeInTheDocument();
  });

  it('shows Unknown, not Off, for a published family without status', async () => {
    routes();
    renderDdns(['configuration.read', 'configuration.write']);
    const table = await screen.findByRole('table', { name: 'Dynamic DNS entries' });
    const [homeRow, duckRow] = within(table).getAllByRole('row').slice(1);
    expect(within(cell(homeRow, 'IPv4')).getByText('Unknown')).toBeInTheDocument();
    expect(within(cell(homeRow, 'IPv6')).getByText('Unknown')).toBeInTheDocument();
    expect(within(cell(duckRow, 'IPv4')).getByText('Unknown')).toBeInTheDocument();
    expect(within(cell(duckRow, 'IPv6')).getByText('Off')).toBeInTheDocument();
  });

  it('shows an update running, a paused entry, a family never published and a private address, and polls faster while updating', async () => {
    const interval = vi.spyOn(globalThis, 'setInterval');
    const [h, d] = status.entries;
    routes({ '/api/v1/status/ddns': { entries: [
      { ...h, updating: true },
      { ...d, held: true, ipv4: { source: 'interface', current: '100.64.3.4' }, ipv6: null },
    ] } satisfies DdnsStatus, '/api/v1/config/ddns': list(home, { ...duck, ipv4: { publish: true, source: 'interface', segment: 'seg_wan' } }) });
    renderDdns();
    const table = await screen.findByRole('table', { name: 'Dynamic DNS entries' });
    const [homeRow, duckRow] = within(table).getAllByRole('row').slice(1);
    expect(await within(cell(homeRow, 'IPv4')).findByText('Updating')).toBeInTheDocument();
    expect(within(cell(homeRow, 'IPv6')).getByText('Updating')).toBeInTheDocument();
    expect(within(duckRow).getByText('Paused')).toBeInTheDocument();
    expect(within(cell(duckRow, 'IPv4')).getByText('Waiting')).toBeInTheDocument();
    // The explanation is in the badge for screen readers, and in a tooltip that also opens on a tap.
    expect(within(cell(duckRow, 'IPv4')).getByText(/^Private address/)).toHaveTextContent(/Private address: Inbound IPv4 may not reach the firewall/);
    expect(within(cell(homeRow, 'IPv4')).queryByText('Private address')).not.toBeInTheDocument();
    await waitFor(() => expect(interval).toHaveBeenCalledWith(expect.any(Function), 3_000));
  });

  it('polls every 15 seconds while no update runs', async () => {
    const interval = vi.spyOn(globalThis, 'setInterval');
    routes();
    renderDdns();
    await screen.findByRole('table', { name: 'Dynamic DNS entries' });
    expect(interval).toHaveBeenCalledWith(expect.any(Function), 15_000);
    expect(interval).not.toHaveBeenCalledWith(expect.any(Function), 3_000);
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
    expect(await screen.findByText('Update requested')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Update home now' }));
    expect(await screen.findByText('An update of this entry was asked for in the last 10 seconds.')).toBeInTheDocument();
    expect(asked).toBe(2);

    fireEvent.click(screen.getByRole('button', { name: 'Update duck now' }));
    expect(await screen.findByText('This entry is disabled or was deleted.')).toBeInTheDocument();
  });

  it('disables Update now while an ask is out, and for a disabled entry', async () => {
    let answer: (r: Response) => void = () => {};
    routes({
      '/api/v1/config/ddns': list(home, { ...duck, enabled: false }),
      'POST /api/v1/ddns/ddn_1/update': () => new Promise<Response>((resolve) => { answer = resolve; }),
    });
    renderDdns();
    const homeNow = await screen.findByRole('button', { name: 'Update home now' });
    expect(screen.getByRole('button', { name: 'Update duck now' })).toBeDisabled();
    expect(homeNow).toBeEnabled();
    fireEvent.click(homeNow);
    await waitFor(() => expect(homeNow).toBeDisabled());
    answer(jsonResponse(202, { ok: true }));
    await waitFor(() => expect(homeNow).toBeEnabled());
    expect(screen.getByRole('button', { name: 'Update duck now' })).toBeDisabled();
  });

  it('deletes an entry after saying its records stay, and says why a delete was refused', async () => {
    const asked: Array<string | null> = [];
    let refusal = 0;
    const onSaved = vi.fn();
    routes({
      'DELETE /api/v1/config/ddns/ddn_1': (init: RequestInit | undefined) => { asked.push(new Headers(init?.headers).get('If-Match')); return new Response(null, { status: 204 }); },
      'DELETE /api/v1/config/ddns/ddn_2': () => {
        refusal++;
        return refusal === 1 ? jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', details: [] } })
          : jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Gone.', details: [] } });
      },
    });
    renderDdns(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('button', { name: 'Delete home' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete entry' });
    expect(within(dialog).getByText(/Its DNS records stay as they are\./)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete entry' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(asked).toEqual(['"ddn_1.3"']);

    fireEvent.click(screen.getByRole('button', { name: 'Delete duck' }));
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete entry' })).getByRole('button', { name: 'Delete entry' }));
    expect(await screen.findByText('It was changed by someone else. The list now shows what is saved.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Delete duck' }));
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete entry' })).getByRole('button', { name: 'Delete entry' }));
    expect(await screen.findByText('It was already deleted.')).toBeInTheDocument();
  });

  it('shows only the chosen provider\'s fields', async () => {
    routes();
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Add entry' }));
    const provider = await screen.findByLabelText('Provider');
    expect(screen.getByLabelText(/^API token/)).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: /Proxied/ })).toBeInTheDocument();

    // A token typed for one provider is not kept for another.
    fireEvent.change(screen.getByLabelText(/^API token/), { target: { value: 'cf-token' } });
    fireEvent.change(provider, { target: { value: 'hetzner' } });
    expect(screen.getByLabelText(/^API token/)).toHaveValue('');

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
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
  });

  it('warns of a private uplink address for an interface source, and not for a check source', async () => {
    routes({ '/api/v1/status/links': liveWan('100.64.3.4') });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('Private address')).toBeInTheDocument();
    fireEvent.change(within(dialog).getAllByLabelText('Source')[0], { target: { value: 'check' } });
    expect(within(dialog).queryByText('Private address')).not.toBeInTheDocument();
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
    fireEvent.change(screen.getByLabelText(/^Hostname/), { target: { value: 'Home.Example.com' } });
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
    expect(screen.getByText('Address check over HTTP')).toBeInTheDocument();
    fireEvent.change(screen.getAllByLabelText('Source')[1], { target: { value: 'host' } });
    expect(screen.getByLabelText(/^Interface ID/)).toBeInTheDocument();
    // The LAN has no unique local /64, so there is no address to choose between.
    expect(screen.queryByRole('switch', { name: /unique local/ })).not.toBeInTheDocument();
    fireEvent.change(screen.getAllByLabelText('Source')[1], { target: { value: 'check' } });
    fireEvent.change(screen.getAllByLabelText('Service')[1], { target: { value: 'url' } });
    fireEvent.change(screen.getByLabelText(/^Service URL/), { target: { value: 'https://api64.ipify.org' } });
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add entry' }));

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
    expect(screen.getByLabelText(/^API token/)).toHaveAttribute('placeholder', 'Leave blank to keep the stored secret');
    fireEvent.click(save);
    expect(await screen.findByText('Expected a 64-bit interface ID, such as ::10.')).toBeInTheDocument();
    expect(ifMatch).toBe('"ddn_1.3"');
    expect((bodies[0] as DdnsEntry).secrets).toEqual({ apiToken: {} });

    fireEvent.change(screen.getByLabelText(/^API token/), { target: { value: 'new-token' } });
    fireEvent.click(save);
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect((bodies[1] as DdnsEntry).secrets).toEqual({ apiToken: { secret: 'ddns_apiToken_0a1b2c', set: 'new-token', expectedVersion: '2' } });
  });

  it('warns of a stored secret a restore could not resolve, until a new one is typed', async () => {
    const lost: DdnsEntry = { ...home, secrets: { apiToken: { secret: token.secret, isSet: false, unresolved: true, version: '2' } } };
    routes({ '/api/v1/config/ddns': list(lost) });
    renderDdns();
    expect(await screen.findByText('Unresolved secret')).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    expect(await screen.findByText('Stored secret cannot be resolved')).toBeInTheDocument();
    expect(screen.getByText('The stored API token could not be read, for example after a restore. Enter it again.')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^API token/), { target: { value: 'new-token' } });
    expect(screen.queryByText('Stored secret cannot be resolved')).not.toBeInTheDocument();
  });

  it('keeps the editor and the delete dialog open while they work', async () => {
    let answer: (response: Response) => void = () => {};
    const pending = () => new Promise<Response>((resolve) => { answer = resolve; });
    routes({ 'PUT /api/v1/config/ddns/ddn_1': pending, 'DELETE /api/v1/config/ddns/ddn_1': pending });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    const drawer = await screen.findByRole('dialog', { name: 'Edit home' });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save entry' }));
    await waitFor(() => expect(within(drawer).getByRole('button', { name: 'Cancel' })).toBeDisabled());
    expect(within(drawer).getByRole('button', { name: 'Close' })).toBeDisabled();
    fireEvent.keyDown(drawer, { key: 'Escape' });
    expect(screen.getByRole('dialog', { name: 'Edit home' })).toBeInTheDocument();
    answer(jsonResponse(200, { value: home, version: '4' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit home' })).not.toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: 'Delete home' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete entry' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete entry' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled());
    expect(within(dialog).getByRole('button', { name: 'Close' })).toBeDisabled();
    answer(new Response(null, { status: 204 }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete entry' })).not.toBeInTheDocument());
  });

  it('warns of cleartext when plain HTTP is allowed', async () => {
    routes();
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Add entry' }));
    fireEvent.change(await screen.findByLabelText('Provider'), { target: { value: 'custom' } });
    expect(screen.queryByText('Updates travel in cleartext')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: /Allow plain HTTP/ }));
    expect(screen.getByText('Updates travel in cleartext')).toBeInTheDocument();
  });

  it('offers the unique local address only on a segment with a static one, and sends the choice', async () => {
    const bodies: DdnsEntry[] = [];
    const ulaLan: Segment = { ...lan, addressing: { ...lan.addressing, ipv6: { mode: 'delegated', addresses: ['fd00:9::1/64'] } } };
    routes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, segments: [wan, ulaLan, guest] } },
      'PUT /api/v1/config/ddns/ddn_1': (init: RequestInit | undefined) => {
        bodies.push(JSON.parse(String(init?.body)));
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/ddns/0/ipv6/ula', message: 'Expected a segment with a static unique local /64, in fd00::/8.' }] } });
      },
    });
    renderDdns();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit home' }));
    fireEvent.click(await screen.findByRole('switch', { name: /Publish the unique local address/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save entry' }));
    expect(await screen.findByText('Expected a segment with a static unique local /64, in fd00::/8.')).toBeInTheDocument();
    expect(bodies[0].ipv6).toEqual({ publish: true, source: 'host', segment: 'seg_lan', interfaceId: '::10', ula: true });
  });

  it('is read-only without write', async () => {
    routes();
    renderDdns(['configuration.read', 'status.read']);
    expect(await screen.findByRole('table', { name: 'Dynamic DNS entries' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add entry' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Update / })).not.toBeInTheDocument();
  });

  it('says none is saved to a reader who cannot add one', async () => {
    routes({ '/api/v1/config/ddns': list() });
    renderDdns(['configuration.read', 'status.read']);
    expect(await screen.findByText('None is saved yet.')).toBeInTheDocument();
  });
});
