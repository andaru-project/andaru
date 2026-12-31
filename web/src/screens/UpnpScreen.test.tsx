import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { Segment, Snapshot, UpnpService } from '../types';
import { ipv4Network, isUpnpListener, upnpDraftOf, upnpErrors, upnpPayload } from '../upnpEdit';
import { UpnpScreen } from './UpnpScreen';

const allCaps = ['configuration.read', 'configuration.write', 'configuration.apply', 'status.read'];

const wan: Segment = { id: 'seg_wan', name: 'wan', link: 'lnk_wan', zone: 'zon_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'dhcp6' } } };
const lan: Segment = {
  id: 'seg_lan', name: 'lan', link: 'lnk_lan', zone: 'zon_lan',
  addressing: { ipv4: { mode: 'static', addresses: ['192.168.10.1/24'] }, ipv6: { mode: 'none' } },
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
      { id: 'lnk_wan', name: 'wan0', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_lan', name: 'lan0', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_guest', name: 'guest0', kind: 'ethernet', mtu: 1500, enabled: true },
    ],
    segments: [wan, lan, guest],
    zones: [{ id: 'zon_wan', name: 'wan' }, { id: 'zon_lan', name: 'lan' }],
    management: { segment: 'seg_lan' },
  },
};

const existing: UpnpService = {
  enabled: true, externalSegment: 'seg_wan', listenSegments: ['seg_lan'], upnp: true, natpmp: false, secureMode: true,
  externalAddress: '81.2.69.2',
  acl: [{ action: 'allow', address: '192.168.10.0/24', ports: '1024-65535', description: 'LAN' }],
};

const running = {
  serviceActive: true,
  mappings: [{ protocol: 'udp', externalPort: 3074, internalAddress: '192.168.10.20', internalPort: 3074, description: 'Xbox', packets: 12, bytes: 2048 }],
};

function renderUpnp(caps = allCaps, onSaved = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(
    <MemoryRouter>
      <UpnpScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} />
    </MemoryRouter>,
  );
}

describe('upnpEdit', () => {
  it('derives networks and round-trips the saved form', () => {
    expect(ipv4Network('192.168.10.1/24')).toBe('192.168.10.0/24');
    expect(ipv4Network('10.1.2.3/8')).toBe('10.0.0.0/8');
    expect(ipv4Network('bad')).toBe('');
    // The engine refuses a listener with a public address or two networks: the screen offers neither.
    const listener = (addresses: string[]) => isUpnpListener({ ...lan, addressing: { ...lan.addressing, ipv4: { mode: 'static', addresses } } }, snapshot.value.links);
    expect(listener(['192.168.10.1/24', '192.168.10.2/24'])).toBe(true);
    expect(listener(['192.168.10.1/24', '192.168.20.1/24'])).toBe(false);
    expect(listener(['81.2.69.1/29'])).toBe(false);
    const links = snapshot.value.links;
    expect(upnpPayload(upnpDraftOf(existing, snapshot.value.segments, links))).toEqual(existing);
    const found: UpnpService = { ...existing, externalAddress: undefined, externalStun: true };
    expect(upnpPayload(upnpDraftOf(found, snapshot.value.segments, links))).toEqual(found);
    const fresh = upnpPayload(upnpDraftOf(null, snapshot.value.segments, links));
    expect(fresh).toEqual({
      enabled: true, externalSegment: 'seg_wan', listenSegments: ['seg_lan'], upnp: true, natpmp: true, secureMode: true,
      acl: [{ action: 'allow', address: '192.168.10.0/24', ports: '1024-65535' }],
    });
  });

  it('maps engine paths onto fields', () => {
    // The singleton's own PUT answers paths below it; a batch names the singleton.
    const error = new ApiError(422, 'VALIDATION_FAILED', 'Validation failed.', [
      { path: '/listenSegments/0', message: 'An uplink cannot listen.' },
      { path: '/acl/1/ports', message: 'Bad ports.' },
      { path: '/upnp/natpmp', message: 'Pick one.' },
      { path: '', message: 'Whole object.' },
    ]);
    const fields = upnpErrors(error);
    expect(fields.get('listenSegments')).toBe('An uplink cannot listen.');
    expect(fields.get('acl/1/ports')).toBe('Bad ports.');
    expect(fields.get('upnp')).toBe('Pick one.');
    expect(fields.get('')).toBe('Whole object.');
  });
});

describe('UpnpScreen', () => {
  afterEach(() => vi.restoreAllMocks());

  it('sets the service up with defaults and saves it with If-Match upnp.0', async () => {
    let putBody: unknown;
    let putHeaders: HeadersInit | undefined;
    fetchRoutes({
      '/api/v1/config': snapshot,
      // The reload after the save reads what it saved.
      '/api/v1/config/upnp': () => (putBody ? jsonResponse(200, { version: '1', value: putBody }) : unsetSingleton()),
      'PUT /api/v1/config/upnp': (init) => {
        putHeaders = init?.headers;
        putBody = JSON.parse(String(init?.body));
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: putBody });
      },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    const onSaved = vi.fn();
    renderUpnp(allCaps, onSaved);

    fireEvent.click(await screen.findByRole('button', { name: 'Set up UPnP & NAT-PMP' }));
    expect(screen.queryByRole('checkbox', { name: /wan/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'guest (lan)' }));
    fireEvent.click(screen.getByRole('switch', { name: /NAT-PMP and PCP/ }));
    fireEvent.click(screen.getByRole('radio', { name: 'Find it' }));
    expect(screen.getByText(/^Asks stun\.nextcloud\.com/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(new Headers(putHeaders).get('If-Match')).toBe('"upnp.0"');
    expect(putBody).toEqual({
      enabled: true, externalSegment: 'seg_wan', listenSegments: ['seg_lan', 'seg_guest'], upnp: true, natpmp: false, secureMode: true, externalStun: true,
      acl: [{ action: 'allow', address: '192.168.10.0/24', ports: '1024-65535' }],
    });
    expect(await screen.findByText(/^miniupnpd is not running\. It starts once an enabled UPnP service is applied/)).toBeInTheDocument();
    expect(screen.getByText('Saved. Apply the changes to use these UPnP settings.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: /NAT-PMP and PCP/ }));
    expect(screen.queryByText('Saved. Apply the changes to use these UPnP settings.')).not.toBeInTheDocument();
  });

  it('shows refused fields, the mappings with their client, and clears them after confirmation', async () => {
    let cleared = 0;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      'PUT /api/v1/config/upnp': jsonResponse(422, {
        error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/acl/0/address', message: 'Expected an IPv4 network in CIDR notation.' }] },
      }),
      '/api/v1/status/upnp': running,
      '/api/v1/status/leases': { v4: [{ segment: 'seg_lan', address: '192.168.10.20', mac: '00:11:22:33:44:55', hostname: 'xbox', state: 'active' }], v6: [] },
      'POST /api/v1/upnp/mappings/clear': () => { cleared++; return jsonResponse(200, { ok: true }); },
    });
    renderUpnp();

    expect(await screen.findByDisplayValue('81.2.69.2')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Rule 1 internal network'), { target: { value: '192.168.10.1/24' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Expected an IPv4 network in CIDR notation.')).toBeInTheDocument();

    const table = await screen.findByRole('table', { name: 'Active mappings' });
    expect(within(table).getByText('Xbox')).toBeInTheDocument();
    expect(within(table).getByText('xbox')).toBeInTheDocument();
    expect(within(table).getByText('192.168.10.20')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Clear all mappings…' }));
    expect(cleared).toBe(0);
    fireEvent.click(screen.getByRole('button', { name: 'Clear every mapping' }));
    expect(await screen.findByText(/Every mapping was cleared/)).toBeInTheDocument();
    expect(cleared).toBe(1);
  });

  it('keeps the version it edits, so a save over a newer one is refused, not silently applied', async () => {
    let version = '3';
    let status = 412;
    let ifMatch: string | null = null;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version, value: existing }),
      'PUT /api/v1/config/upnp': (init) => {
        ifMatch = new Headers(init?.headers).get('If-Match');
        return status === 412 ? jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', details: [] } })
          : jsonResponse(500, { error: { code: 'INTERNAL', message: 'Disk full.', details: [] } });
      },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByDisplayValue('81.2.69.2')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Rule 1 description'), { target: { value: 'edited' } });
    version = '4';
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Saved UPnP settings changed elsewhere')).toBeInTheDocument();
    expect(screen.getByLabelText('Rule 1 description')).toHaveValue('edited');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(ifMatch).toBe('"upnp.3"'));
    // Another failure is still said beside the newer version's notice.
    status = 500;
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Disk full.')).toBeInTheDocument();
  });

  it('reloads a version saved elsewhere when a save is refused for it', async () => {
    let version = '3';
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version, value: existing }),
      'PUT /api/v1/config/upnp': () => {
        version = '4';
        return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', details: [] } });
      },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByDisplayValue('81.2.69.2')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Rule 1 description'), { target: { value: 'edited' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved UPnP settings changed elsewhere')).toBeInTheDocument();
    expect(screen.getByLabelText('Rule 1 description')).toHaveValue('edited');
    expect(screen.queryByText(/Close the panel/)).not.toBeInTheDocument();
  });

  it('offers the clear when the mappings cannot be read, as the server allows it', async () => {
    let cleared = 0;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': jsonResponse(502, { error: { code: 'UPSTREAM_FAILED', message: 'nft failed.', details: [] } }),
      '/api/v1/status/leases': { v4: [], v6: [] },
      'POST /api/v1/upnp/mappings/clear': () => { cleared++; return jsonResponse(200, { ok: true }); },
    });
    renderUpnp();
    fireEvent.click(await screen.findByRole('button', { name: 'Clear all mappings…' }));
    fireEvent.click(screen.getByRole('button', { name: 'Clear every mapping' }));
    expect(await screen.findByText(/Every mapping was cleared/)).toBeInTheDocument();
    expect(cleared).toBe(1);
  });

  it('is read-only without write, and offers no clear without apply', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': running,
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp(['configuration.read', 'status.read']);
    expect(await screen.findByRole('table', { name: 'Active mappings' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Clear all mappings/ })).not.toBeInTheDocument();
  });

  it('retries a failed first read, and reads a disabled service saved without listen segments', async () => {
    let fail = true;
    const bare: Partial<UpnpService> = { ...existing, enabled: false };
    delete bare.listenSegments;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': () => (fail ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Broken.', details: [] } })
        : jsonResponse(200, { state: 'saved', savedVersion: '8', version: '3', value: bare })),
      '/api/v1/status/upnp': { serviceActive: false, mappings: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    const reload = await screen.findByRole('button', { name: 'Reload' });
    fail = false;
    fireEvent.click(reload);
    expect(await screen.findByDisplayValue('81.2.69.2')).toBeInTheDocument();
  });

  it('says what a stopped miniupnpd waits for', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [], waiting: [
        { message: 'fallback', key: 'generation.upnp.otherAddresses', params: { interface: 'ens19', addresses: '192.0.2.5/24', expected: '192.0.2.1/24' } },
        { message: 'fallback', key: 'generation.upnp.missing', params: { interface: 'ens20', expected: '198.51.100.1/24' } },
      ] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByText('Waiting for addresses')).toBeInTheDocument();
    expect(screen.getByText('Interface ens19 has 192.0.2.5/24 (expected 192.0.2.1/24). Interface ens20 is missing (expected 198.51.100.1/24). miniupnpd starts once each listen segment has its configured addresses and the uplink has an IPv4 address.')).toBeInTheDocument();
    expect(screen.getByText('Waiting')).toBeInTheDocument();
    expect(screen.queryByText('Stopped')).not.toBeInTheDocument();
  });

  it('drops a wait whose text is empty', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [], waiting: [
        { message: '', key: 'common.detail', params: { detail: '' } },
        { message: 'fallback', key: 'generation.upnp.missing', params: { interface: 'ens20', expected: '198.51.100.1/24' } },
      ] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByText('Interface ens20 is missing (expected 198.51.100.1/24). miniupnpd starts once each listen segment has its configured addresses and the uplink has an IPv4 address.')).toBeInTheDocument();
  });

  it('shows a stopped miniupnpd whose only wait is empty as stopped, not waiting', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [], waiting: [{ message: '', key: 'common.detail', params: { detail: '' } }] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByText('Stopped')).toBeInTheDocument();
    expect(screen.queryByText('Waiting for addresses')).not.toBeInTheDocument();
  });

  it('shows a stopped miniupnpd with an empty wait list as stopped, not waiting', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': { state: 'saved', savedVersion: '8', version: '3', value: existing },
      '/api/v1/status/upnp': { serviceActive: false, mappings: [], waiting: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    expect(await screen.findByText('Stopped')).toBeInTheDocument();
    expect(screen.queryByText('Waiting')).not.toBeInTheDocument();
    expect(screen.queryByText('Waiting for addresses')).not.toBeInTheDocument();
  });

  it('keeps unsaved edits on screen when another session deletes the service', async () => {
    let gone = false;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/upnp': () => (gone ? unsetSingleton()
        : jsonResponse(200, { state: 'saved', savedVersion: '8', version: '3', value: existing })),
      '/api/v1/status/upnp': { serviceActive: false, mappings: [] },
      '/api/v1/status/leases': { v4: [], v6: [] },
    });
    renderUpnp();
    fireEvent.change(await screen.findByLabelText('Rule 1 description'), { target: { value: 'edited' } });
    gone = true;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.getByLabelText('Rule 1 description')).toHaveValue('edited'));
    expect(await screen.findByText(/The saved service was deleted/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
  });
});
