// SPDX-License-Identifier: AGPL-3.0-or-later
import { createTheme, MantineProvider } from '@mantine/core';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { BrowserRouter, Link, MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, apiUrl, configureNetplaneApi, type DeviceDetail } from './api';
import { apiBasePath, deviceIdFromPath, devicePath, getRouterBasename, netplanePath, pinAppRoot, resetPinnedRoot, setRoutePrefix, vlanFlowPath } from './routing';
import { DeviceDetailScreen } from './screens/DeviceDetailScreen';
import { Shell } from './Shell';
import { emptyFlow, emptyState, emptyTopology } from '../test/fleet';

const testTheme = createTheme({ primaryColor: 'teal', defaultRadius: 'sm' });

function setBaseHref(href: string | null) {
  document.head.querySelectorAll('base').forEach((el) => el.remove());
  if (href !== null) {
    const base = document.createElement('base');
    base.setAttribute('href', href);
    document.head.appendChild(base);
  }
}

afterEach(() => {
  configureNetplaneApi(null);
  setRoutePrefix('');
  resetPinnedRoot();
  vi.restoreAllMocks();
  setBaseHref(null);
  window.history.replaceState({}, '', '/');
});

// The shell reads the fleet itself; these answers keep it on the screens under test.
function mockFleet() {
  vi.spyOn(api, 'getState').mockResolvedValue(emptyState);
  vi.spyOn(api, 'getTopology').mockResolvedValue(emptyTopology);
  vi.spyOn(api, 'getVLANFlow').mockResolvedValue(emptyFlow);
  vi.spyOn(api, 'listTargets').mockResolvedValue([]);
}

const detailOf = (id: string, name: string): DeviceDetail => ({
  device: {
    id,
    driver: 'openwrt',
    target_id: 't1',
    name,
    role: 'switch',
    macs: [],
    firmware: {},
    uptime_sec: 10,
    online: true,
    last_seen: '2026-01-01T00:00:00Z',
    capabilities: [],
    system_stats: {},
    sensors: [],
  },
  links: [],
  lag_groups: [],
  segments: [],
  zones: [],
  gateways: [],
  routes: [],
  vpns: [],
  radios: [],
  wireless_uplinks: [],
  clients: [],
});

function mockDevice() {
  return vi.spyOn(api, 'getDevice').mockImplementation(async (id) => detailOf(id, 'Rack Switch'));
}

function renderDeviceDetail(rawId: string) {
  mockFleet();
  setRoutePrefix('/network');
  window.history.replaceState({}, '', devicePath(rawId));
  render(
    <MantineProvider theme={testTheme}>
      <BrowserRouter>
        <Shell onSessionLost={() => {}} />
      </BrowserRouter>
    </MantineProvider>,
  );
}

describe('Ingress base href routing', () => {
  it('resolves basename and API paths from Home Assistant Ingress <base href>', () => {
    setBaseHref('/api/hassio_ingress/tok_abc123/');
    window.history.replaceState({}, '', '/api/hassio_ingress/tok_abc123/vlans/flow');

    expect(getRouterBasename()).toBe('/api/hassio_ingress/tok_abc123');
    expect(apiBasePath()).toBe('/api/hassio_ingress/tok_abc123/');
    expect(apiUrl('/vlans/flow')).toBe('/api/hassio_ingress/tok_abc123/api/v1/vlans/flow');
  });

  it('resolves the root from the relative <base href> the server sets on nested routes', () => {
    setBaseHref('../');
    window.history.replaceState({}, '', '/devices/sw-core-rack');
    expect(getRouterBasename()).toBe('/');
    expect(apiUrl('/devices')).toBe('/api/v1/devices');

    // Behind a reverse proxy on a sub-path, the same relative base lands on the prefix.
    window.history.replaceState({}, '', '/netplane/devices/sw-core-rack');
    expect(getRouterBasename()).toBe('/netplane');
    expect(apiBasePath()).toBe('/netplane/');
    expect(apiUrl('/devices')).toBe('/netplane/api/v1/devices');
  });

  it('puts the app at the root when there is no <base> (the Vite dev server)', () => {
    setBaseHref(null);
    window.history.replaceState({}, '', '/devices/sw-1');
    expect(getRouterBasename()).toBe('/');
  });

  it('routes screens and prefixes every navigation link under an Ingress base href', async () => {
    mockFleet();
    const prefix = '/api/hassio_ingress/ha_token_99';
    setBaseHref(`${prefix}/`);
    window.history.replaceState({}, '', `${prefix}/network/vlans/flow`);

    const basename = getRouterBasename();
    expect(basename).toBe(prefix);

    render(
      <MantineProvider theme={testTheme}>
        <BrowserRouter basename={basename}>
          <Shell onSessionLost={() => {}} />
        </BrowserRouter>
      </MantineProvider>,
    );

    // Renders the VLAN Flow screen matched under the Ingress prefix.
    expect(await screen.findByRole('heading', { name: 'VLAN flow' })).toBeInTheDocument();

    // Sidebar links stay scoped to the Ingress basename.
    const topoLink = screen.getByRole('link', { name: 'Topology' });
    expect(topoLink).toHaveAttribute('href', `${prefix}/network/topology`);

    const devicesLink = screen.getByRole('link', { name: 'Devices' });
    expect(devicesLink).toHaveAttribute('href', `${prefix}/network/devices`);

    fireEvent.click(screen.getByRole('button', { name: 'Diagnostics' }));
    const diagLink = screen.getByRole('link', { name: 'Tools & events' });
    expect(diagLink).toHaveAttribute('href', `${prefix}/network/diagnostics`);
  });

  it('does not double-decode device IDs containing % in DeviceDetailScreen', async () => {
    const rawId = 'sw%100-rack';
    const spy = mockDevice();
    renderDeviceDetail(rawId);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Rack Switch' })).toBeInTheDocument();
    });
    expect(spy).toHaveBeenCalledWith(rawId);
  });

  it.each(['rack%2F1', 'rack/1'])('keeps device ID %s distinct from its encoded twin', async (rawId) => {
    const spy = mockDevice();
    renderDeviceDetail(rawId);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Rack Switch' })).toBeInTheDocument();
    });
    expect(spy).toHaveBeenCalledWith(rawId);
  });

  it('shows the VLANs of a group in the table for its ports, too', async () => {
    const link = (index: number, if_name: string, tagged_vlans: number[], pvid?: number) => ({ device_id: 'sw', index, if_name, admin_up: true, link_up: true, oper_state: 'up', speed_mbps: 1000, media: 'copper', is_fiber: false, tagged_vlans, pvid }) as DeviceDetail['links'][number];
    vi.spyOn(api, 'getDevice').mockResolvedValue({
      ...detailOf('sw', 'Rack Switch'),
      links: [link(1, 'eth1', []), link(2, 'eth2', []), link(3, 'bond0', [10, 20], 5)],
      lag_groups: [{ device_id: 'sw', id: 'bond0', name: 'bond0', mode: 'lacp', member_links: ['eth1'], link_up: true, speed_mbps: 1000 }],
    });
    renderDeviceDetail('sw');
    await screen.findByRole('heading', { name: 'Rack Switch' });
    const rows = screen.getAllByRole('row').map((row) => [...row.children].map((cell) => cell.textContent)).filter(([name]) => /^(eth|bond)/.test(name ?? ''));
    expect(rows.map((cells) => [cells[0], cells[4], cells[5]])).toEqual([['eth1', '5', '10, 20'], ['eth2', '—', '—'], ['bond0', '5', '10, 20']]);
  });

  it('reads a device once more after a slow answer, however many refreshes came meanwhile', async () => {
    const reads: Array<{ resolve(detail: DeviceDetail): void; reject(error: Error): void }> = [];
    vi.spyOn(api, 'getDevice').mockImplementation(() => new Promise((resolve, reject) => { reads.push({ resolve, reject }); }));
    const page = (refreshNonce: number) => (
      <MantineProvider theme={testTheme}>
        <MemoryRouter initialEntries={[devicePath('a')]}>
          <DeviceDetailScreen devices={[]} state={null} topology={null} flow={null} devicesById={new Map()} vlansById={new Map()} vlanColors={new Map()} refreshNonce={refreshNonce} />
        </MemoryRouter>
      </MantineProvider>
    );
    setRoutePrefix('/network');
    const { rerender, unmount } = render(page(0));
    rerender(page(1));
    rerender(page(2));
    expect(reads).toHaveLength(1);
    await act(async () => { reads[0].resolve(detailOf('a', 'First')); });
    expect(screen.getByRole('heading', { name: 'First' })).toBeInTheDocument();
    expect(reads).toHaveLength(2);
    // A read that fails is followed by the one that was asked for meanwhile, too.
    rerender(page(3));
    await act(async () => { reads[1].reject(new Error('Too slow')); });
    expect(screen.getByText('Too slow')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'First' })).toBeInTheDocument();
    expect(reads).toHaveLength(3);
    await act(async () => { reads[2].resolve(detailOf('a', 'Third')); });
    expect(screen.getByRole('heading', { name: 'Third' })).toBeInTheDocument();
    expect(screen.queryByText('Too slow')).not.toBeInTheDocument();
    // Nothing was asked for since, so nothing is read until the next refresh.
    expect(reads).toHaveLength(3);
    rerender(page(4));
    expect(reads).toHaveLength(4);
    rerender(page(5));
    unmount();
    await act(async () => { reads[3].resolve(detailOf('a', 'Fourth')); });
    expect(reads).toHaveLength(4);
  });

  it('shows no answer about the device that was open before', async () => {
    const answers: Array<() => void> = [];
    vi.spyOn(api, 'getDevice').mockImplementation((id) => new Promise((resolve) => {
      answers.push(() => resolve(detailOf(id, `Device ${id}`)));
    }));
    setRoutePrefix('/network');
    window.history.replaceState({}, '', devicePath('a'));
    render(
      <MantineProvider theme={testTheme}>
        <BrowserRouter>
          <Link to={devicePath('a')}>To a</Link>
          <Link to={devicePath('b')}>To b</Link>
          <DeviceDetailScreen devices={[]} state={null} topology={null} flow={null} devicesById={new Map()} vlansById={new Map()} vlanColors={new Map()} refreshNonce={0} />
        </BrowserRouter>
      </MantineProvider>,
    );
    await act(async () => { answers[0](); });
    expect(screen.getByRole('heading', { name: 'Device a' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('link', { name: 'To b' }));
    expect(screen.queryByRole('heading', { name: 'Device a' })).not.toBeInTheDocument();
    // Back on the first one, whose data is still there, the answer about the other comes.
    await userEvent.click(screen.getByRole('link', { name: 'To a' }));
    await act(async () => { answers[1](); });
    expect(screen.getByRole('heading', { name: 'Device a' })).toBeInTheDocument();
  });

  it('keeps API paths on the root pinned at startup after the route changes', () => {
    setBaseHref('./');
    window.history.replaceState({}, '', '/netplane/');
    expect(pinAppRoot()).toBe('/netplane');
    window.history.pushState({}, '', '/netplane/devices/sw-core-rack');
    expect(apiUrl('/state')).toBe('/netplane/api/v1/state');
  });

  it('supports embedded Andaru route and API prefixes with CSRF and 401 callback', async () => {
    setRoutePrefix('/network');
    const onUnauthorized = vi.fn();
    configureNetplaneApi({ apiPrefix: 'api/v1/fleet', csrfToken: 'tok-csrf', onUnauthorized });
    try {
      expect(netplanePath('/topology')).toBe('/network/topology');
      expect(devicePath('sw/1', 'ge-0/1')).toBe('/network/devices/sw%2F1?port=ge-0%2F1');
      expect(deviceIdFromPath('/network/devices/sw%2F1')).toBe('sw/1');
      expect(vlanFlowPath({ vlanId: 20 })).toBe('/network/vlans/flow?vlan=20');
      expect(apiUrl('/topology')).toBe('/api/v1/fleet/topology');

      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      );
      await api.pollTarget('sw-1');
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/fleet/targets/sw-1/poll',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({ 'X-Andaru-CSRF': 'tok-csrf' }),
        }),
      );

      const promptSpy = vi.spyOn(window, 'prompt').mockReturnValue('should-not-be-called');
      fetchSpy.mockResolvedValueOnce(new Response('unauthorized', { status: 401 }));
      await expect(api.getState()).rejects.toThrow('HTTP 401');
      expect(onUnauthorized).toHaveBeenCalledTimes(1);
      expect(promptSpy).not.toHaveBeenCalled();
      expect(fetchSpy).toHaveBeenLastCalledWith('/api/v1/fleet/state', expect.objectContaining({ headers: expect.objectContaining({ 'X-Andaru-CSRF': 'tok-csrf' }) }));

      // Another tab signed in anew. Any other refusal leaves the session open.
      fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ error: { code: 'CSRF_FAILED', message: 'Reload the page.' } }), { status: 403 }));
      await expect(api.getState()).rejects.toThrow();
      expect(onUnauthorized).toHaveBeenCalledTimes(2);
      fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ error: { code: 'FORBIDDEN', message: 'Not allowed.' } }), { status: 403 }));
      await expect(api.getState()).rejects.toThrow('Not allowed.');
      expect(onUnauthorized).toHaveBeenCalledTimes(2);

      // A 401 arriving after configureNetplaneApi(null) must still use the request's snapshot config, never prompt.
      let resolveDelayed!: (r: Response) => void;
      fetchSpy.mockImplementationOnce(() => new Promise<Response>((r) => { resolveDelayed = r; }));
      const pending = api.getState();
      configureNetplaneApi(null);
      resolveDelayed(new Response('unauthorized', { status: 401 }));
      await expect(pending).rejects.toThrow('HTTP 401');
      expect(onUnauthorized).toHaveBeenCalledTimes(3);
      expect(promptSpy).not.toHaveBeenCalled();

      // Structured JSON error responses surface their message field instead of raw JSON.
      fetchSpy.mockResolvedValueOnce(
        new Response(JSON.stringify({ error: { code: 'STORE_UNAVAILABLE', message: 'The settings could not be read.' } }), { status: 503 }),
      );
      await expect(api.getState()).rejects.toThrow('The settings could not be read.');
    } finally {
      configureNetplaneApi(null);
      setRoutePrefix('');
    }
  });
});
