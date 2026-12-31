import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import {
  addonMetricPath, checkMetrics, metricsDraftOf, metricsErrors, metricsPayload, metricsUrls, runtimeSegments, segmentHosts, storedSecret, urlParts,
} from '../metricsEdit';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { AddonSummary, MetricsService, Segment, Snapshot, VirtualAddress } from '../types';
import { MetricsScreen } from './MetricsScreen';

const allCaps = ['configuration.read', 'configuration.write'];

const wan: Segment = { id: 'seg_wan', name: 'wan', link: 'lnk_wan', zone: 'zon_wan', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } };
const lan: Segment = {
  id: 'seg_lan', name: 'lan', link: 'lnk_lan', zone: 'zon_lan',
  addressing: { ipv4: { mode: 'static', addresses: ['192.168.10.1/24'] }, ipv6: { mode: 'static', addresses: ['fd00::1/64'] } },
};
const vips: VirtualAddress[] = [
  { id: 'vip_mon', name: 'monitor', address: '192.168.10.5/32', segment: 'seg_lan' },
  { id: 'vip_arp', name: 'proxied', kind: 'proxyArp', address: '81.2.69.8/32', segment: 'seg_wan' },
];

const snapshot: Snapshot = {
  state: 'saved',
  savedVersion: '8',
  value: {
    links: [],
    segments: [wan, lan],
    zones: [{ id: 'zon_wan', name: 'wan' }, { id: 'zon_lan', name: 'lan' }],
    management: { segment: 'seg_lan' },
    virtualAddresses: vips,
  },
};

const stored: MetricsService = {
  enabled: true, nodeExporter: true, segments: ['seg_lan', 'seg_wan'], virtualAddresses: ['vip_mon'], port: 9100,
  auth: { method: 'bearer', token: { secret: 'metrics_token_abc', isSet: true, version: '4', updatedAt: '2026-12-01T00:00:00Z' } },
};

function renderMetrics(caps = allCaps, onSaved = vi.fn(), onSessionLost = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(
    <MemoryRouter>
      <MetricsScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={onSessionLost} />
    </MemoryRouter>,
  );
}

describe('metricsEdit', () => {
  afterEach(() => vi.restoreAllMocks());

  it('round-trips a stored listener, keeping its secret as {}', () => {
    expect(metricsPayload(metricsDraftOf(stored), stored)).toEqual({
      enabled: true, nodeExporter: true, segments: ['seg_lan', 'seg_wan'], virtualAddresses: ['vip_mon'], port: 9100, auth: { method: 'bearer', token: {} },
    });
  });

  it('replaces a stored secret under its own name and version', () => {
    const draft = { ...metricsDraftOf(stored), token: ' fresh ' };
    expect(metricsPayload(draft, stored).auth).toEqual({ method: 'bearer', token: { secret: 'metrics_token_abc', set: 'fresh', expectedVersion: '4' } });
  });

  it('sends basic and none with only their own fields', () => {
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((a) => a);
    const basic = { ...metricsDraftOf(stored), method: 'basic' as const, username: ' prom ', password: 'pw', token: 'stale' };
    expect(metricsPayload(basic, stored).auth).toEqual({ method: 'basic', username: 'prom', password: { secret: 'metrics_password_000000000000', set: 'pw', expectedVersion: '0' } });
    expect(metricsPayload({ ...basic, method: 'none' }, stored).auth).toEqual({ method: 'none' });
  });

  it('checks listen places, the port, and each method before saving', () => {
    const fresh = metricsDraftOf(null);
    expect(fresh).toMatchObject({ port: '9100', method: 'basic', segments: [] });
    expect(metricsDraftOf(null, 'seg_lan').segments).toEqual(['seg_lan']);
    expect([...checkMetrics(fresh).keys()].sort()).toEqual(['password', 'segments', 'username']);
    const ok = { ...fresh, segments: ['seg_lan'], username: 'prom', password: 'pw' };
    expect(checkMetrics(ok).size).toBe(0);
    expect(checkMetrics({ ...ok, enabled: false, segments: [] }).size).toBe(0);
    for (const port of ['0', '65536', 'x', '']) expect(checkMetrics({ ...ok, port }).has('port')).toBe(true);
    // node_exporter's port matters only to a listener that runs.
    expect(checkMetrics({ ...ok, port: '9199' }).get('port')).toMatch(/9199/);
    expect(checkMetrics({ ...ok, enabled: false, port: '9199' }).size).toBe(0);
    expect([...checkMetrics({ ...ok, username: 'a:b', password: '' }).keys()].sort()).toEqual(['password', 'username']);
    expect(checkMetrics({ ...ok, method: 'bearer' }).has('token')).toBe(true);
    // A stored secret satisfies its method; another method's does not.
    expect(checkMetrics({ ...ok, method: 'bearer' }, stored).size).toBe(0);
    expect(checkMetrics({ ...ok, password: '' }, stored).has('password')).toBe(true);
  });

  it('keeps a stored basic password when its field is left blank', () => {
    const basic: MetricsService = { ...stored, auth: { method: 'basic', username: 'prom', password: { secret: 'metrics_password_abc', isSet: true, version: '2' } } };
    const draft = metricsDraftOf(basic);
    expect(storedSecret(basic, 'basic')).toBe('set');
    expect(checkMetrics(draft, basic).size).toBe(0);
    expect(metricsPayload(draft, basic).auth).toEqual({ method: 'basic', username: 'prom', password: {} });
  });

  it('asks for an unresolved secret again only while the listener is enabled', () => {
    const lost: MetricsService = { ...stored, auth: { method: 'bearer', token: { secret: 'metrics_token_abc', isSet: false, version: '4', unresolved: true } } };
    expect(storedSecret(lost, 'bearer')).toBe('unresolved');
    expect(checkMetrics(metricsDraftOf(lost), lost).get('token')).toBe('Enter a token or generate one.');
    expect(checkMetrics({ ...metricsDraftOf(lost), enabled: false }, lost).size).toBe(0);
    expect(storedSecret({ ...lost, auth: { method: 'bearer', token: { secret: 'metrics_token_abc', isSet: false, version: '4' } } }, 'bearer')).toBe('unresolved');
  });

  it('fails closed to basic on a missing or unknown method', () => {
    for (const auth of [undefined, { method: 'digest' }]) {
      const odd = { ...stored, auth } as unknown as MetricsService;
      const draft = metricsDraftOf(odd);
      expect(draft.method).toBe('basic');
      expect([...checkMetrics(draft, odd).keys()].sort()).toEqual(['password', 'username']);
    }
  });

  it('reads static addresses per family and flags the ones taken at run time', () => {
    const seg = (ipv4: Segment['addressing']['ipv4'], ipv6: Segment['addressing']['ipv6']): Segment => ({ ...lan, addressing: { ipv4, ipv6 } });
    expect(segmentHosts(lan)).toEqual({ addresses: ['192.168.10.1/24', 'fd00::1/64'], dynamic: false });
    expect(segmentHosts(seg({ mode: 'none' }, { mode: 'none' }))).toEqual({ addresses: [], dynamic: false });
    expect(segmentHosts(seg({ mode: 'static', addresses: ['10.0.0.1/24'] }, { mode: 'slaac' }))).toEqual({ addresses: ['10.0.0.1/24'], dynamic: true });
    // Addresses under a dynamic mode are leftovers, not where the listener answers.
    expect(segmentHosts(seg({ mode: 'dhcp', addresses: ['10.0.0.1/24'] }, { mode: 'dhcp6' }))).toEqual({ addresses: [], dynamic: true });
    expect(segmentHosts(seg({ mode: 'static', addresses: [] }, { mode: 'static', addresses: ['fe80::1/64', 'FEBF::1/64', 'fec0::1/64'] })).addresses).toEqual(['fec0::1/64']);
  });

  it('splits a scrape URL after its scheme and after each slash of its path, never inside its host', () => {
    expect(urlParts('https://[fd00::1]:9443/addons/demo-addon/metrics/node_cpu')).toEqual(['https://', '[fd00::1]:9443/', 'addons/', 'demo-addon/', 'metrics/', 'node_cpu']);
    expect(urlParts('http://192.168.10.1:9100/metrics')).toEqual(['http://', '192.168.10.1:9100/', 'metrics']);
    expect(urlParts('https://andaru.home.arpa:9443')).toEqual(['https://', 'andaru.home.arpa:9443']);
    expect(urlParts('/addons/metrics')).toEqual(['/', 'addons/', 'metrics']);
    expect(urlParts('')).toEqual(['']);
  });

  it('lists the fixed addresses beside a delegated prefix and counts the segment as run-time', () => {
    const delegated: Segment = { ...lan, id: 'seg_pd', addressing: { ipv4: { mode: 'none' }, ipv6: { mode: 'delegated', addresses: ['fd00::1/64'] } } };
    expect(segmentHosts(delegated)).toEqual({ addresses: ['fd00::1/64'], dynamic: true });
    const value = { ...stored, segments: ['seg_pd'], virtualAddresses: [] };
    expect(metricsUrls(value, [delegated], [])).toEqual(['http://[fd00::1]:9100/metrics']);
    expect(runtimeSegments(value, [delegated]).map((s) => s.id)).toEqual(['seg_pd']);
  });

  it('counts only listen segments as run-time', () => {
    expect(runtimeSegments({ segments: ['seg_lan'] }, [wan, lan])).toEqual([]);
  });

  it('builds scrape URLs from static addresses and virtual addresses', () => {
    expect(metricsUrls(stored, snapshot.value.segments, vips)).toEqual([
      'http://192.168.10.1:9100/metrics', 'http://[fd00::1]:9100/metrics', 'http://192.168.10.5:9100/metrics',
    ]);
    expect(metricsUrls({ ...stored, certificate: 'crt_1', port: 9443 }, snapshot.value.segments, vips)[0]).toBe('https://192.168.10.1:9443/metrics');
    expect(metricsUrls({ ...stored, nodeExporter: false }, snapshot.value.segments, vips)).toEqual([]);
    expect(metricsUrls({ ...stored, enabled: false }, snapshot.value.segments, vips)).toEqual([]);
  });

  it('skips run-time, link-local, non-single and duplicate addresses in URLs', () => {
    const dhcp: Segment = { ...wan, id: 'seg_dhcp', addressing: { ipv4: { mode: 'dhcp', addresses: ['10.9.0.2/24'] }, ipv6: { mode: 'none' } } };
    const mixed: Segment = {
      ...lan, id: 'seg_mixed', name: 'mixed',
      addressing: { ipv4: { mode: 'static', addresses: ['10.1.0.1/24', '192.168.10.1/24'] }, ipv6: { mode: 'slaac', addresses: ['fe80::1/64'] } },
    };
    const linkLocal: Segment = { ...lan, id: 'seg_ll', addressing: { ipv4: { mode: 'none' }, ipv6: { mode: 'static', addresses: ['fe80::1/64'] } } };
    const wide: VirtualAddress = { id: 'vip_net', name: 'net', address: '192.168.10.0/28', segment: 'seg_lan' };
    const all = [lan, dhcp, mixed, linkLocal];
    const value = { ...stored, segments: ['seg_lan', 'seg_dhcp', 'seg_mixed', 'seg_ll', 'seg_gone'], virtualAddresses: ['vip_mon', 'vip_net', 'vip_arp', 'vip_gone'] };
    expect(metricsUrls(value, all, [...vips, wide])).toEqual([
      'http://192.168.10.1:9100/metrics', 'http://[fd00::1]:9100/metrics', 'http://10.1.0.1:9100/metrics', 'http://192.168.10.5:9100/metrics',
    ]);
    expect(runtimeSegments(value, all).map((s) => s.id)).toEqual(['seg_dhcp', 'seg_mixed']);
  });

  it('maps engine paths onto fields', () => {
    const error = new ApiError(422, 'VALIDATION_FAILED', 'Validation failed.', [
      { path: '/metrics/port', message: 'Taken.' },
      { path: '/virtualAddresses/0', message: 'Not held.' },
      { path: '/auth/token', message: 'No secret.' },
      { path: '/auth', message: 'Wrong fields.' },
    ]);
    const fields = metricsErrors(error);
    expect(fields.get('port')).toBe('Taken.');
    expect(fields.get('virtualAddresses')).toBe('Not held.');
    expect(fields.get('token')).toBe('No secret.');
    expect(fields.get('method')).toBe('Wrong fields.');
  });

  it('builds add-on metric paths: the default metric has no name', () => {
    expect(addonMetricPath('stats', '/')).toBe('/addons/stats/metrics');
    expect(addonMetricPath('stats', 'dns')).toBe('/addons/stats/metrics/dns');
  });

  it('reads an odd view without crashing', () => {
    const odd = { enabled: true, port: 0 } as unknown as MetricsService;
    expect(metricsDraftOf(odd)).toMatchObject({ segments: [], virtualAddresses: [], method: 'basic', port: '' });
    expect(metricsUrls(odd, [], [])).toEqual([]);
  });
});

const addonCaps = [...allCaps, 'addons.read'];

const statsAddon: AddonSummary = {
  id: 'org.andaru.stats', slug: 'stats', name: 'Stats', version: '1.0.0', application: { name: 'Stats', version: '1.0.0' },
  catalogImage: '', catalogImageTag: '', installed: true, hasWebUI: false, hasChangelog: false, hasIcon: false, unreviewedBusCount: 0,
  staged: { present: true, staging: false, digest: '' },
  runtime: { applied: true, activeState: 'active', health: 'healthy', updateAvailable: false },
  // The engine sends a title as text or as a key of the add-on's catalogs, which addons() resolves.
  metrics: [{ name: '/', title: 'All' }, { name: 'dns', title: { i18n: 'metric.dns' } as unknown as string }],
  i18n: { en: { 'metric.dns': 'Queries' } },
};


describe('MetricsScreen', () => {
  afterEach(() => vi.restoreAllMocks());

  it('sets the listener up on the management segment, saves it with If-Match metrics.0, and shows it after the reload', async () => {
    let putBody: unknown;
    let putHeaders: HeadersInit | undefined;
    let current: object | null = null;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': () => (current ? jsonResponse(200, current) : unsetSingleton()),
      'PUT /api/v1/config/metrics': (init) => {
        putHeaders = init?.headers;
        putBody = JSON.parse(String(init?.body));
        current = { state: 'saved', savedVersion: '9', version: '1', value: stored };
        return jsonResponse(200, current);
      },
    });
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((a) => {
      if (a instanceof Uint8Array) a.fill(0xab);
      return a;
    });
    const onSaved = vi.fn();
    renderMetrics(allCaps, onSaved);

    fireEvent.click(await screen.findByRole('button', { name: 'Set up metrics export' }));
    expect(screen.getByLabelText('Port')).toHaveValue('9100');
    expect(screen.getByRole('checkbox', { name: 'lan (lan)' })).toBeChecked();
    expect(screen.getByRole('radio', { name: 'Basic' })).toBeChecked();
    expect(screen.getByText('Credentials travel in cleartext')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Manage virtual IPs' })).toHaveAttribute('href', '/network/virtual-ips');
    // Writing the configuration is not managing certificates: the link only shows them.
    expect(screen.getByRole('link', { name: 'View certificates' })).toHaveAttribute('href', '/system/certificates');
    expect(screen.getByRole('group', { name: 'Listen on' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'lan (lan)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Choose at least one segment or virtual address to listen on.')).toBeInTheDocument();
    expect(screen.getByText('Enter a password.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'lan (lan)' }));
    // A proxy ARP address cannot listen: it is not offered.
    expect(screen.queryByText('proxied')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'monitor (192.168.10.5/32)' }));
    fireEvent.click(screen.getByRole('radio', { name: 'Bearer token' }));
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    expect(screen.getByLabelText('Token')).toHaveValue('ab'.repeat(32));
    expect(screen.getByText("Copy it into the scraper's configuration before saving: it is not shown again.")).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy token' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(new Headers(putHeaders).get('If-Match')).toBe('"metrics.0"');
    expect(putBody).toEqual({
      enabled: true, nodeExporter: true, segments: ['seg_lan'], virtualAddresses: ['vip_mon'], port: 9100,
      auth: { method: 'bearer', token: { secret: 'metrics_token_abababababab', set: 'ab'.repeat(32), expectedVersion: '0' } },
    });
    expect(await screen.findByText('http://192.168.10.1:9100/metrics')).toBeInTheDocument();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
    expect(screen.getByLabelText('Token')).toHaveValue('');
    expect(screen.getByText('Saved. Apply the changes to use these metrics settings.')).toBeInTheDocument();
    // The next edit clears it.
    fireEvent.click(screen.getByRole('switch', { name: /Node metrics/ }));
    expect(screen.queryByText('Saved. Apply the changes to use these metrics settings.')).not.toBeInTheDocument();
  });

  it('tells how to see what is saved when the listener changed elsewhere', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '9', version: '1', value: stored },
      'PUT /api/v1/config/metrics': jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }),
    });
    renderMetrics();
    fireEvent.click(await screen.findByRole('switch', { name: /Node metrics/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    const notice = await screen.findByRole('alert', { name: 'The listener was not saved' });
    expect(notice).toHaveTextContent('This listener was changed by someone else, or by an earlier save of yours, while it was open here. Reload this page in the browser');
  });

  it('drops the saved notice when a new listener is set up after another session deleted the saved one', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      // The save succeeds, but the read after it finds the listener deleted elsewhere.
      '/api/v1/config/metrics': unsetSingleton,
      'PUT /api/v1/config/metrics': () => jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: stored }),
    });
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((a) => {
      if (a instanceof Uint8Array) a.fill(0xab);
      return a;
    });
    renderMetrics();

    fireEvent.click(await screen.findByRole('button', { name: 'Set up metrics export' }));
    fireEvent.click(screen.getByRole('radio', { name: 'Bearer token' }));
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Set up metrics export' }));
    expect(screen.getByLabelText('Port')).toBeInTheDocument();
    expect(screen.queryByText('Saved. Apply the changes to use these metrics settings.')).not.toBeInTheDocument();
  });

  it('keeps a stored token, saves with the stored version, lists scrape URLs, and maps refused fields', async () => {
    let putBody: { auth?: unknown } = {};
    let putHeaders: HeadersInit | undefined;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      'PUT /api/v1/config/metrics': (init) => {
        putHeaders = init?.headers;
        putBody = JSON.parse(String(init?.body));
        return jsonResponse(422, {
          error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/metrics/port', message: 'Port 9100 is taken by SSH.' }] },
        });
      },
    });
    renderMetrics();

    expect(await screen.findByLabelText('Token')).toHaveValue('');
    expect(screen.getByText('Leave blank to keep the stored one.')).toBeInTheDocument();
    expect(screen.getByText('http://192.168.10.1:9100/metrics')).toBeInTheDocument();
    expect(screen.getByText('http://[fd00::1]:9100/metrics')).toBeInTheDocument();
    expect(screen.getByText('http://192.168.10.5:9100/metrics')).toBeInTheDocument();
    expect(screen.queryByText(/so only paths can be listed/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy http://192.168.10.1:9100/metrics' })).toBeInTheDocument();
    expect(screen.getByText('This segment answers on the addresses it takes at run time:')).toBeInTheDocument();
    expect(screen.getByRole('listitem')).toHaveTextContent('wan');
    expect(screen.getByRole('button', { name: 'Add-on metrics' })).toHaveAttribute('aria-expanded', 'false');

    fireEvent.change(screen.getByLabelText('Port'), { target: { value: '9101' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Port 9100 is taken by SSH.')).toBeInTheDocument();
    expect(new Headers(putHeaders).get('If-Match')).toBe('"metrics.3"');
    expect(putBody.auth).toEqual({ method: 'bearer', token: {} });
  });

  it('warns when the saved listener changed or was deleted elsewhere', async () => {
    let answer: () => Response = () => jsonResponse(200, { state: 'saved', savedVersion: '8', version: '3', value: stored });
    fetchRoutes({ '/api/v1/config': snapshot, '/api/v1/config/metrics': () => answer() });
    renderMetrics();

    fireEvent.change(await screen.findByLabelText('Port'), { target: { value: '9101' } });
    answer = () => jsonResponse(200, { state: 'saved', savedVersion: '9', version: '4', value: stored });
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/Saving will be refused: click Reset to load the current settings/)).toBeInTheDocument();

    answer = unsetSingleton;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/deleted the listener .* click Cancel/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
  });

  it('warns of an unresolved secret, saves it disabled and asks for it enabled', async () => {
    const lost: MetricsService = { ...stored, auth: { method: 'bearer', token: { secret: 'metrics_token_abc', isSet: false, version: '4', unresolved: true } } };
    let putBody: unknown;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: lost },
      'PUT /api/v1/config/metrics': (init) => {
        putBody = JSON.parse(String(init?.body));
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '4', value: { ...lost, enabled: false } });
      },
    });
    renderMetrics();

    expect(await screen.findByText('Stored secret cannot be resolved')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Port'), { target: { value: '9101' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Enter a token or generate one.')).toBeInTheDocument();
    expect(putBody).toBeUndefined();

    fireEvent.click(screen.getByRole('switch', { name: 'Enable' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(putBody).toMatchObject({ enabled: false, auth: { method: 'bearer', token: {} } }));

    // Whitespace is no token; a typed one replaces the lost secret.
    fireEvent.change(screen.getByLabelText('Token'), { target: { value: '   ' } });
    expect(screen.getByText('Stored secret cannot be resolved')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Copy token' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Token'), { target: { value: 'fresh' } });
    expect(screen.queryByText('Stored secret cannot be resolved')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy token' })).toBeInTheDocument();
  });

  it('moves focus into the listen group when it is the only refused field', async () => {
    fetchRoutes({ '/api/v1/config': snapshot, '/api/v1/config/metrics': unsetSingleton });
    renderMetrics();

    fireEvent.click(await screen.findByRole('button', { name: 'Set up metrics export' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'lan (lan)' }));
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'prom' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    const group = screen.getByRole('group', { name: 'Listen on' });
    expect(await screen.findByRole('alert')).toHaveTextContent('Choose at least one segment or virtual address to listen on.');
    await waitFor(() => expect(document.activeElement).toBe(within(group).getAllByRole('checkbox')[0]));
  });

  it('shows a refused virtual address on its group and focuses it', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      'PUT /api/v1/config/metrics': () => jsonResponse(422, {
        error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/metrics/virtualAddresses/0', message: 'Not held.' }] },
      }),
    });
    renderMetrics();

    fireEvent.change(await screen.findByLabelText('Port'), { target: { value: '9101' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    const group = await screen.findByRole('group', { name: 'Virtual addresses' });
    await waitFor(() => expect(group).toHaveAccessibleDescription(/Not held\./));
    expect(screen.getByText('Not held.')).toHaveAttribute('role', 'alert');
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('checkbox', { name: 'monitor (192.168.10.5/32)' })));
  });

  it('keeps listing add-on metrics and the run-time list while node metrics are off', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: { ...stored, nodeExporter: false } },
      '/api/v1/addons': { items: [statsAddon], safeMode: {} },
    });
    renderMetrics(addonCaps);

    expect(await screen.findByText('Node metrics are off.')).toBeInTheDocument();
    expect(screen.getByText('http://192.168.10.1:9100/pfblockerng/metrics')).toBeVisible();
    expect(screen.queryByText('http://192.168.10.1:9100/metrics')).not.toBeInTheDocument();
    expect(screen.getByText('This segment answers on the addresses it takes at run time:')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Add-on metrics' }));
    await waitFor(() => expect(screen.getByText('http://192.168.10.1:9100/addons/stats/metrics')).toBeVisible());
    expect(screen.getByText('http://192.168.10.1:9100/addons/metrics')).toBeVisible();
  });

  it('lists add-on metrics in a closed section: resources, then each installed add-on\'s metrics', async () => {
    const odd = [
      { ...statsAddon, slug: '', name: 'No slug' },
      { ...statsAddon, slug: 'gone', name: 'Not installed', installed: false },
      { ...statsAddon, slug: 'bare', name: 'No metrics', metrics: [] },
      { ...statsAddon, slug: 'blank', name: 'Blank metric', metrics: [{ name: '', title: 'Nameless' }] },
    ];
    const stopped = { ...statsAddon, slug: 'dns', name: '', runtime: { ...statsAddon.runtime, activeState: 'inactive' }, metrics: [{ name: 'q', title: '' }] };
    const vector = { ...statsAddon, slug: 'vector', name: 'Vector ', metrics: [{ name: '/', title: ' vector' }] };
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: { ...stored, certificate: 'crt_1', port: 9443 } },
      '/api/v1/addons': { items: [statsAddon, stopped, vector, ...odd], safeMode: {} },
    });
    renderMetrics(addonCaps);

    const toggle = await screen.findByRole('button', { name: 'Add-on metrics' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    // React renders what a folded Collapse keeps mounted (a hidden Activity) after the rest, so it is waited for.
    expect(await screen.findByText('https://192.168.10.1:9443/addons/metrics')).not.toBeVisible();
    // Resources, Stats' two metrics, dns' one and Vector's one.
    expect(screen.getByText('5 URLs')).toBeInTheDocument();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await waitFor(() => expect(screen.getByText('https://192.168.10.1:9443/addons/metrics')).toBeVisible());
    expect(screen.getByText('Resource use of every add-on')).toBeInTheDocument();
    expect(screen.getByText('Stats')).toBeInTheDocument();
    expect(screen.getByText('Queries')).toBeInTheDocument();
    expect(screen.getByText('https://192.168.10.1:9443/addons/stats/metrics')).toBeInTheDocument();
    expect(screen.getByText('https://192.168.10.1:9443/addons/stats/metrics/dns')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy https://192.168.10.1:9443/addons/stats/metrics/dns' })).toBeInTheDocument();
    // A stopped add-on is marked; an empty name and title fall back to the slug and the metric's name.
    const dns = screen.getByText('https://192.168.10.1:9443/addons/dns/metrics/q');
    expect(screen.getByText('dns')).toBeInTheDocument();
    expect(dns.parentElement?.previousElementSibling).toHaveTextContent('q');
    expect(screen.getAllByText('Not running')).toHaveLength(1);
    // A metric titled as its add-on is named goes by the add-on's name once.
    expect(screen.getAllByText(/^vector$/i)).toHaveLength(1);
    expect(screen.getByText('https://192.168.10.1:9443/addons/vector/metrics').parentElement?.previousElementSibling).toBeNull();
    for (const name of ['No slug', 'Not installed', 'No metrics', 'Blank metric']) expect(screen.queryByText(name)).not.toBeInTheDocument();
    expect(screen.queryByText('No installed add-on declares metrics.')).not.toBeInTheDocument();
  });

  it('says so when no installed add-on declares metrics', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      '/api/v1/addons': { items: [{ ...statsAddon, metrics: undefined }], safeMode: {} },
    });
    renderMetrics(addonCaps);

    fireEvent.click(await screen.findByRole('button', { name: 'Add-on metrics' }));
    await waitFor(() => expect(screen.getByText('No installed add-on declares metrics.')).toBeVisible());
    expect(screen.getByText('http://192.168.10.1:9100/addons/metrics')).toBeInTheDocument();
  });

  it('lists add-on paths alone when no address is fixed', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: { ...stored, segments: ['seg_wan'], virtualAddresses: [] } },
      '/api/v1/addons': { items: [statsAddon], safeMode: {} },
    });
    renderMetrics(addonCaps);

    expect(await screen.findByText('No segment or virtual address has a fixed address, so only paths can be listed.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Add-on metrics' }));
    await waitFor(() => expect(screen.getByText('/addons/metrics')).toBeVisible());
    expect(screen.getByText('/addons/stats/metrics')).toBeInTheDocument();
    expect(screen.getByText('/addons/stats/metrics/dns')).toBeInTheDocument();
  });

  it('reports a lost session when the add-on list answers 401', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      '/api/v1/addons': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in.' } }),
    });
    const onSessionLost = vi.fn();
    renderMetrics(addonCaps, vi.fn(), onSessionLost);
    await waitFor(() => expect(onSessionLost).toHaveBeenCalled());
  });

  it('keeps the resources row when the add-on list fails or may not be read', async () => {
    const routes = fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      '/api/v1/addons': () => jsonResponse(500, { error: { code: 'INTERNAL', message: 'Boom.' } }),
    });
    const { unmount } = renderMetrics(addonCaps);
    fireEvent.click(await screen.findByRole('button', { name: 'Add-on metrics' }));
    await waitFor(() => expect(screen.getByText('http://192.168.10.1:9100/addons/metrics')).toBeVisible());
    // An incomplete list shows no count, and says why the add-ons are missing.
    expect(screen.queryByText(/^\d+ URLs?$/)).not.toBeInTheDocument();
    expect(screen.getByText('The add-on list could not be loaded, so each add-on\'s metrics are not listed.')).toBeInTheDocument();
    expect(screen.queryByText('No installed add-on declares metrics.')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    unmount();

    routes.mockClear();
    renderMetrics();
    fireEvent.click(await screen.findByRole('button', { name: 'Add-on metrics' }));
    await waitFor(() => expect(screen.getByText('http://192.168.10.1:9100/addons/metrics')).toBeVisible());
    expect(routes.mock.calls.map(([url]) => String(url))).not.toContain('/api/v1/addons');
    expect(screen.getByText("Listing each add-on's metrics needs permission to view add-ons.")).toBeInTheDocument();
    // Two fixed addresses here beside the first: the same paths answer on them.
    expect(screen.getByText("The same paths answer on the listener's other fixed addresses:")).toBeInTheDocument();
    // Each breaks after its scheme, as the scrape URLs do.
    expect(screen.getByText('http://[fd00::1]:9100').querySelector('wbr')).not.toBeNull();
  });

  it('lists deleted ids as missing so they can be unchecked', async () => {
    const certs = { cas: [], certificates: [{ id: 'crt_lost', name: 'old', subject: 'CN=old', serial: '1', fingerprintSha256: '', notBefore: '', notAfter: '', certPem: '', keyAlgorithm: 'ecdsa-p256', keyRef: { secret: 'k', isSet: false, version: '1', unresolved: true } }] };
    fetchRoutes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, pki: certs } },
      '/api/v1/config/metrics': {
        state: 'saved', savedVersion: '8', version: '3',
        value: { ...stored, segments: ['seg_lan', 'seg_gone'], virtualAddresses: ['vip_gone'], certificate: 'crt_lost' },
      },
    });
    renderMetrics();

    const gone = await screen.findByRole('checkbox', { name: 'seg_gone (missing)' });
    expect(gone).toBeChecked();
    fireEvent.click(gone);
    // Unticked, it stays listed so it can be ticked back.
    expect(screen.getByRole('checkbox', { name: 'seg_gone (missing)' })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'vip_gone (missing)' })).toBeChecked();
    expect(screen.getByText('Certificate private key is unresolved')).toBeInTheDocument();
    expect(screen.queryByText('Credentials travel in cleartext')).not.toBeInTheDocument();
  });

  it('asks for basic credentials and warns under None', async () => {
    fetchRoutes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, management: undefined } },
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
    });
    renderMetrics();

    expect(await screen.findByText('A management segment is required')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('radio', { name: 'Basic' }));
    expect(screen.getByLabelText('Username')).toHaveAttribute('maxlength', '64');
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'a:b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/without spaces or colons/)).toBeInTheDocument();
    expect(screen.getByText('Enter a password.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('radio', { name: 'None' }));
    expect(screen.getByText('Anyone who can reach the port reads every metric.')).toBeInTheDocument();
    expect(screen.queryByText('Credentials travel in cleartext')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument();
  });

  it('is read-only without configuration.write and survives an odd view', async () => {
    fetchRoutes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, virtualAddresses: undefined } },
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: { enabled: true, nodeExporter: true, port: 9100 } },
    });
    renderMetrics(['configuration.read']);

    expect(await screen.findByRole('switch', { name: 'Enable' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    // No method is read as Basic, never as None.
    expect(screen.getByRole('radio', { name: 'Basic' })).toBeChecked();
    expect(screen.getByText('No segment or virtual address has a fixed address, so only paths can be listed.')).toBeInTheDocument();
  });

  it('describes stored secrets to read-only users without edit instructions', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
    });
    renderMetrics(['configuration.read']);

    expect(await screen.findByText('A token is stored.')).toBeInTheDocument();
    expect(screen.queryByText('Leave blank to keep the stored one.')).not.toBeInTheDocument();
    expect(screen.queryByText(/not shown again/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View virtual IPs' })).toHaveAttribute('href', '/network/virtual-ips');
    expect(screen.getByRole('link', { name: 'View certificates' })).toHaveAttribute('href', '/system/certificates');

  });

  it('describes a stored password, and an unresolved secret, to read-only users without edit instructions', async () => {
    const basic: MetricsService = { ...stored, auth: { method: 'basic', username: 'prom', password: { secret: 'metrics_password_abc', isSet: true, version: '2' } } };
    const lost: MetricsService = { ...stored, auth: { method: 'bearer', token: { secret: 'metrics_token_abc', isSet: false, version: '4', unresolved: true } } };
    let value = basic;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version: '3', value }),
    });
    const view = renderMetrics(['configuration.read']);
    expect(await screen.findByText('A password is stored.')).toBeInTheDocument();
    expect(screen.queryByText('Leave blank to keep the stored one.')).not.toBeInTheDocument();
    view.unmount();

    value = lost;
    renderMetrics(['configuration.read']);
    expect(await screen.findByText('Stored secret cannot be resolved')).toBeInTheDocument();
    expect(screen.queryByText(/disable the listener/)).not.toBeInTheDocument();
  });

  it('moves focus to the Enable switch when it is refused', async () => {
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      'PUT /api/v1/config/metrics': () => jsonResponse(422, {
        error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/metrics/enabled', message: 'Not now.' }] },
      }),
    });
    renderMetrics();

    fireEvent.change(await screen.findByLabelText('Port'), { target: { value: '9101' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    const enable = await screen.findByRole('switch', { name: /Enable/ });
    await waitFor(() => expect(document.activeElement).toBe(enable));
    expect(enable).toHaveAttribute('aria-invalid', 'true');
  });

  it('warns of a saved virtual address that is a block', async () => {
    const block: VirtualAddress = { id: 'vip_net', name: 'net', address: '192.168.10.0/28', segment: 'seg_lan' };
    fetchRoutes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, virtualAddresses: [...vips, block] } },
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: { ...stored, virtualAddresses: ['vip_mon', 'vip_net'] } },
    });
    renderMetrics();

    expect(await screen.findByText('Block: the listener listens on single addresses only; uncheck it to enable the listener.')).toBeInTheDocument();
    expect(screen.getByText('192.168.10.0/28')).toHaveClass('metrics-url');
    // Unticked, a saved address that the picker would not offer stays listed, so it can be ticked again.
    const net = screen.getByRole('checkbox', { name: 'net (192.168.10.0/28)' });
    fireEvent.click(net);
    expect(net).not.toBeChecked();
    fireEvent.click(screen.getByRole('checkbox', { name: 'net (192.168.10.0/28)' }));
    expect(screen.getByRole('checkbox', { name: 'net (192.168.10.0/28)' })).toBeChecked();
  });
});
