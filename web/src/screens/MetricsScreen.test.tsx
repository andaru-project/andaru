import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { checkMetrics, metricsDraftOf, metricsErrors, metricsPayload, metricsUrls } from '../metricsEdit';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { MetricsService, Segment, Snapshot, VirtualAddress } from '../types';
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

function renderMetrics(caps = allCaps, onSaved = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(
    <MemoryRouter>
      <MetricsScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} />
    </MemoryRouter>,
  );
}

describe('metricsEdit', () => {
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
    vi.restoreAllMocks();
  });

  it('checks listen places, the port, and each method before saving', () => {
    const fresh = metricsDraftOf(null);
    expect(fresh.port).toBe('9100');
    expect([...checkMetrics(fresh).keys()].sort()).toEqual(['segments', 'token']);
    expect(checkMetrics({ ...fresh, enabled: false, token: 'x' }).size).toBe(0);
    const ok = { ...fresh, segments: ['seg_lan'], token: 'x' };
    expect(checkMetrics(ok).size).toBe(0);
    for (const port of ['0', '65536', 'x', '']) expect(checkMetrics({ ...ok, port }).has('port')).toBe(true);
    expect(checkMetrics({ ...ok, port: '9199' }).get('port')).toMatch(/9199/);
    expect([...checkMetrics({ ...ok, method: 'basic', username: 'a:b' }).keys()].sort()).toEqual(['password', 'username']);
    // A stored secret satisfies its method; another method's does not.
    expect(checkMetrics({ ...ok, token: '' }, stored).size).toBe(0);
    expect(checkMetrics({ ...ok, method: 'basic', username: 'prom' }, stored).has('password')).toBe(true);
  });

  it('builds scrape URLs from static addresses and virtual addresses', () => {
    expect(metricsUrls(stored, snapshot.value.segments, vips)).toEqual([
      'http://192.168.10.1:9100/metrics', 'http://[fd00::1]:9100/metrics', 'http://192.168.10.5:9100/metrics',
    ]);
    expect(metricsUrls({ ...stored, certificate: 'crt_1', port: 9443 }, snapshot.value.segments, vips)[0]).toBe('https://192.168.10.1:9443/metrics');
    expect(metricsUrls({ ...stored, nodeExporter: false }, snapshot.value.segments, vips)).toEqual([]);
    expect(metricsUrls({ ...stored, enabled: false }, snapshot.value.segments, vips)).toEqual([]);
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

  it('reads an odd view without crashing', () => {
    const odd = { enabled: true, port: 0 } as unknown as MetricsService;
    expect(metricsDraftOf(odd)).toMatchObject({ segments: [], virtualAddresses: [], method: 'none', port: '' });
    expect(metricsUrls(odd, [], [])).toEqual([]);
  });
});

describe('MetricsScreen', () => {
  afterEach(() => vi.restoreAllMocks());

  it('sets the listener up with a generated token and saves it with If-Match metrics.0', async () => {
    let putBody: unknown;
    let putHeaders: HeadersInit | undefined;
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not set.', details: [] } }),
      'PUT /api/v1/config/metrics': (init) => {
        putHeaders = init?.headers;
        putBody = JSON.parse(String(init?.body));
        return jsonResponse(200, { state: 'saved', savedVersion: '9', version: '1', value: stored });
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
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Choose at least one segment or virtual address to listen on.')).toBeInTheDocument();
    expect(screen.getByText('Enter a token or generate one.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'lan (lan)' }));
    // A proxy ARP address cannot listen: it is not offered.
    expect(screen.queryByText('proxied')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'monitor' }));
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    expect(screen.getByLabelText('Token')).toHaveValue('ab'.repeat(32));
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(new Headers(putHeaders).get('If-Match')).toBe('"metrics.0"');
    expect(putBody).toEqual({
      enabled: true, nodeExporter: true, segments: ['seg_lan'], virtualAddresses: ['vip_mon'], port: 9100,
      auth: { method: 'bearer', token: { secret: 'metrics_token_abababababab', set: 'ab'.repeat(32), expectedVersion: '0' } },
    });
  });

  it('shows a stored token as set, keeps it, lists scrape URLs, and maps refused fields', async () => {
    let putBody: { auth?: unknown } = {};
    fetchRoutes({
      '/api/v1/config': snapshot,
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
      'PUT /api/v1/config/metrics': (init) => {
        putBody = JSON.parse(String(init?.body));
        return jsonResponse(422, {
          error: { code: 'VALIDATION_FAILED', message: 'Validation failed.', details: [{ path: '/metrics/port', message: 'Port 9100 is taken by SSH.' }] },
        });
      },
    });
    renderMetrics();

    expect(await screen.findByText('Token set')).toBeInTheDocument();
    expect(screen.queryByLabelText('Token')).not.toBeInTheDocument();
    expect(screen.getByText('http://192.168.10.1:9100/metrics')).toBeInTheDocument();
    expect(screen.getByText('http://[fd00::1]:9100/metrics')).toBeInTheDocument();
    expect(screen.getByText('http://192.168.10.5:9100/metrics')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy http://192.168.10.1:9100/metrics' })).toBeInTheDocument();
    expect(screen.getByText('Also on the addresses wan take at run time.')).toBeInTheDocument();
    expect(screen.queryByText(/addons/)).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Port'), { target: { value: '9101' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Port 9100 is taken by SSH.')).toBeInTheDocument();
    expect(putBody.auth).toEqual({ method: 'bearer', token: {} });

    fireEvent.click(screen.getByRole('button', { name: 'Replace' }));
    expect(screen.getByLabelText('Token')).toHaveValue('');
  });

  it('asks for basic credentials and warns under None', async () => {
    fetchRoutes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, management: undefined } },
      '/api/v1/config/metrics': { state: 'saved', savedVersion: '8', version: '3', value: stored },
    });
    renderMetrics();

    expect(await screen.findByText('A management segment is required')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('radio', { name: 'Basic' }));
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'a:b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/without spaces or colons/)).toBeInTheDocument();
    expect(screen.getByText('Enter a password.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('radio', { name: 'None' }));
    expect(screen.getByText('Anyone who can reach the port reads every metric.')).toBeInTheDocument();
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
    expect(screen.getByText('Anyone who can reach the port reads every metric.')).toBeInTheDocument();
  });
});
