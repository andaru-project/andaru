import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { actionFailure, ApiClient, changeLost } from './api';
import { fetchQueue, fetchRoutes, jsonResponse } from './test/fetch';

const session = {
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities: ['users.read', 'users.manage'],
  csrfToken: 'csrf-secret',
  expiresAt: '2026-11-16T12:00:00Z',
  idleTimeoutSeconds: 1800,
};

describe('ApiClient', () => {
  it('shows keyed engine messages from the catalog, keeping the English of unkeyed ones', async () => {
    fetchQueue(jsonResponse(409, { error: {
      code: 'OPENVPN_NOT_RUNNING', message: 'engine English', key: 'openvpn.notRunning',
      details: [{ path: '/a', message: 'detail English', key: 'openvpn.remoteHostInvalid' }, { path: '/b', message: 'unkeyed detail' }],
    } }));
    const error = await new ApiClient('csrf').openvpnStatus().catch((e: unknown) => e);
    expect(error).toMatchObject({
      code: 'OPENVPN_NOT_RUNNING',
      message: 'The instance is not running; apply it first.',
      details: [{ message: 'Expected the hostname or address clients reach the server at.' }, { message: 'unkeyed detail' }],
    });
    fetchQueue(jsonResponse(422, { error: {
      code: 'X', message: 'newer engine English', key: 'no.such.key', details: [], findings: [{ severity: 'error', code: 'Y', path: '/c', message: 'f', key: 'openvpn.notRunning' }],
    } }));
    expect(await new ApiClient('csrf').openvpnStatus().catch((e: unknown) => e)).toMatchObject({
      message: 'newer engine English', findings: [{ message: 'The instance is not running; apply it first.' }],
    });
  });

  it('shows keyed restore hardware findings from the catalog', async () => {
    fetchQueue(jsonResponse(200, { hardwareFindings: [
      { code: 'X', path: '/a', message: 'finding English', key: 'openvpn.notRunning' }, { code: 'Y', path: '/b', message: 'unkeyed finding' },
    ] }));
    const preview = await new ApiClient('csrf').previewRestore(new Blob(), { stores: [] });
    expect(preview.hardwareFindings.map((f) => f.message)).toEqual(['The instance is not running; apply it first.', 'unkeyed finding']);
  });

  it('uses same-origin cookies and the CSRF token of the session it read, for reads too', async () => {
    const fetchMock = fetchQueue(
      jsonResponse(200, session),
      jsonResponse(200, { operationId: 'op', result: 'success', target: 'id', metadata: {} }),
      jsonResponse(403, { error: { code: 'CSRF_FAILED', message: 'Reload the page.', details: [] } }),
    );
    const api = new ApiClient();

    await api.currentSession();
    await api.updateUser('id', { displayName: 'New', expectedRevision: 3 });

    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ credentials: 'same-origin' });
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).has('X-Andaru-CSRF')).toBe(false);
    expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf-secret');
    expect(fetchMock.mock.calls[1]?.[1]).toMatchObject({ credentials: 'same-origin', method: 'PATCH' });
    // The browser holds another session by now: this one is over.
    await expect(api.config()).rejects.toMatchObject({ status: 401, code: 'CSRF_FAILED' });
    expect(new Headers(fetchMock.mock.calls[2]?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf-secret');
  });

  it('does not expose response internals and classifies a lost session', async () => {
    fetchQueue(jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in again.', details: [] } }));
    const api = new ApiClient();

    await expect(api.currentSession()).rejects.toEqual(
      expect.objectContaining({ status: 401, code: 'SESSION_EXPIRED', message: 'Sign in again.' }),
    );
  });

  it('classifies a disconnected backend without fabricating a server response', async () => {
    fetchQueue(new TypeError('network failed'));
    await expect(new ApiClient().currentSession()).rejects.toEqual(
      expect.objectContaining({ status: 0, code: 'DISCONNECTED' }),
    );
  });
});

it('reads an unset singleton, a null value at version 0, as not set', async () => {
  const api = new ApiClient();
  const reads = [
    () => api.management(), () => api.outboundNat(), () => api.dns(), () => api.upnp(),
    () => api.systemSettings(), () => api.metrics(), () => api.logSettings(),
  ];
  for (const read of reads) {
    fetchQueue(jsonResponse(200, { value: null, version: '0' }));
    expect(await read()).toBeNull();
  }
  fetchQueue(jsonResponse(200, { value: { mode: 'automatic' }, version: '3' }));
  expect(await api.outboundNat()).toEqual({ value: { mode: 'automatic' }, version: '3' });
});

it('gives a read a time limit, so a box that never answers cannot hold a page, and a write none', async () => {
  const fetchMock = fetchRoutes({ '/api/v1/status/links': { items: [] }, 'POST /api/v1/applies/1/rollback': {} });
  const api = new ApiClient('csrf');
  await api.links();
  await api.finishApply('1', 'rollback');
  expect(fetchMock.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
  expect(fetchMock.mock.calls[1][1]?.signal).toBeUndefined();
});

it('waits ten seconds for the answer to a confirmation, without ending the request', async () => {
  vi.useFakeTimers();
  const fetchMock = fetchRoutes({ 'POST /api/v1/applies/1/confirmation': () => new Promise<Response>(() => {}) });
  const connection = vi.fn();
  const failed = vi.fn();
  void new ApiClient('csrf', connection).finishApply('1', 'confirmation').catch(failed);
  await vi.advanceTimersByTimeAsync(9_999);
  expect(failed).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(failed).toHaveBeenCalledWith(expect.objectContaining({ status: 0, code: 'DISCONNECTED' }));
  // The engine gives up a request that the browser ended before it had read who sent it.
  expect(fetchMock.mock.calls[0][1]?.signal).toBeUndefined();
  expect(connection).not.toHaveBeenCalled();
  vi.useRealTimers();
});

it('reports a body that stops arriving at the time limit as a lost connection, not as an empty answer', async () => {
  vi.spyOn(AbortSignal, 'timeout').mockReturnValue(AbortSignal.abort());
  const connection = vi.fn();
  // The headers came; reading the body fails.
  fetchQueue(new Response('{"items":', { status: 200 }));
  await expect(new ApiClient('csrf', connection).links()).rejects.toMatchObject({ status: 0, code: 'DISCONNECTED' });
  expect(connection).toHaveBeenLastCalledWith(false);
  vi.restoreAllMocks();
});

it('marks a read with no input since the previous request as a poll, and never a write', async () => {
  const fetchMock = fetchRoutes({ '/api/v1/status/links': { items: [] }, 'POST /api/v1/applies/1/rollback': {} });
  const api = new ApiClient('csrf');
  const background = (call: number) => new Headers(fetchMock.mock.calls[call]?.[1]?.headers).get('X-Andaru-Background');
  document.dispatchEvent(new KeyboardEvent('keydown'));
  await api.links();
  expect(background(0)).toBeNull();
  await api.links();
  expect(background(1)).toBe('1');
  await api.finishApply('1', 'rollback');
  expect(background(2)).toBeNull();
  document.dispatchEvent(new KeyboardEvent('keydown'));
  await api.finishApply('1', 'rollback');
  await api.links();
  expect(background(4)).toBe('1'); // the write carried that input
  for (const event of [new MouseEvent('pointerdown'), new WheelEvent('wheel')]) {
    document.dispatchEvent(event);
    await api.links();
    expect(background(fetchMock.mock.calls.length - 1)).toBeNull();
    await api.links();
    expect(background(fetchMock.mock.calls.length - 1)).toBe('1');
  }
});

it('keeps input for the next read when a request fails to connect', async () => {
  const fetchMock = fetchQueue(new TypeError('network failed'), jsonResponse(200, { items: [] }));
  const api = new ApiClient();
  document.dispatchEvent(new KeyboardEvent('keydown'));
  await expect(api.links()).rejects.toEqual(expect.objectContaining({ code: 'DISCONNECTED' }));
  await api.links();
  expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('X-Andaru-Background')).toBeNull();
});

it('omits Content-Type for FormData restore uploads and sends X-Andaru-CSRF', async () => {
  const fetchMock = fetchQueue(jsonResponse(200, { state: 'inspection', manifest: { backupId: 'abc', scopes: [] } }));
  const api = new ApiClient('csrf-tok');
  await api.inspectBackup(new Blob(['zip']), 'pass');

  const init = fetchMock.mock.calls[0]?.[1];
  const headers = new Headers(init?.headers);
  expect(headers.get('X-Andaru-CSRF')).toBe('csrf-tok');
  expect(headers.has('Content-Type')).toBe(false);
  expect(init?.body).toBeInstanceOf(FormData);
});

it('handles createBackup binary streaming, a 401 that keeps the CSRF token, and mid-stream blob disconnect', async () => {
  const connection = vi.fn();
  const brokenResponse = new Response('partial', { status: 200, headers: { 'Content-Type': 'application/zip' } });
  vi.spyOn(brokenResponse, 'blob').mockRejectedValue(new TypeError('stream aborted'));

  const fetchMock = fetchQueue(
    brokenResponse,
    jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in again.' } }),
    jsonResponse(200, { items: [] }),
  );
  const api = new ApiClient('csrf-tok', connection);

  await expect(api.createBackup({ includeSecrets: false })).rejects.toMatchObject({ status: 0, code: 'DISCONNECTED' });
  expect(connection).toHaveBeenLastCalledWith(false);
  expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf-tok');

  await expect(api.createBackup({ includeSecrets: false })).rejects.toMatchObject({ status: 401, code: 'SESSION_EXPIRED' });
  // The client cannot tell whether a 401 ends the session: a wrong password in a password change is one too.
  await api.finishApply('1', 'rollback').catch(() => {});
  expect(new Headers(fetchMock.mock.calls[2]?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf-tok');
  vi.restoreAllMocks();
});

describe('add-on texts', () => {
  it('resolves the manifest and description keys, never the saved settings', async () => {
    const i18n = { en: { desc: 'A proxy.', title: 'Sites' } };
    fetchRoutes({
      '/api/v1/addons/haproxy': {
        slug: 'haproxy', description: { i18n: 'desc' }, i18n,
        saved: { settings: { label: { i18n: 'title' } } },
        manifest: { description: { i18n: 'desc' }, pages: [{ title: { i18n: 'title' } }], i18n },
        deprecations: [{ path: '/old', note: { i18n: 'title' }, replacement: { i18n: 'desc' } }],
        webui: { title: { i18n: 'title' } },
        update: { version: '2', manifest: { description: { i18n: 'desc' }, i18n: { en: { desc: 'A newer proxy.' } } } },
      },
      '/api/v1/addons': {
        items: [{
          slug: 'haproxy', description: { i18n: 'desc' }, i18n, saved: { settings: { label: { i18n: 'title' } } },
          metrics: [{ name: '/', title: { i18n: 'title' } }, { name: 'x', title: 'X' }],
        }],
      },
    });
    const api = new ApiClient('');
    const detail = await api.addon('haproxy');
    expect(detail.description).toBe('A proxy.');
    expect(detail.manifest.pages?.[0].title).toBe('Sites');
    expect(detail.saved?.settings).toEqual({ label: { i18n: 'title' } });
    expect(detail.deprecations?.[0].note).toBe('Sites');
    expect(detail.deprecations?.[0].replacement).toBe('A proxy.');
    expect(detail.webui?.title).toBe('Sites');
    expect(detail.update?.manifest?.description).toBe('A newer proxy.');
    const list = await api.addons();
    expect(list.items[0].description).toBe('A proxy.');
    expect(list.items[0].saved?.settings).toEqual({ label: { i18n: 'title' } });
    expect(list.items[0].metrics).toEqual([{ name: '/', title: 'Sites' }, { name: 'x', title: 'X' }]);
  });
});

it('reads an unbound segment as one on no link with no addresses, which the screens can read', async () => {
  const bound = { id: 'seg_a', name: 'lan', link: 'lnk_a', zone: 'zon_a', addressing: { ipv4: { mode: 'static', addresses: ['192.0.2.1/24'] }, ipv6: { mode: 'none' } } };
  const unbound = { id: 'seg_b', name: 'guest', zone: 'zon_a' };
  const read = { ...unbound, link: '', addressing: { ipv4: { mode: 'none' }, ipv6: { mode: 'none' } } };
  fetchRoutes({
    '/api/v1/config': { state: 'saved', savedVersion: '7', value: { links: [], zones: [], segments: [bound, unbound] } },
    '/api/v1/config/segments': { state: 'saved', savedVersion: '7', items: [{ value: bound, version: '1' }, { value: unbound, version: '2' }] },
  });
  const api = new ApiClient('csrf');
  expect((await api.config()).value.segments).toEqual([bound, read]);
  expect((await api.segments()).items).toEqual([{ value: bound, version: '1' }, { value: read, version: '2' }]);
});

// The engine refuses a page larger than its maximum, so a list that asks for more never loads.
it.each<[string, (api: ApiClient) => Promise<unknown>]>([
  ['/api/v1/users', (api) => api.listUsers()],
  ['/api/v1/roles', (api) => api.liveRoles()],
  ['/api/v1/capabilities', (api) => api.capabilities()],
  ['/api/v1/tokens', (api) => api.listTokens('account')],
  ['/api/v1/audit/events', (api) => api.listAudit()],
])('asks %s for no more than a page holds', async (path, list) => {
  const contract = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../internal/engine/openapi.json'), 'utf8')) as { paths: Record<string, { get: { parameters: { name: string; schema: { maximum: number } }[] } }> };
  const maximum = contract.paths[path]?.get.parameters.find((parameter) => parameter.name === 'limit')?.schema.maximum;
  const fetchMock = fetchQueue(jsonResponse(200, { items: [] }));
  await list(new ApiClient('csrf'));
  const asked = new URL(String(fetchMock.mock.calls[0]?.[0]), 'http://localhost');
  expect(asked.pathname).toBe(path);
  expect(Number(asked.searchParams.get('limit'))).toBeLessThanOrEqual(maximum ?? 0);
});

it('asks to try again, not to check first, when Confirm or Roll back got no answer', async () => {
  vi.useFakeTimers();
  try {
    const tryAgain = 'Cannot reach the Andaru service. Check the connection and try again.';
    const gaveUp = () => new Response('<html>Gateway timeout</html>', { status: 504 });
    const engineSilent = () => Response.json({ error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }, { status: 502 });
    for (const answer of [gaveUp, engineSilent]) for (const action of ['confirmation', 'rollback'] as const) {
      vi.stubGlobal('fetch', vi.fn(async () => answer()));
      expect(actionFailure(await new ApiClient('csrf').finishApply('2', action).catch((e: unknown) => e))).toBe(tryAgain);
    }
    // The rollback of a system update is another matter.
    expect(changeLost(await new ApiClient('csrf').rollbackUpdate().catch((e: unknown) => e))).toBe(true);
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
    const limit = new ApiClient('csrf').finishApply('2', 'confirmation').catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(actionFailure(await limit)).toBe(tryAgain);
  } finally {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});
