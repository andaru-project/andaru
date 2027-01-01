import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { act, render, screen, within } from '../test/render';
import { fakePolls } from '../test/timers';
import type { AddonDetailResponse } from '../types';
import { AddonDetailScreen } from './AddonDetailScreen';

const noopSessionLost = () => {};
const sampleDigest = 'ghcr.io/example/sample@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function makeDetail(overrides: Partial<AddonDetailResponse> = {}): AddonDetailResponse {
  return {
    id: 'org.andaru.sample',
    manifestDigest: 'a'.repeat(64),
    slug: 'sample',
    name: 'Sample Add-on',
    description: 'Provides **mesh** routing.',
    version: '1.0.0',
    application: { name: 'SampleApp', version: '2.0.0' },
    catalogImage: sampleDigest,
    catalogImageTag: 'v2.0.0',
    installed: true,
    hasWebUI: true,
    hasChangelog: false,
    hasIcon: false,
    unreviewedBusCount: 1,
    staged: { present: true, staging: false, digest: sampleDigest },
    runtime: { applied: true, activeState: 'active', subState: 'running', health: 'healthy', appliedImage: sampleDigest, updateAvailable: false },
    safeMode: { active: false, reasons: [] },
    saved: {
      id: 'org.andaru.sample',
      enabled: true,
      settings: {
        uiHost: 'sample.lan',
        port: 8443,
        advertiseExit: false,
        mode: ['fast'],
        tags: ['edge'],
        routes: ['10.10.0.0/24'],
        lanZone: 'zone-lan',
        authKey: { secret: 'authKey', isSet: true, version: '2' },
      },
      interfaces: [{ name: 'sample0', zone: 'zone-vpn' }],
      busGrants: { publish: { 'notification/addon.sample': 'granted' } },
    },
    webui: {
      title: 'Sample Admin',
      path: '/app',
      hostname: 'sample.lan',
      url: 'https://sample.lan:8443/app',
      originConflict: false,
    },
    manifest: {
      manifestVersion: 1,
      id: 'org.andaru.sample',
      slug: 'sample',
      name: 'Sample Add-on',
      version: '1.0.0',
      application: { name: 'SampleApp', version: '2.0.0' },
      properties: [
        { name: 'uiHost', type: 'string', format: 'hostname', title: 'WebUI Hostname', description: 'Use a **separate** host. <script>bad()</script>' },
        { name: 'port', type: 'integer', minimum: 1024, maximum: 65535, title: 'Listen Port' },
        { name: 'advertiseExit', type: 'boolean', title: 'Advertise Exit Node' },
        {
          name: 'mode',
          type: 'enum',
          maxItems: 1,
          title: 'Routing Mode',
          options: [
            { value: 'fast', title: 'Fast path', description: 'Direct `kernel` forwarding.' },
            { value: 'safe', title: 'Safe path' },
          ],
        },
        {
          name: 'tags',
          type: 'enum',
          maxItems: 3,
          title: 'Tags',
          options: [
            { value: 'edge', title: 'Edge' },
            { value: 'core', title: 'Core' },
          ],
        },
        { name: 'routes', type: 'string-list', itemFormat: 'cidr', title: 'Advertised Routes' },
        { name: 'lanZone', type: 'zone-reference', title: 'Primary Zone' },
        { name: 'authKey', type: 'secret-reference', title: 'Auth Key', description: 'Write-only key from [docs](https://example.com).' },
      ],
      interfaces: [{ name: 'sample0', title: 'Sample Tunnel', zoneRequired: true }],
      bus: {
        publish: [{ topic: 'notification/addon.sample', title: 'Alerts', description: 'Publishes add-on notifications.' }],
        subscribe: [{ topic: 'system/status', title: 'System Status' }],
      },
      logs: [{ name: 'runtime', title: 'Runtime journal', permission: 'logs', source: { type: 'runtime' } }],
    },
    ...overrides,
  };
}

it('renders all declarative property types, aria-describedby markdown, write-only secrets, logs, and saves with If-Match', async () => {
  const detail = makeDetail();
  const onSaved = vi.fn();
  const savedPayloads: Array<{ ifMatch: string | null; body: unknown }> = [];

  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': {
      items: [
        { value: { id: 'zone-lan', name: 'LAN', inputDefault: 'drop', forwardDefault: 'drop' }, version: '1' },
        { value: { id: 'zone-vpn', name: 'VPN', inputDefault: 'drop', forwardDefault: 'drop' }, version: '1' },
      ],
    },
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': {
      name: 'runtime',
      format: 'text',
      lines: ['started sample', 'ready'],
      truncated: false,
    },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      savedPayloads.push({
        ifMatch: new Headers(init?.headers).get('If-Match'),
        body: JSON.parse(String(init?.body ?? '{}')),
      });
      return new Response(JSON.stringify({ value: detail.saved, version: '5' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  const { container } = render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={onSaved}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  // Declarative properties + sanitized markdown + aria-describedby.
  const hostInput = await screen.findByLabelText('WebUI Hostname');
  expect(hostInput).toHaveValue('sample.lan');
  expect(screen.getByText('Installed version: SampleApp 2.0.0 (manifest 1.0.0)')).toBeInTheDocument();
  // The image is a technical detail, collapsed until asked for.
  const technical = screen.getByRole('button', { name: 'Technical details' });
  // React renders what a folded Collapse keeps mounted (a hidden Activity) after the rest, so it is waited for.
  expect(await screen.findByText(/Catalog image: /)).not.toBeVisible();
  expect(technical).toHaveAttribute('aria-expanded', 'false');
  await userEvent.click(technical);
  expect(technical).toHaveAttribute('aria-expanded', 'true');
  expect(screen.getByText(/Catalog image: /)).toBeInTheDocument();
  expect(hostInput).toHaveAttribute('aria-describedby', 'addon-prop-desc-uiHost');
  expect(container.querySelector('script')).toBeNull();
  expect(screen.getByText(/<script>bad\(\)<\/script>/)).toBeInTheDocument();

  // Enum option description is shown for the selected option.
  expect(screen.getByText('kernel').tagName).toBe('CODE');

  // Write-only secret never exposes stored value.
  const secretInput = screen.getByLabelText('Auth Key');
  expect(secretInput).toHaveValue('');
  expect(screen.getByText(/Stored securely \(authKey\)/)).toBeInTheDocument();

  // Separate external WebUI link opens in new tab with noopener noreferrer.
  const webuiLink = screen.getByRole('link', { name: /Open Sample Admin/ });
  expect(webuiLink).toHaveAttribute('href', 'https://sample.lan:8443/app');
  expect(webuiLink).toHaveAttribute('target', '_blank');
  expect(webuiLink).toHaveAttribute('rel', 'noopener noreferrer');

  // Logs rendered cleanly.
  expect(await screen.findByText(/started sample/)).toBeInTheDocument();

  // Type a new secret value and save.
  await userEvent.type(secretInput, 'tskey-new-secret');
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText(/Saved add-on configuration/)).toBeInTheDocument();

  expect(onSaved).toHaveBeenCalledTimes(1);
  expect(savedPayloads).toHaveLength(1);
  expect(savedPayloads[0].ifMatch).toBe('"org.andaru.sample.4"');
  expect(savedPayloads[0].body).toMatchObject({
    id: 'org.andaru.sample',
    enabled: true,
    settings: {
      uiHost: 'sample.lan',
      port: 8443,
      advertiseExit: false,
      mode: ['fast'],
      tags: ['edge'],
      routes: ['10.10.0.0/24'],
      lanZone: 'zone-lan',
      authKey: { secret: 'authKey', set: 'tskey-new-secret', expectedVersion: '2' },
    },
    interfaces: [{ name: 'sample0', zone: 'zone-vpn' }],
    busGrants: { publish: { 'notification/addon.sample': 'granted' } },
  });
});

it('suppresses WebUI link on server multi-origin conflict', async () => {
  const conflictDetail = makeDetail({
    webui: {
      title: 'Sample Admin',
      path: '/app',
      hostname: 'admin.corp',
      originConflict: true,
      conflict: { message: 'Configured WebUI hostname matches an Andaru management host and was suppressed to protect your session.', key: 'api.addons.webuiManagementHost' },
    },
  });

  fetchRoutes({
    '/api/v1/addons/sample': conflictDetail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText('Separate origin required')).toBeInTheDocument();
  // The engine's reason, from the catalog by its key, not its English.
  expect(screen.getByText(/is an Andaru management host, so its link is hidden/)).toBeInTheDocument();
  expect(screen.queryByRole('link', { name: /Open Sample Admin/ })).not.toBeInTheDocument();
});

it('suppresses WebUI link client-side when URL hostname matches window.location.hostname', async () => {
  const sameHostDetail = makeDetail({
    webui: {
      title: 'Sample Admin',
      path: '/app',
      hostname: window.location.hostname,
      url: `https://${window.location.hostname}:8443/app`,
      originConflict: false,
    },
  });

  fetchRoutes({
    '/api/v1/addons/sample': sameHostDetail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText('Separate origin required')).toBeInTheDocument();
  expect(screen.queryByRole('link', { name: /Open Sample Admin/ })).not.toBeInTheDocument();
});

it('sends expectedVersion "0" for unconfigured secrets and invokes onSessionLost on 401 save', async () => {
  const base = makeDetail();
  const saved = { ...base.saved!, settings: { ...base.saved!.settings, authKey: undefined } };
  const bodies: unknown[] = [];
  const onSessionLost = vi.fn();

  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({ saved }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      bodies.push(JSON.parse(String(init?.body ?? '{}')));
      return jsonResponse(401, { error: { code: 'UNAUTHORIZED', message: 'Session expired.' } });
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={onSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  await userEvent.type(await screen.findByLabelText('Auth Key'), 'brand-new-secret');
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));

  await vi.waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
  expect(bodies).toHaveLength(1);
  expect(bodies[0]).toMatchObject({
    id: 'org.andaru.sample',
    settings: { authKey: { secret: 'authKey', set: 'brand-new-secret', expectedVersion: '0' } },
  });
});

it('allows addons.read-only users to view detail and logs with zero /api/v1/config calls', async () => {
  const detail = makeDetail({ saved: undefined });
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': {
      name: 'runtime',
      format: 'text',
      lines: ['log line 1'],
      truncated: false,
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText('Sample Add-on')).toBeInTheDocument();
  expect(await screen.findByText('log line 1')).toBeInTheDocument();
  expect(screen.queryByText('Configuration')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Restart' })).not.toBeInTheDocument();

  const calledUrls = fetchMock.mock.calls.map(([input]) => String(input));
  expect(calledUrls.some((url) => url.startsWith('/api/v1/config'))).toBe(false);
});

it('loads managed certificates and saves certificate-reference properties as plain cert IDs', async () => {
  const user = userEvent.setup();
  let savedPayload: unknown;
  const detail = makeDetail();
  detail.manifest.properties = [
    { name: 'tlsCert', type: 'certificate-reference', required: true, title: 'TLS Certificate' },
  ];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: {}, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };

  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    '/api/v1/config/pki/certificates': {
      state: 'saved',
      savedVersion: '1',
      items: [
        {
          state: 'saved',
          savedVersion: '1',
          version: '1',
          value: {
            id: 'crt_edge',
            name: 'Edge TLS',
            subject: 'CN=edge.example.com',
            serial: '01',
            fingerprintSha256: '1234',
            notBefore: '2026-01-01T00:00:00Z',
            notAfter: '2027-01-01T00:00:00Z',
            certPem: '-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----',
            keyRef: { secret: 'crt_edge', isSet: true, version: '1' },
            keyAlgorithm: 'ecdsa-p256',
          },
        },
      ],
    },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      savedPayload = JSON.parse(String(init?.body ?? '{}'));
      return { state: 'saved', savedVersion: '2', version: '4', value: savedPayload };
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );

  const select = await screen.findByLabelText(/^TLS Certificate/, { selector: 'input' });
  await user.click(select);
  await user.click(await screen.findByRole('option', { name: /Edge TLS/ }));
  await user.click(screen.getByRole('button', { name: 'Save settings' }));

  await vi.waitFor(() => expect(savedPayload).toMatchObject({
    id: 'org.andaru.sample',
    enabled: true,
    settings: { tlsCert: 'crt_edge' },
  }));
});

it('shows the catalog icon and release notes, retrying after a failed fetch and caching a good one', async () => {
  let changelogCalls = 0;
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({ hasIcon: true, hasChangelog: true }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/addons/sample/changelog': () => {
      changelogCalls++;
      return changelogCalls === 1
        ? jsonResponse(503, { error: { code: 'ADDON_UNAVAILABLE', message: 'Release notes are temporarily unavailable.', details: [] } })
        : jsonResponse(200, { markdown: '## 2.0.0\n\nNew engine.' });
    },
  });

  const { container } = render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={<AddonDetailScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />}
        />
      </Routes>
    </MemoryRouter>,
  );

  const notes = await screen.findByRole('button', { name: 'Release notes' });
  expect(container.querySelector('img[src="/api/v1/addons/sample/icon.svg"]')).not.toBeNull();

  await userEvent.click(notes);
  let dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('Release notes are temporarily unavailable.')).toBeInTheDocument();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Close' }));

  await userEvent.click(notes);
  dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByRole('heading', { name: '2.0.0' })).toBeInTheDocument();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Close' }));

  await userEvent.click(notes);
  expect(await within(await screen.findByRole('dialog')).findByText('New engine.')).toBeInTheDocument();
  expect(changelogCalls).toBe(2);
});

it.each([
  { who: 'someone who can change the configuration', permissions: ['addons.read', 'configuration.read', 'configuration.write'], reviews: true },
  { who: 'nobody who cannot', permissions: ['addons.read', 'configuration.read'], reviews: false },
])('lands reviewing the update the add-ons list asked for, for $who', async ({ permissions, reviews }) => {
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' } };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', properties: [{ name: 'region', type: 'string', title: 'Region' }] },
  };
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
  });
  render(
    <MemoryRouter initialEntries={[{ pathname: '/system/addons/sample', state: { reviewUpdate: true } }]}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(permissions)}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  expect(await screen.findByText(/Version .* available in the catalog/)).toBeInTheDocument();
  if (!reviews) {
    expect(screen.queryByLabelText('Region')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Install update' })).not.toBeInTheDocument();
    return;
  }
  expect(await screen.findByLabelText('Region')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Review update' })).not.toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: 'Install update' }).length).toBeGreaterThan(0);
});

it('does not review a later update when the one the add-ons list asked for was gone', async () => {
  const detail = makeDetail();
  // Downloading keeps the page reading the add-on: the next read brings an update.
  detail.staged = { ...detail.staged, staging: true };
  let reads = 0;
  fetchRoutes({
    '/api/v1/addons/sample': () => jsonResponse(200, reads++ === 0 ? detail : {
      ...detail,
      runtime: { ...detail.runtime, updateAvailable: true },
      update: {
        manifestDigest: 'c'.repeat(64),
        version: '2.0.0',
        application: { name: 'SampleApp', version: '3.0.0' },
        image: sampleDigest,
        imageTag: 'v3.0.0',
        staged: { present: true, staging: false, digest: sampleDigest },
        manifest: { ...detail.manifest, version: '2.0.0' },
      },
    }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '3' },
  });
  render(
    <MemoryRouter initialEntries={[{ pathname: '/system/addons/sample', state: { reviewUpdate: true } }]}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  expect(await screen.findByRole('button', { name: 'Save settings' })).toBeInTheDocument();
  await vi.waitFor(() => {
    act(() => { document.dispatchEvent(new Event('visibilitychange')); });
    expect(screen.getByRole('button', { name: 'Review update' })).toBeInTheDocument();
  });
  expect(screen.queryByRole('button', { name: 'Install update' })).not.toBeInTheDocument();
});

it('keeps the installed version until an update is reviewed, then downloads and installs it in one action, again after failed downloads', async () => {
  const user = userEvent.setup();
  const newerDigest = 'ghcr.io/example/sample@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: newerDigest,
    imageTag: 'v3.0.0',
    staged: { present: false, staging: false, digest: newerDigest },
    manifest: {
      ...detail.manifest,
      version: '2.0.0',
      properties: [
        { name: 'uiHost', type: 'string', title: 'WebUI Hostname' },
        { name: 'region', type: 'string', title: 'Region' },
      ],
    },
  };
  const calls: string[] = [];
  // The download runs while the page reads the add-on once more: it ends at the read after. The first two fail alike.
  let readsLeft = -1;
  let failures = 2;
  fetchRoutes({
    '/api/v1/addons/sample': () => {
      if (readsLeft > 0 && --readsLeft === 0) {
        detail.update!.staged = failures-- <= 0
          ? { present: true, staging: false, digest: newerDigest }
          : { present: false, staging: false, digest: newerDigest, error: { message: 'pull failed', key: 'api.addons.stageFailed' } };
      }
      return jsonResponse(200, detail);
    },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'POST /api/v1/addons/sample/stage': () => {
      calls.push('stage');
      return jsonResponse(202, { present: false, staging: true, digest: newerDigest });
    },
    'POST /api/v1/addons/sample/stage?manifest=': () => {
      calls.push('stage update');
      detail.update!.staged = { present: false, staging: true, digest: newerDigest };
      readsLeft = 2;
      return jsonResponse(202, { present: false, staging: true, digest: newerDigest });
    },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': (init) => {
      calls.push(`save update ${JSON.stringify(JSON.parse(String(init?.body ?? '{}')).settings)}`);
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
        <Route path="/changes" element={<p>Changes page</p>} />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText(/stays on version .*manifest 1.0.0/)).toBeInTheDocument();
  expect(screen.queryByLabelText('Region')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Review update' }));
  await user.type(await screen.findByLabelText('Region'), 'eu');
  // Install update downloads the update first, then installs it once the download ends.
  expect(screen.queryByRole('button', { name: 'Download update' })).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  expect(await screen.findAllByRole('button', { name: 'Downloading update…' })).toHaveLength(2);
  // A reset would refill the form under the install that follows the download.
  expect(screen.getByRole('button', { name: 'Reset' })).toBeDisabled();
  expect(calls).toEqual(['stage update']);
  // The page reads the add-on again, as its poll does: the download failed, and Install update is back.
  const poll = () => act(() => { document.dispatchEvent(new Event('visibilitychange')); });
  await vi.waitFor(() => { poll(); expect(screen.getByText('Failed to download and verify the add-on.')).toBeInTheDocument(); });
  expect(screen.getAllByRole('button', { name: 'Install update' })[0]).toBeEnabled();
  expect(calls).toEqual(['stage update']);

  // A retry that fails with the same error gives Install update back too.
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  expect(await screen.findAllByRole('button', { name: 'Downloading update…' })).toHaveLength(2);
  await vi.waitFor(() => { poll(); expect(screen.getAllByRole('button', { name: 'Install update' })[0]).toBeEnabled(); });
  expect(calls).toEqual(['stage update', 'stage update']);

  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  expect(await screen.findAllByRole('button', { name: 'Downloading update…' })).toHaveLength(2);
  await vi.waitFor(() => { poll(); expect(calls).toEqual(['stage update', 'stage update', 'stage update', 'save update {"uiHost":"sample.lan","region":"eu"}']); });

  // Installing the update is saving it and applying it: the page moves on to Changes.
  expect(await screen.findByText('Changes page')).toBeInTheDocument();
});

function renderDetail(onSaved = () => {}, permissions = ['addons.read', 'configuration.read', 'configuration.write']) {
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(permissions)}
              onSaved={onSaved}
              onSessionLost={noopSessionLost}
            />
          }
        />
        <Route path="/changes" element={<p>Changes page</p>} />
      </Routes>
    </MemoryRouter>,
  );
}

it.each([
  ['active', { Start: false, Stop: true, Restart: true }],
  ['activating', { Start: false, Stop: true, Restart: true }],
  ['inactive', { Start: true, Stop: false, Restart: false }],
  ['failed', { Start: true, Stop: false, Restart: false }],
  ['unknown', { Start: true, Stop: true, Restart: true }],
  ['reloading', { Start: false, Stop: true, Restart: true }],
  ['deactivating', { Start: false, Stop: false, Restart: false }],
])('offers only the unit actions that make sense for a unit %s', async (activeState, enabled) => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({ runtime: { ...base.runtime, activeState } }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail(() => {}, ['addons.read', 'addons.manage', 'configuration.read', 'configuration.write']);
  for (const [name, on] of Object.entries(enabled)) {
    const button = await screen.findByRole('button', { name });
    if (on) expect(button).toBeEnabled();
    else expect(button).toBeDisabled();
  }
});

it.each([
  [['addons.read', 'addons.manage']],
  [['addons.read', 'addons.manage', 'configuration.write']],
])('lets someone who manages add-ons but cannot review an update download it (%j)', async (permissions) => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({
      update: { manifestDigest: 'd'.repeat(64), version: '1.0.1', application: base.application, image: sampleDigest, imageTag: 'v2.0.0', staged: { present: false, staging: false, digest: sampleDigest }, manifest: base.manifest },
    }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail(() => {}, permissions);
  expect(await screen.findByRole('button', { name: 'Download update' })).toBeEnabled();
  expect(screen.queryByRole('button', { name: 'Review update' })).not.toBeInTheDocument();
});

it('shows no download state for an installed add-on already downloaded', async () => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': base,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  expect(await screen.findByText('Sample Add-on')).toBeInTheDocument();
  expect(screen.queryByText(/^Downloaded$|Not downloaded/)).not.toBeInTheDocument();
});

it('says an add-on whose installed manifest no longer loads needs its update saved', async () => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({
      pinUnavailable: true,
      update: { manifestDigest: 'd'.repeat(64), version: '1.0.1', application: base.application, image: sampleDigest, imageTag: 'v2.0.0', staged: base.staged, manifest: base.manifest },
    }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  expect(await screen.findByText(/installed version of this add-on no longer loads/)).toBeInTheDocument();
  expect(screen.getByText('Installed version unavailable')).toBeInTheDocument();
  expect(screen.queryByText(/manifest 1\.0\.0/)).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Review update' }));
  expect(screen.getByText(/Install update saves these settings and opens Review and apply/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Keep version/ })).not.toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: 'Install update' })).toHaveLength(2);
});

// The page gets the catalog's entry as both the installed manifest and the update of such an add-on, so nothing
// looks new: every grant of the update is one to confirm (#1136).
it('asks to confirm every grant of an update when the installed manifest no longer loads, and says which it confirmed', async () => {
  const base = makeDetail();
  const manifest = { ...base.manifest, journalAccess: { reasons: ['Ships the logs to your server.'] } };
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': makeDetail({
      pinUnavailable: true,
      manifest,
      update: { manifestDigest: 'd'.repeat(64), version: '1.0.1', application: base.application, image: sampleDigest, imageTag: 'v2.0.0', staged: { present: true, staging: false, digest: sampleDigest }, manifest },
    }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': () => jsonResponse(200, { value: base.saved, version: '5' }),
  });
  renderDetail();
  await userEvent.click(await screen.findByRole('button', { name: 'Review update' }));
  await userEvent.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('Ships the logs to your server.')).toBeInTheDocument();
  const puts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([input]) => String(input));
  expect(puts()).toEqual([]);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install update' }));
  await vi.waitFor(() => expect(puts()).toEqual([`/api/v1/config/addons/org.andaru.sample?manifest=${'d'.repeat(64)}&grants=journalAccess`]));
});

// A restored add-on whose catalog entry asks for access that nobody confirmed here does not run (#1167): the page says
// so, and the update's dialog is where the access is confirmed.
it('says a restored add-on waits for its access to be confirmed, and confirms it with the update', async () => {
  const base = makeDetail();
  const manifest = { ...base.manifest, journalAccess: { reasons: ['Ships the logs to your server.'] } };
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': makeDetail({
      pinUnavailable: true,
      grantsUnconfirmed: ['journalAccess'],
      manifest,
      update: { manifestDigest: 'd'.repeat(64), version: '1.0.1', application: base.application, image: sampleDigest, imageTag: 'v2.0.0', staged: { present: true, staging: false, digest: sampleDigest }, manifest },
    }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': () => jsonResponse(200, { value: base.saved, version: '5' }),
  });
  renderDetail();
  expect(await screen.findByText('This add-on does not run, because nobody confirmed the access it asks for. To confirm it, review the update and install it.')).toBeInTheDocument();
  expect(screen.getByText('Access not confirmed')).toBeInTheDocument();
  expect(screen.queryByText('Installed version unavailable')).not.toBeInTheDocument();
  expect(screen.queryByText(/installed version of this add-on no longer loads/)).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Review update' }));
  await userEvent.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('Ships the logs to your server.')).toBeInTheDocument();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install update' }));
  const puts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([input]) => String(input));
  await vi.waitFor(() => expect(puts()).toEqual([`/api/v1/config/addons/org.andaru.sample?manifest=${'d'.repeat(64)}&grants=journalAccess`]));
});

const zonesFixture = {
  items: [
    { value: { id: 'zone-lan', name: 'LAN', inputDefault: 'drop', forwardDefault: 'drop' }, version: '1' },
    { value: { id: 'zone-vpn', name: 'VPN', inputDefault: 'drop', forwardDefault: 'drop' }, version: '1' },
  ],
};

it('uninstalls with the settings choice the administrator makes', async () => {
  // Uninstalled, the page reads the add-on as not installed: the notice stays.
  let installed = true;
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': () => jsonResponse(200, installed ? makeDetail() : { ...makeDetail(), installed: false, saved: undefined }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: makeDetail().saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'DELETE /api/v1/config/addons/org.andaru.sample': () => {
      installed = false;
      return new Response(null, { status: 204 });
    },
  });
  renderDetail();

  // A choice made and cancelled is not carried into the next opening.
  await userEvent.click(await screen.findByRole('button', { name: 'Uninstall' }));
  let dialog = await screen.findByRole('dialog', { name: 'Uninstall Sample Add-on' });
  await userEvent.click(within(dialog).getByRole('radio', { name: /Keep settings/ }));
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await userEvent.click(screen.getByRole('button', { name: 'Uninstall' }));
  dialog = await screen.findByRole('dialog', { name: 'Uninstall Sample Add-on' });
  expect(within(dialog).getByRole('radio', { name: /Keep settings/ })).not.toBeChecked();
  const confirm = within(dialog).getByRole('button', { name: 'Uninstall' });
  expect(confirm).toBeDisabled();
  await userEvent.click(within(dialog).getByRole('radio', { name: /Delete settings/ }));
  await userEvent.click(confirm);
  expect(await screen.findByRole('button', { name: 'Install' })).toBeInTheDocument();
  // The notice says what happens next once, with one link to where it happens.
  const notice = screen.getByText(/Uninstalled the add-on and deleted its settings/);
  expect(notice).not.toHaveTextContent('Open Review and apply');
  expect(within(notice).getByRole('link', { name: 'Review and apply' })).toHaveAttribute('href', '/changes');
  const deletes = fetchMock.mock.calls.filter(([, init]) => init?.method === 'DELETE');
  expect(deletes.map(([input]) => String(input))).toEqual(['/api/v1/config/addons/org.andaru.sample?settings=delete']);
  expect(new Headers(deletes[0][1]?.headers).get('If-Match')).toBe('"org.andaru.sample.4"');
});

it('installs an add-on again from its kept settings before showing them, disabled', async () => {
  // What the manifest no longer declares is not kept: an interface and a topic it has since dropped.
  const base = makeDetail().saved!;
  const kept = {
    ...base,
    enabled: true,
    installed: false,
    interfaces: [...base.interfaces!, { name: 'gone0', zone: 'zone-vpn' }],
    busGrants: { publish: { ...base.busGrants!.publish, 'notification/addon.gone': 'granted' as const } },
  };
  let saved: typeof kept | Omit<typeof kept, 'installed'> = kept;
  const puts: Array<{ ifMatch: string | null; body: Record<string, unknown> }> = [];
  fetchRoutes({
    '/api/v1/addons/sample': () => jsonResponse(200, makeDetail(saved === kept
      ? { installed: false, settingsKept: true, saved: kept, runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false } }
      : { saved, runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false } })),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': () => jsonResponse(200, { value: saved, version: saved === kept ? '9' : '10' }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      puts.push({ ifMatch: new Headers(init?.headers).get('If-Match'), body });
      saved = { ...kept, enabled: false, installed: undefined };
      return jsonResponse(200, { value: saved, version: '10' });
    },
  });
  renderDetail();

  // Installed first, configured after: no settings before it is installed.
  expect(await screen.findByText(/Install Sample Add-on again to configure it/)).toBeInTheDocument();
  expect(screen.queryByLabelText('WebUI Hostname')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Sample Add-on' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install' }));

  expect(await screen.findByText('Sample Add-on is installed and disabled. Configure it, then enable it and save.')).toBeInTheDocument();
  expect(screen.getByDisplayValue('sample.lan')).toBeInTheDocument();
  expect(screen.getByRole('switch', { name: /Enable add-on/ })).not.toBeChecked();
  expect(puts).toHaveLength(1);
  expect(puts[0].ifMatch).toBe('"org.andaru.sample.9"');
  expect(puts[0].body).toMatchObject({ id: 'org.andaru.sample', enabled: false, settings: { uiHost: 'sample.lan', authKey: { secret: 'authKey' } } });
  expect(puts[0].body).not.toHaveProperty('installed');
  expect(puts[0].body.interfaces).toEqual([{ name: 'sample0', zone: 'zone-vpn' }]);
  expect(puts[0].body.busGrants).toEqual({ publish: { 'notification/addon.sample': 'granted' } });
});

it('says that somebody else changed the add-on when its save is refused for that', async () => {
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail(),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: makeDetail().saved!, version: '9' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': () => jsonResponse(412, { error: { code: 'CONFLICT', message: 'Precondition failed.' } }),
  });
  renderDetail();

  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }));
  expect(await screen.findByRole('alert', { name: 'Save failed' })).toHaveTextContent('changed by someone else while it was open here');
});

it('leaves out kept settings that no longer fit, such as a deleted zone, and says so', async () => {
  const kept = { ...makeDetail().saved!, enabled: false, installed: false };
  let installed = false;
  const puts: Array<Record<string, unknown>> = [];
  fetchRoutes({
    '/api/v1/addons/sample': () => jsonResponse(200, installed
      ? makeDetail({ saved: { ...kept, installed: undefined } })
      : makeDetail({ installed: false, settingsKept: true, saved: kept })),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': () => jsonResponse(200, { value: installed ? { ...kept, installed: undefined } : kept, version: '9' }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      puts.push(body);
      if ((body.settings as Record<string, unknown>).lanZone !== undefined) {
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/settings/lanZone', message: 'unknown zone' }] } });
      }
      installed = true;
      return jsonResponse(200, { value: body, version: '10' });
    },
  });
  renderDetail();

  await userEvent.click(await screen.findByRole('button', { name: 'Install' }));
  await userEvent.click(within(await screen.findByRole('dialog', { name: 'Install Sample Add-on' })).getByRole('button', { name: 'Install' }));
  const notice = await screen.findByText(/Some kept settings no longer fit/);
  // Nothing waits to be applied: the notice has no link to Review and apply.
  expect(within(notice).queryByRole('link')).not.toBeInTheDocument();
  expect(puts).toHaveLength(2);
  expect(puts[1].settings).not.toHaveProperty('lanZone');
  expect(puts[1].settings).toMatchObject({ uiHost: 'sample.lan', routes: ['10.10.0.0/24'] });
});

it('takes the installed state from the saved entry when it changed while the page loaded', async () => {
  const kept = { ...makeDetail().saved!, enabled: false, installed: false };
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail(),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: kept, version: '12' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  expect(await screen.findByRole('button', { name: 'Install' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Save settings' })).not.toBeInTheDocument();
});

it('gives the reason for system access and asks to confirm it before installing', async () => {
  const base = makeDetail({ installed: false, saved: undefined });
  const detail = { ...base, systemAccess: true, manifest: { ...base.manifest, systemAccess: { reasons: ['Creates the sample0 interface.', 'Routes traffic through it.'] } } };
  const createBodies: unknown[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': { items: [] },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    [`POST /api/v1/config/addons?manifest=${'a'.repeat(64)}&grants=systemAccess`]: (init) => { // the entry that the dialog showed, and its grant
      createBodies.push(JSON.parse(String(init?.body ?? '{}')));
      return jsonResponse(201, { value: { id: 'org.andaru.sample', enabled: false }, version: '1' });
    },
  });
  renderDetail();

  // The reasons are a list, in a note of their own.
  const note = await screen.findByRole('note');
  expect(within(note).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['Creates the sample0 interface.', 'Routes traffic through it.']);
  expect(within(note).getByText('Privileged mode')).toBeInTheDocument();
  expect(screen.queryByLabelText('Auth Key')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Sample Add-on' });
  expect(within(dialog).getByText('Creates the sample0 interface.')).toBeInTheDocument();
  expect(within(dialog).getByText('Sends Alerts')).toBeInTheDocument();

  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(createBodies).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Install' }));
  await userEvent.click(within(await screen.findByRole('dialog', { name: 'Install Sample Add-on' })).getByRole('button', { name: 'Install' }));
  await vi.waitFor(() => expect(createBodies).toEqual([{ id: 'org.andaru.sample', enabled: false }]));
});

it('says an add-on reads every log on the box, and why, before installing it', async () => {
  const base = makeDetail({ installed: false, saved: undefined });
  // A blank or odd reason, which the engine never sends, shows nothing.
  const detail = { ...base, manifest: { ...base.manifest, journalAccess: { reasons: ['Ships the logs to your server.', '  ', 7 as unknown as string] } } };
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': { items: [] },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();

  const note = await screen.findByRole('note');
  expect(within(note).getByText('Reads every log on this firewall')).toBeInTheDocument();
  expect(within(note).getByText("This includes other add-ons' output, which Andaru does not clear of secrets.")).toBeInTheDocument();
  expect(within(note).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['Ships the logs to your server.']);
  expect(screen.queryByText('Privileged mode')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Sample Add-on' });
  expect(within(dialog).getByText('Reads every log on this firewall')).toBeInTheDocument();
  expect(within(dialog).getByText('Ships the logs to your server.')).toBeInTheDocument();
});

it('says an add-on asks pfBlockerNG about clients, and why, before installing it', async () => {
  const base = makeDetail({ installed: false, saved: undefined });
  const detail = { ...base, manifest: { ...base.manifest, pfblockerngAccess: { reasons: ['Refuse clients that pfBlockerNG blocks.'] } } };
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': { items: [] },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();

  const note = await screen.findByRole('note');
  expect(within(note).getByText('Asks pfBlockerNG about clients')).toBeInTheDocument();
  expect(within(note).getByText('pfBlockerNG answers whether an address is in a Deny group or banned by CrowdSec, and names the group and the feed. The add-on cannot read or change anything else of pfBlockerNG.')).toBeInTheDocument();
  expect(within(note).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['Refuse clients that pfBlockerNG blocks.']);
  expect(screen.queryByText('Reads every log on this firewall')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Sample Add-on' });
  expect(within(dialog).getByText('Asks pfBlockerNG about clients')).toBeInTheDocument();
  expect(within(dialog).getByText('Refuse clients that pfBlockerNG blocks.')).toBeInTheDocument();
});

it('asks to confirm an update to a version that newly asks pfBlockerNG about clients', async () => {
  const user = userEvent.setup();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', pfblockerngAccess: { reasons: ['Refuse clients that pfBlockerNG blocks.'] } },
  };
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('This version of Sample Add-on asks pfBlockerNG about clients.')).toBeInTheDocument();
  expect(within(dialog).getByText('Refuse clients that pfBlockerNG blocks.')).toBeInTheDocument();
  expect(within(dialog).queryByText('This version of Sample Add-on reads every log on this firewall.')).not.toBeInTheDocument();
  expect(calls).toEqual([]);
  await user.click(within(dialog).getByRole('button', { name: 'Install update' }));
  await vi.waitFor(() => expect(calls).toEqual(['save update']));
});

it('refuses enabling an add-on still downloading', async () => {
  const base = makeDetail();
  const saved = { ...base.saved!, enabled: false };
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': makeDetail({ saved, staged: { present: false, staging: true, digest: sampleDigest }, runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false } }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();

  expect(await screen.findByText(/Downloading Sample Add-on\. You can configure it meanwhile/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole('switch', { name: /Enable add-on/ }));
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText('Sample Add-on is still downloading. Enable it once the download finishes.')).toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
});

it('asks to confirm an update to a version that newly runs with system access', async () => {
  const user = userEvent.setup();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', systemAccess: { reasons: ['Creates the sample0 interface.'] } },
  };
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('This version of Sample Add-on is privileged.')).toBeInTheDocument();
  expect(within(dialog).getByText('Creates the sample0 interface.')).toBeInTheDocument();
  // The reasons say it; the add-ons list's badge would only repeat it.
  expect(within(dialog).queryByText('Privileged')).not.toBeInTheDocument();
  expect(calls).toEqual([]);
  await user.click(within(dialog).getByRole('button', { name: 'Install update' }));
  await vi.waitFor(() => expect(calls).toEqual(['save update']));
});

it('asks to confirm an update to a version that newly reads the journal', async () => {
  const user = userEvent.setup();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', journalAccess: { reasons: ['Ships the logs to your server.'] } },
  };
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('This version of Sample Add-on reads every log on this firewall.')).toBeInTheDocument();
  expect(within(dialog).getByText('Reads every log on this firewall')).toBeInTheDocument();
  expect(within(dialog).getByText('Ships the logs to your server.')).toBeInTheDocument();
  expect(within(dialog).queryByText('This version of Sample Add-on is privileged.')).not.toBeInTheDocument();
  expect(calls).toEqual([]);
  await user.click(within(dialog).getByRole('button', { name: 'Install update' }));
  await vi.waitFor(() => expect(calls).toEqual(['save update']));
});

it('asks to confirm an update that newly reads the journal even when it names no reasons', async () => {
  const user = userEvent.setup();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', journalAccess: { reasons: null as unknown as string[] } },
  };
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  expect(within(dialog).getByText('This version of Sample Add-on reads every log on this firewall.')).toBeInTheDocument();
  expect(within(dialog).getByText("This includes other add-ons' output, which Andaru does not clear of secrets.")).toBeInTheDocument();
  expect(within(dialog).queryByRole('note')).not.toBeInTheDocument();
  expect(within(dialog).queryByRole('listitem')).not.toBeInTheDocument();
  expect(calls).toEqual([]);
  await user.click(within(dialog).getByRole('button', { name: 'Install update' }));
  await vi.waitFor(() => expect(calls).toEqual(['save update']));
});

it('asks nothing more of an update of an add-on that already reads the journal and asks pfBlockerNG', async () => {
  const user = userEvent.setup();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' }, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  detail.manifest.journalAccess = { reasons: ['Ships the logs to your server.'] };
  detail.manifest.pfblockerngAccess = { reasons: ['Refuse clients that pfBlockerNG blocks.'] };
  detail.runtime.updateAvailable = true;
  detail.update = {
    manifestDigest: 'c'.repeat(64),
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    staged: { present: true, staging: false, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', journalAccess: { reasons: ['Ships the logs to your server.'] } },
  };
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  await vi.waitFor(() => expect(calls).toEqual(['save update']));
  expect(screen.queryByRole('dialog', { name: 'Update Sample Add-on' })).not.toBeInTheDocument();
});

it.each([
  ['a newer update arrives', true],
  ['the update goes away', false],
])('saves no update other than the one confirmed when %s', async (_what, newer) => {
  const user = userEvent.setup();
  const { polled } = fakePolls();
  const detail = makeDetail();
  detail.manifest.properties = [{ name: 'uiHost', type: 'string', title: 'WebUI Hostname' }];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: { uiHost: 'sample.lan' } };
  detail.runtime.updateAvailable = true;
  const update = (digest: string) => ({
    manifestDigest: digest,
    version: '2.0.0',
    application: { name: 'SampleApp', version: '3.0.0' },
    image: sampleDigest,
    imageTag: 'v3.0.0',
    // Staging keeps the page polling, which is how a newer catalog entry can arrive while the dialog is open.
    staged: { present: true, staging: true, digest: sampleDigest },
    manifest: { ...detail.manifest, version: '2.0.0', systemAccess: { reasons: ['Creates the sample0 interface.'] } },
  });
  let reads = 0;
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons/sample': () => jsonResponse(200, reads++ === 0 || newer ? { ...detail, update: update((reads === 1 ? 'c' : 'd').repeat(64)) } : { ...detail, runtime: { ...detail.runtime, updateAvailable: false }, update: undefined }),
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    '/api/v1/config/zones': { state: 'saved', savedVersion: '1', items: [] },
    '/api/v1/config/addons/org.andaru.sample': { state: 'saved', savedVersion: '1', version: '3', value: detail.saved },
    'PUT /api/v1/config/addons/org.andaru.sample?manifest=': () => {
      calls.push('save update');
      return jsonResponse(200, { state: 'saved', savedVersion: '2', version: '4', value: detail.saved });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/sample']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={() => {}}
              onSessionLost={noopSessionLost}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole('button', { name: 'Review update' }));
  await user.click(screen.getAllByRole('button', { name: 'Install update' })[0]);
  const dialog = await screen.findByRole('dialog', { name: 'Update Sample Add-on' });
  await polled(2_000, () => expect(reads).toBeGreaterThan(1));
  expect(await screen.findByText(/The update changed while you confirmed it/)).toBeInTheDocument();
  await vi.waitFor(() => expect(dialog).not.toBeInTheDocument());
  expect(calls).toEqual([]);
});

const portsSegments = {
  items: [
    { value: { id: 'seg-lan', name: 'LAN', link: 'lnk-lan', zone: 'zone-lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } }, version: '1' },
    { value: { id: 'seg-wan', name: 'WAN', link: 'lnk-wan', zone: 'zone-wan', addressing: { ipv4: { mode: 'static', addresses: ['203.0.113.5/24'] }, ipv6: { mode: 'static', addresses: ['2001:db8::5/64'] } } }, version: '1' },
  ],
};
const portsVirtuals = {
  items: [
    { value: { id: 'vip-1', name: 'Web VIP', kind: 'address', address: '203.0.113.9', segment: 'seg-wan' }, version: '1' },
    { value: { id: 'vip-2', name: 'Proxied', kind: 'proxyArp', address: '203.0.113.10', segment: 'seg-wan' }, version: '1' },
  ],
};

function portsDetail() {
  const base = makeDetail();
  return makeDetail({
    saved: {
      ...base.saved!,
      ports: [
        { name: 'dns', protocol: 'udp', port: 53, listen: ['seg-lan'] },
        { name: 'web', protocol: 'tcp', port: 443, listen: ['203.0.113.5'] },
      ],
    },
    manifest: { ...base.manifest, ports: { fixed: [{ name: 'dns', protocol: 'udp', port: 53 }], userDefined: true } },
  });
}

it('places the manifest ports, adds ports of the administrator, and shows refusals on their fields', async () => {
  const detail = portsDetail();
  const bodies: Array<{ ports?: unknown }> = [];
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/segments': portsSegments,
    '/api/v1/config/vpn/wireguard': { items: [{ value: { id: 'wg-1', name: 'Road warriors', ifname: 'wg0', enabled: true, listenPort: 51820, addresses: ['10.9.0.1/24'], privateKeyRef: { secret: 'k', isSet: true } }, version: '1' }] },
    '/api/v1/config/virtualAddresses': portsVirtuals,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': (init) => {
      bodies.push(JSON.parse(String(init?.body ?? '{}')));
      return bodies.length === 1
        ? jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [
            { path: '/ports/2/port', message: 'Port 8443/tcp is taken by the web interface.' },
            { path: '/ports/1/listen/0', message: 'Expected a segment, a WireGuard interface, a virtual address or an address of this firewall.' },
          ] } })
        : jsonResponse(200, { value: detail.saved, version: '5' });
    },
  });
  renderDetail();

  // The manifest's port shows its number and protocol; only where it listens is the administrator's.
  const dns = await screen.findByRole('region', { name: 'Port dns' });
  expect(within(dns).getByText('53/udp')).toBeInTheDocument();
  expect(within(dns).queryByLabelText('Name')).not.toBeInTheDocument();
  expect(within(dns).queryByRole('button', { name: /Remove/ })).not.toBeInTheDocument();
  const web = screen.getByRole('region', { name: 'Port web' });
  expect(within(web).getByLabelText('Name')).toHaveValue('web');
  expect(within(web).getAllByText('203.0.113.5 (WAN)').length).toBeGreaterThan(0);

  // A new port listens on interfaces: segments and WireGuard interfaces.
  await userEvent.click(screen.getByRole('button', { name: 'Add port' }));
  const added = screen.getByRole('region', { name: 'Port 3' });
  await userEvent.type(within(added).getByLabelText('Name'), 'admin');
  await userEvent.type(within(added).getByLabelText('Port'), '8443');
  await userEvent.click(within(added).getByLabelText(/^Listens on/, { selector: 'input:not([type=hidden])' }));
  expect(await screen.findByRole('option', { name: 'Road warriors' })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('option', { name: 'WAN' }));
  await userEvent.keyboard('{Escape}');

  // Interfaces, virtual addresses by name and the firewall's own addresses mix in one list. A virtual address answered
  // by proxy ARP has no socket of its own.
  await userEvent.click(within(web).getByLabelText(/^Listens on/, { selector: 'input:not([type=hidden])' }));
  for (const name of ['LAN', 'Web VIP (203.0.113.9)', '192.168.1.1 (LAN)', '2001:db8::5 (WAN)', '10.9.0.1 (Road warriors)']) {
    expect(await screen.findByRole('option', { name })).toBeInTheDocument();
  }
  expect(screen.queryByRole('option', { name: /203\.0\.113\.10|Proxied/ })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('option', { name: 'Web VIP (203.0.113.9)' }));
  await userEvent.keyboard('{Escape}');

  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText('Port 8443/tcp is taken by the web interface.')).toBeInTheDocument();
  expect(screen.getByText('Expected a segment, a WireGuard interface, a virtual address or an address of this firewall.')).toBeInTheDocument();
  expect(bodies[0].ports).toEqual([
    { name: 'dns', protocol: 'udp', port: 53, listen: ['seg-lan'] },
    { name: 'web', protocol: 'tcp', port: 443, listen: ['203.0.113.5', 'vip-1'] },
    { name: 'admin', protocol: 'tcp', port: 8443, listen: ['seg-wan'] },
  ]);

  // Removing a port of the administrator's drops it from the next save, and the refusals of the rows that moved.
  await userEvent.click(within(screen.getByRole('region', { name: 'Port admin' })).getByRole('button', { name: 'Remove port admin' }));
  // Row 1 did not move, so its refusal stays until the next save.
  expect(screen.getByText('Expected a segment, a WireGuard interface, a virtual address or an address of this firewall.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText(/Saved add-on configuration/)).toBeInTheDocument();
  expect(bodies[1].ports).toEqual([
    { name: 'dns', protocol: 'udp', port: 53, listen: ['seg-lan'] },
    { name: 'web', protocol: 'tcp', port: 443, listen: ['203.0.113.5', 'vip-1'] },
  ]);
}, 30_000); // heavy, not racing: two port lists and three option lists through two saves take 6 s alone

it('asks for a name and a port before saving a port of the administrator', async () => {
  const detail = portsDetail();
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/segments': portsSegments,
    '/api/v1/config/vpn/wireguard': { items: [] },
    '/api/v1/config/virtualAddresses': portsVirtuals,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  await userEvent.click(await screen.findByRole('button', { name: 'Add port' }));
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  const added = screen.getByRole('region', { name: 'Port 3' });
  expect(within(added).getByText('Enter a name.')).toBeInTheDocument();
  expect(within(added).getByText('Enter a port.')).toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
});

it('shows why the image download failed in the page language', async () => {
  const base = makeDetail({ saved: undefined });
  fetchRoutes({
    '/api/v1/addons/sample': {
      ...base,
      staged: { ...base.staged, present: false, error: { message: 'pull failed', key: 'api.addons.stageFailed' } },
    },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail(() => {}, ['addons.read']);
  expect(await screen.findByText('Failed to download and verify the add-on.')).toBeInTheDocument();
  expect(screen.queryByText('pull failed')).not.toBeInTheDocument();
});

it('shows why the update image download failed in the page language', async () => {
  const base = makeDetail({ saved: undefined });
  fetchRoutes({
    '/api/v1/addons/sample': {
      ...base,
      update: {
        manifestDigest: 'd'.repeat(64), version: '1.0.1', application: base.application, image: sampleDigest, imageTag: 'v2.0.0',
        staged: { present: false, staging: false, digest: sampleDigest, error: { message: 'pull failed', key: 'api.addons.stageFailed' } },
        manifest: base.manifest,
      },
    },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail(() => {}, ['addons.read']);
  expect(await screen.findByText('Failed to download and verify the add-on.')).toBeInTheDocument();
  expect(screen.queryByText('pull failed')).not.toBeInTheDocument();
});

it('keeps the service state with the technical details', async () => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': base,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  const toggle = await screen.findByRole('button', { name: 'Technical details' });
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByText(/^unit:/)).not.toBeInTheDocument();
  await userEvent.click(toggle);
  expect(toggle).toHaveAttribute('aria-expanded', 'true');
  expect(within(document.getElementById('addon-technical')!).getByText('Service state: active (running)')).toBeInTheDocument();
});

it('loads certificates for a certificate field of a list row', async () => {
  const detail = makeDetail();
  detail.manifest.properties = [
    { name: 'sites', type: 'object-list', title: 'Sites', key: 'name', items: [
      { name: 'name', type: 'string', title: 'Name' },
      { name: 'cert', type: 'certificate-reference', title: 'Certificate' },
    ] },
  ];
  detail.saved = { id: 'org.andaru.sample', enabled: true, settings: {}, interfaces: [{ name: 'sample0', zone: 'zone-vpn' }] };
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/config/pki/certificates': { items: [] },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  expect(await screen.findByRole('button', { name: 'Save settings' })).toBeInTheDocument();
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toContain('/api/v1/config/pki/certificates');
});

it('checks the form itself and puts the focus on a missing zone, not leaving the browser to stop the save unseen', async () => {
  const detail = makeDetail();
  detail.saved = { ...detail.saved!, interfaces: [] };
  const fetchMock = fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
  });
  renderDetail();
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }));
  // A browser would stop the save itself, without opening the tab or Advanced part the field is on.
  expect(document.getElementById('addon-config')).toHaveAttribute('novalidate');
  expect(await screen.findByText('Some fields need attention.')).toBeInTheDocument();
  expect(screen.getByText('Choose a firewall zone.')).toBeInTheDocument();
  expect(screen.getAllByLabelText(/Sample Tunnel/)[0]).toHaveFocus();
  expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
});

it('resets the form to the saved settings', async () => {
  const base = makeDetail();
  fetchRoutes({
    '/api/v1/addons/sample': base,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': { value: base.saved, version: '4' },
  });
  renderDetail();
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText('Saved add-on configuration.')).toBeInTheDocument();
  const host = await screen.findByRole('textbox', { name: /WebUI Hostname/ });
  await userEvent.clear(host);
  await userEvent.type(host, 'other.lan');
  await userEvent.click(screen.getByRole('button', { name: 'Reset' }));
  expect(screen.getByRole('textbox', { name: /WebUI Hostname/ })).toHaveValue('sample.lan');
  // The notice was about the save the reset leaves behind.
  expect(screen.queryByText('Saved add-on configuration.')).not.toBeInTheDocument();
});

it('shows a refusal that is not about a field, not a field an earlier save refused', async () => {
  const scrolled: Element[] = [];
  vi.spyOn(Element.prototype, 'scrollIntoView').mockImplementation(function (this: Element) { scrolled.push(this); });
  const base = makeDetail();
  const saved = { ...base.saved!, enabled: false };
  fetchRoutes({
    '/api/v1/addons/sample': makeDetail({ saved, staged: { present: false, staging: true, digest: sampleDigest }, runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false } }),
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/addons/org.andaru.sample': { value: saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/settings/uiHost', message: 'bad host' }] } }),
  });
  renderDetail();

  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }));
  const host = screen.getByRole('textbox', { name: /WebUI Hostname/ });
  await vi.waitFor(() => expect(host).toHaveFocus());
  // Said as the page's own checks say it, not as fields "below" the error beside Save.
  expect(screen.getByText('Some fields need attention.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('switch', { name: /Enable add-on/ }));
  scrolled.length = 0;
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }));
  const alert = (await screen.findByText('Sample Add-on is still downloading. Enable it once the download finishes.')).closest('[role="alert"]');
  expect(host).not.toHaveFocus();
  expect(scrolled).toContain(alert);
});

it('leaves the focus alone when removing a port drops its refusal while a setting is still refused', async () => {
  const detail = portsDetail();
  fetchRoutes({
    '/api/v1/addons/sample': detail,
    '/api/v1/config/zones': zonesFixture,
    '/api/v1/config/segments': portsSegments,
    '/api/v1/config/vpn/wireguard': { items: [] },
    '/api/v1/config/virtualAddresses': portsVirtuals,
    '/api/v1/config/addons/org.andaru.sample': { value: detail.saved, version: '4' },
    '/api/v1/addons/sample/logs/runtime?lines=200': { name: 'runtime', format: 'text', lines: [], truncated: false },
    'PUT /api/v1/config/addons/org.andaru.sample': jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [
      { path: '/settings/uiHost', message: 'bad host' },
      { path: '/ports/1/port', message: 'Port 443/tcp is taken.' },
    ] } }),
  });
  renderDetail();
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }));
  const host = screen.getByRole('textbox', { name: /WebUI Hostname/ });
  await vi.waitFor(() => expect(host).toHaveFocus());
  await userEvent.click(within(screen.getByRole('region', { name: 'Port web' })).getByRole('button', { name: /Remove/ }));
  expect(screen.queryByText('Port 443/tcp is taken.')).not.toBeInTheDocument();
  expect(screen.getByText('bad host')).toBeInTheDocument();
  expect(host).not.toHaveFocus();
});
