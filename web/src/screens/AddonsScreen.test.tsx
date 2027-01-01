import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen, waitFor, within } from '../test/render';
import { fakePolls } from '../test/timers';
import type { EngineMessage } from '../i18n';
import type { AddonDetailResponse, AddonListResponse } from '../types';
import { AddonsScreen } from './AddonsScreen';

const noopSessionLost = () => {};

function LocationDisplay() {
  const { pathname, state } = useLocation();
  return (
    <>
      <div data-testid="location">{pathname}</div>
      <div data-testid="location-state">{JSON.stringify(state)}</div>
    </>
  );
}

const sampleDigest = 'ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const oldDigest = 'ghcr.io/example/sample@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const newDigest = 'ghcr.io/example/sample@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

const listFixture: AddonListResponse = {
  safeMode: { active: false, reasons: [] },
  items: [
    {
      id: 'org.andaru.tailscale',
      slug: 'tailscale',
      name: 'Tailscale',
      description: 'Mesh VPN built on **WireGuard**.',
      version: '1.0.0',
      application: { name: 'Tailscale', version: '1.80.0' },
      catalogImage: sampleDigest,
      catalogImageTag: 'v1.80.0',
      installed: false,
      hasWebUI: false,
      hasChangelog: false,
      hasIcon: false,
      unreviewedBusCount: 0,
      staged: { present: false, staging: false, digest: sampleDigest },
      runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false },
    },
    {
      id: 'org.andaru.sample',
      slug: 'sample',
      name: 'Sample DNS',
      description: 'DNS filter add-on.',
      version: '1.1.0',
      application: { name: 'SampleDNS', version: '2.1.0' },
      catalogImage: newDigest,
      catalogImageTag: 'v2.1.0',
      installed: true,
      hasWebUI: true,
      hasChangelog: true,
      hasIcon: true,
      unreviewedBusCount: 2,
      update: {
        manifestDigest: 'c'.repeat(64),
        version: '1.2.0',
        application: { name: 'SampleDNS', version: '2.2.0' },
        image: newDigest,
        imageTag: 'v2.2.0',
        staged: { present: false, staging: false, digest: newDigest },
      },
      staged: { present: false, staging: false, digest: newDigest },
      runtime: { applied: true, activeState: 'active', health: 'healthy', appliedImage: oldDigest, updateAvailable: true },
      saved: { id: 'org.andaru.sample', enabled: true },
    },
  ],
};

it('confirms Uninstall with optimistic locking', async () => {
  const onSaved = vi.fn();
  const deleteHeaders: Array<string | null> = [];

  const fetchMock = fetchRoutes({
    '/api/v1/addons': listFixture,
    '/api/v1/config/addons/org.andaru.sample': {
      value: { id: 'org.andaru.sample', enabled: true },
      version: '7',
    },
    'DELETE /api/v1/config/addons/org.andaru.sample': (init) => {
      deleteHeaders.push(new Headers(init?.headers).get('If-Match'));
      return new Response(null, { status: 204 });
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <Routes>
        <Route
          path="/system/addons"
          element={
            <AddonsScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])}
              onSaved={onSaved}
              onSessionLost={noopSessionLost}
            />
          }
        />
        <Route path="/system/addons/:slug" element={<LocationDisplay />} />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText('Tailscale')).toBeInTheDocument();
  expect(screen.getByText('Sample DNS')).toBeInTheDocument();
  expect(screen.getByText('Update available')).toBeInTheDocument();
  expect(screen.getByText('2 bus permissions to review')).toBeInTheDocument();
  expect(screen.queryByText(new RegExp(sampleDigest))).not.toBeInTheDocument();

  // Uninstall flow with explicit confirmation modal: the settings choice has no default.
  await userEvent.click(screen.getByRole('button', { name: 'Uninstall' }));
  const dialog = await screen.findByRole('dialog', { name: 'Uninstall Sample DNS' });
  expect(within(dialog).getByText(/Review and apply/)).toBeInTheDocument();
  const keep = within(dialog).getByRole('radio', { name: /Keep settings/ });
  const remove = within(dialog).getByRole('radio', { name: /Delete settings/ });
  expect(keep).not.toBeChecked();
  expect(remove).not.toBeChecked();
  expect(within(dialog).getByRole('button', { name: 'Uninstall' })).toBeDisabled();
  await userEvent.click(keep);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Uninstall' }));
  expect(await screen.findByText(/Uninstalled Sample DNS and kept its settings/)).toBeInTheDocument();
  expect(deleteHeaders).toEqual(['"org.andaru.sample.7"']);
  expect(fetchMock.mock.calls.map(([input, init]) => `${init?.method ?? 'GET'} ${String(input)}`))
    .toContain('DELETE /api/v1/config/addons/org.andaru.sample?settings=keep');
  expect(onSaved).toHaveBeenCalledTimes(1);
});

const [tailscaleItem] = listFixture.items;
const tailscaleDetail: AddonDetailResponse = {
  ...tailscaleItem,
  manifestDigest: 'a'.repeat(64),
  safeMode: { active: false, reasons: [] },
  manifest: {
    manifestVersion: 1,
    id: tailscaleItem.id,
    slug: 'tailscale',
    name: 'Tailscale',
    version: '1.0.0',
    application: tailscaleItem.application,
    systemAccess: { reasons: ['Creates the tailscale0 interface.'] },
    properties: [{ name: 'authKey', type: 'secret-reference', title: 'Auth Key' }],
    interfaces: [{ name: 'tailscale0', title: 'Tailnet' }],
    ports: { fixed: [{ name: 'wireguard', protocol: 'udp', port: 41641 }] },
    bus: {
      publish: [{ topic: 'notification/addon.tailscale', title: 'Alerts' }],
      subscribe: [{ topic: 'system/status', title: 'System Status' }],
    },
  },
};

function renderList(onSaved = () => {}, permissions = ['addons.read', 'addons.manage', 'configuration.read', 'configuration.write']) {
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <Routes>
        <Route
          path="/system/addons"
          element={<AddonsScreen api={new ApiClient('csrf-tok')} session={session(permissions)} onSaved={onSaved} onSessionLost={noopSessionLost} />}
        />
        <Route path="/system/addons/:slug" element={<LocationDisplay />} />
      </Routes>
    </MemoryRouter>,
  );
}

function tailscaleCard() {
  return screen.getByRole('heading', { name: 'Tailscale' }).closest<HTMLElement>('.addon-card')!;
}

it('installs an add-on disabled from a dialog that says what it asks for, downloading it first', async () => {
  const onSaved = vi.fn();
  const calls: string[] = [];
  fetchRoutes({
    '/api/v1/addons': listFixture,
    '/api/v1/addons/tailscale': tailscaleDetail,
    'POST /api/v1/addons/tailscale/stage': () => {
      calls.push('download');
      return jsonResponse(202, { present: false, staging: true, digest: sampleDigest });
    },
    'POST /api/v1/config/addons': (init) => {
      calls.push(`install ${String(init?.body)}`);
      return jsonResponse(201, { value: { id: tailscaleItem.id, enabled: false }, version: '1' });
    },
  });
  renderList(onSaved);

  await screen.findByRole('heading', { name: 'Tailscale' });
  await userEvent.click(within(tailscaleCard()).getByRole('button', { name: 'Install' }));
  let dialog = await screen.findByRole('dialog', { name: 'Install Tailscale' });
  expect(within(dialog).getByText(/Andaru downloads Tailscale 1\.80\.0 \(manifest 1\.0\.0\), checks it and installs it disabled/)).toBeInTheDocument();
  expect(within(dialog).getByText('Creates the tailscale0 interface.')).toBeInTheDocument();
  expect(within(dialog).getByText('Sends Alerts')).toBeInTheDocument();
  expect(within(dialog).getByText('Receives System Status')).toBeInTheDocument();
  expect(within(dialog).getByText('Tailnet')).toBeInTheDocument();
  expect(within(dialog).getByText('wireguard: UDP 41641')).toBeInTheDocument();

  // Cancel does nothing.
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await vi.waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(calls).toEqual([]);

  await userEvent.click(within(tailscaleCard()).getByRole('button', { name: 'Install' }));
  dialog = await screen.findByRole('dialog', { name: 'Install Tailscale' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install' }));
  expect(await screen.findByTestId('location')).toHaveTextContent('/system/addons/tailscale');
  expect(calls).toEqual(['download', 'install {"id":"org.andaru.tailscale","enabled":false}']);
  expect(onSaved).toHaveBeenCalledTimes(1);
});

it('installs a downloaded add-on without downloading it again', async () => {
  const staged = { ...tailscaleItem.staged, present: true };
  const fetchMock = fetchRoutes({
    '/api/v1/addons': { ...listFixture, items: [{ ...tailscaleItem, staged }] },
    '/api/v1/addons/tailscale': { ...tailscaleDetail, staged },
    'POST /api/v1/config/addons': jsonResponse(201, { value: { id: tailscaleItem.id, enabled: false }, version: '1' }),
  });
  renderList();
  await screen.findByRole('heading', { name: 'Tailscale' });
  await userEvent.click(within(tailscaleCard()).getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Tailscale' });
  expect(within(dialog).getByText(/^Andaru installs Tailscale/)).toBeInTheDocument();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install' }));
  expect(await screen.findByTestId('location')).toHaveTextContent('/system/addons/tailscale');
  const calls = fetchMock.mock.calls.map(([input, init]) => `${init?.method ?? 'GET'} ${String(input)}`);
  expect(calls.some((call) => call.includes('/stage'))).toBe(false);
  // The install names the entry that the dialog showed and confirms its grant.
  expect(calls).toContain(`POST /api/v1/config/addons?manifest=${'a'.repeat(64)}&grants=systemAccess`);
});

it('installs an add-on again from its kept settings, disabled', async () => {
  const staged = { ...tailscaleItem.staged, present: true };
  const kept = {
    id: tailscaleItem.id, enabled: true, installed: false,
    settings: { authKey: { secret: 'authKey', isSet: true, version: '2' } },
    interfaces: [{ name: 'tailscale0', zone: 'zone-vpn' }],
  };
  const puts: Array<{ ifMatch: string | null; body: unknown }> = [];
  fetchRoutes({
    '/api/v1/addons': { ...listFixture, items: [{ ...tailscaleItem, staged, settingsKept: true }] },
    '/api/v1/addons/tailscale': { ...tailscaleDetail, staged, settingsKept: true },
    '/api/v1/config/addons/org.andaru.tailscale': { value: kept, version: '6' },
    'PUT /api/v1/config/addons/org.andaru.tailscale': (init) => {
      puts.push({ ifMatch: new Headers(init?.headers).get('If-Match'), body: JSON.parse(String(init?.body)) });
      return jsonResponse(200, { value: { ...kept, installed: undefined, enabled: false }, version: '7' });
    },
  });
  renderList();
  await screen.findByRole('heading', { name: 'Tailscale' });
  await userEvent.click(within(tailscaleCard()).getByRole('button', { name: 'Install' }));
  const dialog = await screen.findByRole('dialog', { name: 'Install Tailscale' });
  expect(within(dialog).getByText(/starts from the settings kept/)).toBeInTheDocument();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Install' }));
  expect(await screen.findByTestId('location')).toHaveTextContent('/system/addons/tailscale');
  expect(puts).toEqual([{
    ifMatch: '"org.andaru.tailscale.6"',
    body: { id: tailscaleItem.id, enabled: false, settings: { authKey: { secret: 'authKey' } }, interfaces: [{ name: 'tailscale0', zone: 'zone-vpn' }] },
  }]);
});

it('opens an add-on with Review update asking its page to review the update', async () => {
  fetchRoutes({ '/api/v1/addons': listFixture });
  renderList();
  const card = (await screen.findByRole('heading', { name: 'Sample DNS' })).closest<HTMLElement>('.addon-card')!;
  await userEvent.click(within(card).getByRole('link', { name: 'Review update' }));
  expect(await screen.findByTestId('location')).toHaveTextContent('/system/addons/sample');
  expect(screen.getByTestId('location-state')).toHaveTextContent('{"reviewUpdate":true}');
});

// Beside the name: a pin that does not load lost its version; an add-on that waits for its access (#1167) lost nothing.
it('says which installed add-on has no version that loads, and which waits for its access', async () => {
  const sample = listFixture.items[1];
  fetchRoutes({
    '/api/v1/addons': {
      ...listFixture,
      items: [
        { ...sample, pinUnavailable: true },
        { ...sample, id: 'org.andaru.logs', slug: 'logs', name: 'Logs', pinUnavailable: true, grantsUnconfirmed: ['journalAccess'] },
      ],
    },
  });
  renderList();
  expect(await screen.findByText('Installed version unavailable')).toBeInTheDocument();
  expect(screen.getByText('Access not confirmed')).toBeInTheDocument();
});

it('lets only someone who manages add-ons install one not downloaded yet', async () => {
  fetchRoutes({ '/api/v1/addons': listFixture });
  renderList(() => {}, ['addons.read', 'configuration.read', 'configuration.write']);
  await screen.findByRole('heading', { name: 'Tailscale' });
  const install = within(tailscaleCard()).getByRole('button', { name: 'Install' });
  expect(install).toBeDisabled();
  expect(install).toHaveAccessibleDescription('Someone who manages add-ons must download it first.');
});

it('shows an add-on uninstalled with its settings kept as not installed, offering Install or deleting them', async () => {
  const [tailscale, sample] = listFixture.items;
  const fetchMock = fetchRoutes({
    '/api/v1/config/addons/org.andaru.sample': { value: { id: sample.id, enabled: false, installed: false }, version: '8' },
    'DELETE /api/v1/config/addons/org.andaru.sample': () => new Response(null, { status: 204 }),
    '/api/v1/addons': {
      ...listFixture,
      items: [tailscale, { ...sample, installed: false, settingsKept: true, update: undefined, runtime: { ...sample.runtime, applied: false, updateAvailable: false }, saved: { id: sample.id, enabled: false, installed: false } }],
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  expect(await screen.findByText('Sample DNS')).toBeInTheDocument();
  expect(screen.getByText('Settings kept')).toBeInTheDocument();
  expect(screen.getAllByText('Not installed')).toHaveLength(2);
  expect(screen.queryByRole('button', { name: 'Uninstall' })).not.toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: 'Install' })).toHaveLength(2);

  await userEvent.click(screen.getByRole('button', { name: 'Delete settings' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete the settings of Sample DNS' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Delete settings' }));
  expect(await screen.findByText(/Deleted the kept settings of Sample DNS/)).toBeInTheDocument();
  expect(fetchMock.mock.calls.map(([input, init]) => `${init?.method ?? 'GET'} ${String(input)}`))
    .toContain('DELETE /api/v1/config/addons/org.andaru.sample?settings=delete');
});

it('does not offer deleting kept settings once someone installed the add-on again', async () => {
  const [tailscale, sample] = listFixture.items;
  const fetchMock = fetchRoutes({
    '/api/v1/addons': { ...listFixture, items: [tailscale, { ...sample, installed: false, settingsKept: true, update: undefined }] },
    '/api/v1/config/addons/org.andaru.sample': { value: { id: sample.id, enabled: true }, version: '11' },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Delete settings' }));
  expect(await screen.findByText(/Sample DNS changed since this page loaded/)).toBeInTheDocument();
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  const calls = fetchMock.mock.calls.map(([input, init]) => `${init?.method ?? 'GET'} ${String(input)}`);
  expect(calls.filter((call) => call === 'GET /api/v1/addons')).toHaveLength(2);
  expect(calls.some((call) => call.startsWith('DELETE'))).toBe(false);
});

it('shows read-only catalog without hitting /api/v1/config for addons.read-only users', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/addons': {
      ...listFixture,
      safeMode: { active: true, reasons: ['kernelArg'] },
      items: listFixture.items.map((item) => ({ ...item, saved: undefined })),
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen
        api={new ApiClient('csrf-tok')}
        session={session(['addons.read'])}
        onSaved={() => {}}
        onSessionLost={noopSessionLost}
      />
    </MemoryRouter>,
  );

  expect(await screen.findByText('Safe mode active')).toBeInTheDocument();
  expect(screen.getByText('Tailscale')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Install' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Uninstall' })).not.toBeInTheDocument();

  const calledUrls = fetchMock.mock.calls.map(([input]) => String(input));
  expect(calledUrls.some((url) => url.startsWith('/api/v1/config'))).toBe(false);
});

it('says when an add-on not installed is downloaded, and nothing once it is installed', async () => {
  fetchRoutes({
    '/api/v1/addons': {
      ...listFixture,
      items: listFixture.items.map((item) => ({ ...item, saved: undefined, staged: { ...item.staged, present: true } })),
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  expect(await screen.findByText('Tailscale')).toBeInTheDocument();
  // Tailscale is not installed; Sample DNS is.
  expect(screen.getAllByText('Downloaded')).toHaveLength(1);
});

it('shows catalog icons and fetches release notes only when asked', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/addons': listFixture,
    '/api/v1/addons/sample/changelog': { markdown: '## 1.1.0\n\n- Faster **filtering**.\n' },
  });

  const { container } = render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );

  expect(await screen.findByText('Sample DNS')).toBeInTheDocument();
  expect(container.querySelector('img[src="/api/v1/addons/sample/icon.svg"]')).not.toBeNull();
  expect(container.querySelector('img[src*="tailscale"]')).toBeNull();
  expect(screen.getAllByRole('button', { name: 'Release notes' })).toHaveLength(1);
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes('/changelog'))).toBe(false);

  await userEvent.click(screen.getByRole('button', { name: 'Release notes' }));
  const dialog = await screen.findByRole('dialog', { name: 'Sample DNS release notes' });
  expect(await within(dialog).findByRole('heading', { name: '1.1.0' })).toBeInTheDocument();
  expect(within(dialog).getByText('filtering')).toBeInTheDocument();
});

it('shows the catalog serial, starts a check and polls until it ends', async () => {
  const { polled } = fakePolls(['Date'], new Date('2026-12-03T10:00:00Z'));
  const checkedAt = '2026-12-03T09:55:00Z';
  let status = { serial: 1764417600, checkedAt, error: null as EngineMessage | null, running: false };
  let refreshes = 0;
  let lists = 0;
  fetchRoutes({
    '/api/v1/addons': () => {
      lists++;
      return jsonResponse(200, listFixture);
    },
    '/api/v1/addons/catalog': () => {
      const body = jsonResponse(200, status);
      // The check ends after the screen has seen it running once.
      if (status.running) status = { ...status, running: false, checkedAt: '2026-12-03T10:00:02Z', error: { message: 'catalog.json: signature does not verify', key: 'addon.catalog.signatureInvalid', params: { file: 'catalog.json' } } };
      return body;
    },
    'POST /api/v1/addons/catalog/refresh': () => {
      refreshes++;
      status = { ...status, running: true };
      return jsonResponse(202, status);
    },
  });

  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'addons.manage'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );

  expect(await screen.findByText(/^Catalog 2025-11-29 · checked 5 minutes ago$/)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  // Refresh downloads the catalog.
  await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await polled(2_000, () => screen.getByText('The signature of catalog.json does not verify.'))).toBeInTheDocument();
  expect(refreshes).toBe(1);
  // Refresh reads the list at once, and the check's new checkedAt reads it again, with any new add-ons and updates.
  await vi.waitFor(() => expect(lists).toBe(3));
});

it('offers Refresh only to users who can check the catalog', async () => {
  fetchRoutes({
    '/api/v1/addons': listFixture,
    '/api/v1/addons/catalog': { serial: 0, checkedAt: null, error: null, running: false },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  expect(await screen.findByText('No catalog downloaded yet')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Refresh' })).not.toBeInTheDocument();
});

it('marks an add-on that runs with system access, and leaves the others unmarked', async () => {
  fetchRoutes({
    '/api/v1/addons': { ...listFixture, items: listFixture.items.map((item) => (item.slug === 'tailscale' ? { ...item, systemAccess: true } : item)) },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  const tailscale = (await screen.findByRole('heading', { name: 'Tailscale' })).closest('.addon-card') as HTMLElement;
  const sample = screen.getByRole('heading', { name: 'Sample DNS' }).closest('.addon-card') as HTMLElement;
  expect(within(tailscale).getByText('Privileged')).toBeInTheDocument();
  expect(within(sample).queryByText('Privileged')).not.toBeInTheDocument();
});

it('lists saved add-ons the catalog no longer has, deleting the kept settings of one with no manifest left', async () => {
  const [, sample] = listFixture.items;
  const gone = {
    id: 'org.andaru.gone', slug: '', name: 'org.andaru.gone', version: '', application: { name: '', version: '' },
    catalogImage: '', catalogImageTag: '', installed: false, settingsKept: true, notInCatalog: true,
    hasWebUI: false, hasChangelog: false, hasIcon: false, unreviewedBusCount: 0,
    staged: { present: false, staging: false, digest: '' },
    runtime: { applied: false, activeState: 'not-applied', health: 'none', updateAvailable: false },
    saved: { id: 'org.andaru.gone', enabled: false, installed: false },
  };
  const fetchMock = fetchRoutes({
    '/api/v1/addons': { ...listFixture, items: [{ ...sample, notInCatalog: true, update: undefined }, gone] },
    '/api/v1/config/addons/org.andaru.gone': { value: gone.saved, version: '3' },
    'DELETE /api/v1/config/addons/org.andaru.gone': () => new Response(null, { status: 204 }),
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'addons.manage', 'configuration.read', 'configuration.write'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  expect(await screen.findAllByText('No longer in the catalog')).toHaveLength(2);
  expect(screen.getByRole('button', { name: 'Uninstall' })).toBeInTheDocument();
  // One with no manifest left has nothing to open, install or stage: only its kept settings to delete.
  const card = screen.getByRole('heading', { name: 'org.andaru.gone' }).closest<HTMLElement>('.addon-card')!;
  expect(within(card).getAllByRole('button').map((b) => b.textContent)).toEqual(['Delete settings']);

  await userEvent.click(within(card).getByRole('button', { name: 'Delete settings' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete the settings of org.andaru.gone' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Delete settings' }));
  expect(await screen.findByText(/Deleted the kept settings of org.andaru.gone/)).toBeInTheDocument();
  expect(fetchMock.mock.calls.map(([input, init]) => `${init?.method ?? 'GET'} ${String(input)}`))
    .toContain('DELETE /api/v1/config/addons/org.andaru.gone?settings=delete');
});

it('turns off an installed add-on with no manifest, as on a box with no catalog yet, keeping all else it saved', async () => {
  // Its saved entry as the engine shows it, secrets as views.
  const value = {
    id: 'org.andaru.gone', enabled: true,
    settings: {
      host: 'gone.lan',
      key: { secret: 'key', isSet: true, updatedAt: '2026-11-01T00:00:00Z', version: '3' },
      // A row may have a text field named secret.
      servers: [{ name: 'a', secret: 'plain', token: { secret: 'token', isSet: false, version: '0', unresolved: true } }],
      tags: ['x'],
    },
    interfaces: [{ name: 'gone0', zone: 'zon_a' }],
    busGrants: { publish: { 'notification/addon.gone': 'granted' } },
    ports: [{ name: 'ui', protocol: 'tcp', port: 8443, listen: ['seg_a'] }],
  };
  const gone = {
    id: value.id, slug: '', name: value.id, version: '', application: { name: '', version: '' },
    catalogImage: '', catalogImageTag: '', installed: true,
    hasWebUI: false, hasChangelog: false, hasIcon: false, unreviewedBusCount: 0,
    staged: { present: false, staging: false, digest: '' },
    runtime: { applied: false, activeState: 'unknown', health: 'unknown', updateAvailable: false },
    saved: value,
  };
  let saved: typeof value = value;
  const onSaved = vi.fn();
  const puts: Array<{ match: string | null; body: unknown }> = [];
  fetchRoutes({
    '/api/v1/addons': () => jsonResponse(200, { ...listFixture, items: [{ ...gone, saved }] }),
    '/api/v1/config/addons/org.andaru.gone': { value, version: '3' },
    'PUT /api/v1/config/addons/org.andaru.gone': (init) => {
      puts.push({ match: new Headers(init?.headers).get('If-Match'), body: JSON.parse(String(init?.body)) });
      saved = { ...value, enabled: false };
      return jsonResponse(200, { value: saved, version: '4' });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'configuration.read', 'configuration.write'])} onSaved={onSaved} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
  expect(await screen.findByText('Turned off org.andaru.gone and kept its settings. Open Review and apply to finish.')).toBeInTheDocument();
  expect(puts).toEqual([{
    match: '"org.andaru.gone.3"',
    body: {
      ...value, enabled: false,
      settings: { host: 'gone.lan', key: { secret: 'key' }, servers: [{ name: 'a', secret: 'plain', token: { secret: 'token', unresolved: true } }], tags: ['x'] },
    },
  }]);
  expect(onSaved).toHaveBeenCalledOnce();
  // Off, only uninstalling it is left.
  expect(await screen.findByText('Disabled')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
});

it('offers Turn off neither without the right to save nor where the settings page has it', async () => {
  const items = [{ ...listFixture.items[1] }, { ...listFixture.items[1], id: 'org.andaru.gone', slug: '', name: 'org.andaru.gone', saved: { id: 'org.andaru.gone', enabled: true } }];
  fetchRoutes({ '/api/v1/addons': { ...listFixture, items } });
  const page = (caps: string[]) => render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(caps)} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  const reader = page(['addons.read', 'configuration.read']);
  await screen.findByRole('heading', { name: 'org.andaru.gone' });
  expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
  reader.unmount();
  page(['addons.read', 'configuration.read', 'configuration.write']);
  const card = (await screen.findByRole('heading', { name: 'org.andaru.gone' })).closest<HTMLElement>('.addon-card')!;
  expect(screen.getAllByRole('button', { name: 'Turn off' })).toEqual([within(card).getByRole('button', { name: 'Turn off' })]);
});

it.each([
  ['uninstalled', { enabled: false, installed: false }],
  ['turned off', { enabled: false }],
])('does not turn off an add-on someone else %s meanwhile, and shows it as it is', async (_, now) => {
  const id = 'org.andaru.gone';
  const item = { ...listFixture.items[1], id, slug: '', name: id, update: undefined, saved: { id, enabled: true } };
  let read = false;
  const fetchMock = fetchRoutes({
    '/api/v1/addons': () => jsonResponse(200, { ...listFixture, items: [read ? { ...item, installed: !('installed' in now), settingsKept: 'installed' in now, saved: { id, ...now } } : item] }),
    '/api/v1/config/addons/org.andaru.gone': () => {
      read = true;
      return jsonResponse(200, { value: { id, ...now }, version: '4' });
    },
  });
  const onSaved = vi.fn();
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'configuration.read', 'configuration.write'])} onSaved={onSaved} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
  expect(await screen.findByText('org.andaru.gone changed since this page loaded. Review it again.')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument());
  expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT')).toEqual([]);
  expect(onSaved).not.toHaveBeenCalled();
});

it('reloads the list when turning an add-on off is refused', async () => {
  const id = 'org.andaru.gone';
  let refused = false;
  fetchRoutes({
    '/api/v1/addons': () => jsonResponse(200, { ...listFixture, items: refused ? [] : [{ ...listFixture.items[1], id, slug: '', name: id, saved: { id, enabled: true } }] }),
    '/api/v1/config/addons/org.andaru.gone': { value: { id, enabled: true }, version: '3' },
    'PUT /api/v1/config/addons/org.andaru.gone': () => {
      refused = true;
      return jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'It is gone.' } });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'configuration.read', 'configuration.write'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
  expect(await screen.findByText('Add-on action failed')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('heading', { name: id })).not.toBeInTheDocument());
});
