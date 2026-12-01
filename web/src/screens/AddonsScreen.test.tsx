import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen, within } from '../test/render';
import type { AddonListResponse } from '../types';
import { AddonsScreen } from './AddonsScreen';

const noopSessionLost = () => {};

function LocationDisplay() {
  const { pathname } = useLocation();
  return <div data-testid="location">{pathname}</div>;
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

it('stages image and navigates on Install, and confirms Uninstall with optimistic locking', async () => {
  const onSaved = vi.fn();
  const stageCalls: string[] = [];
  const deleteHeaders: Array<string | null> = [];

  const fetchMock = fetchRoutes({
    '/api/v1/addons': listFixture,
    'POST /api/v1/addons/tailscale/stage': (init) => {
      stageCalls.push(new Headers(init?.headers).get('X-Andaru-CSRF') ?? '');
      return new Response(JSON.stringify({ present: false, staging: true, digest: sampleDigest }), {
        status: 202,
        headers: { 'Content-Type': 'application/json' },
      });
    },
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

  // Download and install navigates to /system/addons/tailscale.
  await userEvent.click(screen.getByRole('button', { name: 'Download and install' }));
  expect(await screen.findByTestId('location')).toHaveTextContent('/system/addons/tailscale');
  expect(stageCalls).toEqual(['csrf-tok']);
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
  expect(screen.getAllByRole('button', { name: 'Download and install' })).toHaveLength(2);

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
  expect(screen.queryByRole('button', { name: 'Download and install' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Uninstall' })).not.toBeInTheDocument();

  const calledUrls = fetchMock.mock.calls.map(([input]) => String(input));
  expect(calledUrls.some((url) => url.startsWith('/api/v1/config'))).toBe(false);
});

it('says when a downloaded add-on is ready to install, and nothing once it is installed', async () => {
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
  expect(screen.getAllByText('Ready to install')).toHaveLength(1);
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
  const checkedAt = new Date(Date.now() - 5 * 60_000).toISOString();
  let status = { serial: 1764417600, checkedAt, error: null as string | null, running: false };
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
      if (status.running) status = { ...status, running: false, checkedAt: new Date().toISOString(), error: 'catalog.json: signature does not verify' };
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
  expect(await screen.findByText('catalog.json: signature does not verify', {}, { timeout: 5_000 })).toBeInTheDocument();
  expect(refreshes).toBe(1);
  // Refresh reads the list at once, and the check's new checkedAt reads it again, with any new add-ons and updates.
  await vi.waitFor(() => expect(lists).toBe(3));
});

it('refreshes only the list for users who cannot check the catalog', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/addons': listFixture,
    '/api/v1/addons/catalog': { serial: 0, checkedAt: null, error: null, running: false },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons']}>
      <AddonsScreen api={new ApiClient('csrf-tok')} session={session(['addons.read'])} onSaved={() => {}} onSessionLost={noopSessionLost} />
    </MemoryRouter>,
  );
  expect(await screen.findByText('No catalog downloaded yet')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  await vi.waitFor(() => expect(fetchMock.mock.calls.filter(([input]) => String(input) === '/api/v1/addons')).toHaveLength(2));
  expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/catalog/refresh'))).toBe(false);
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
