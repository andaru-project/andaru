import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { listDetail, listSettings } from '../test/addonLists';
import { render, screen, waitFor, within } from '../test/render';
import type { AddonDetailResponse } from '../types';
import { AddonDetailScreen } from './AddonDetailScreen';

function show(put?: (body: { settings?: Record<string, unknown> }) => Response, detail: AddonDetailResponse = listDetail()) {
  const bodies: Array<{ settings?: Record<string, unknown> }> = [];
  fetchRoutes({
    '/api/v1/addons/haproxy': detail,
    '/api/v1/config/zones': { items: [] },
    [`/api/v1/config/addons/${detail.id}`]: { value: detail.saved, version: '4' },
    [`PUT /api/v1/config/addons/${detail.id}`]: (init) => {
      const body = JSON.parse(String(init?.body ?? '{}'));
      bodies.push(body);
      return put ? put(body) : jsonResponse(200, { value: body, version: '5' });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/haproxy']}>
      <Routes>
        <Route
          path="/system/addons/:slug"
          element={(
            <AddonDetailScreen
              api={new ApiClient('csrf-tok')}
              session={session(['addons.read', 'configuration.read', 'configuration.write'])}
              onSaved={vi.fn()}
              onSessionLost={() => {}}
            />
          )}
        />
      </Routes>
    </MemoryRouter>,
  );
  return bodies;
}

const user = () => userEvent.setup();
const drawer = (name: string) => screen.findByRole('dialog', { name });
const table = (name: string, within_: HTMLElement = document.body) => within(within_).getByRole('table', { name });
const rowNames = (t: HTMLElement) => within(t).getAllByRole('row').slice(1).map((row) => within(row).getAllByRole('cell').map((cell) => cell.textContent).find(Boolean));

it('puts the pages on tabs, unpaged settings on a first General tab, and saves every list back unchanged', async () => {
  const bodies = show();
  const tabs = await screen.findAllByRole('tab');
  expect(tabs.map((t) => t.textContent)).toEqual(['General', 'Frontends', 'HTTP rules', 'Backends']);
  expect(screen.getByLabelText('Client timeout')).toHaveValue('50');

  await user().click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0].settings).toEqual(listSettings);
});

it('marks deprecated settings and options, lists them, and keeps advanced fields and text collapsed', async () => {
  const u = user();
  show();
  const notice = await screen.findByRole('status', { name: /Deprecated settings in use/ });
  expect(notice).toHaveTextContent('Backends › app › Balance: Source address');
  expect(notice).toHaveTextContent('Use instead: Fewest connections');
  expect(notice).toHaveTextContent('Log level: Debug');

  expect(screen.getByText('Old timeout').parentElement).toHaveTextContent('Deprecated');
  expect(screen.getByText('Ignored since 3.0.')).toBeInTheDocument();
  expect(screen.getByText('Use instead: Client timeout')).toBeInTheDocument();

  expect(screen.queryByLabelText('Global custom lines')).not.toBeInTheDocument();
  await u.click(screen.getByRole('button', { name: 'Advanced' }));
  const text = screen.getByLabelText('Global custom lines');
  await waitFor(() => expect(text).toBeVisible());
  expect(text.tagName).toBe('TEXTAREA');
  expect(text).toHaveClass('addon-text');

  await u.click(screen.getByRole('tab', { name: 'Backends' }));
  expect(screen.getByText('servers').tagName).toBe('STRONG');
  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  const balance = within(await drawer('Edit Backends: app')).getByRole('combobox', { name: 'Balance' });
  await u.click(balance);
  const options = screen.getAllByRole('option').map((o) => o.textContent);
  expect(options).toEqual(['Round robin', 'Fewest connections', 'Source address (deprecated)']);
});

it('edits a row in a drawer with its nested list, and saves the new rows', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  const backends = table('Backends');
  expect(rowNames(backends)).toEqual(['app', 'pg']);
  expect(within(backends).getAllByRole('row')[1]).toHaveTextContent('Source address');

  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  const appDrawer = await drawer('Edit Backends: app');
  const servers = table('Servers', appDrawer);
  expect(rowNames(servers)).toEqual(['a1', 'a2']);
  await u.click(within(appDrawer).getByRole('button', { name: 'Add to Servers' }));
  const serverDrawer = await drawer('Add to Servers');
  await u.type(within(serverDrawer).getByLabelText(/^Name/), 'a3');
  await u.type(within(serverDrawer).getByLabelText('Port'), '9000');
  await u.click(within(serverDrawer).getByRole('button', { name: 'Add' }));
  await waitFor(() => expect(rowNames(table('Servers', appDrawer))).toEqual(['a1', 'a2', 'a3']));
  await u.click(within(appDrawer).getByRole('button', { name: 'Delete a1' }));
  await u.click(within(appDrawer).getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await u.click(screen.getByRole('button', { name: 'Delete pg' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0].settings?.backends).toEqual([
    { name: 'app', mode: ['http'], balance: ['source'], servers: [{ name: 'a2', address: '10.0.0.2', port: 8080 }, { name: 'a3', port: 9000 }] },
  ]);
});

it('cancelling a row drawer keeps the row as it was', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  await u.click(screen.getByRole('button', { name: 'Edit pg' }));
  const pg = await drawer('Edit Backends: pg');
  await u.clear(within(pg).getByLabelText(/^Name/));
  await u.type(within(pg).getByLabelText(/^Name/), 'renamed');
  await u.click(within(pg).getByRole('button', { name: 'Cancel' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0].settings).toEqual(listSettings);
});

it('offers a reference the keys of its list, unsaved rows too, narrowed by where', async () => {
  const u = user();
  show();
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  await u.click(screen.getByRole('button', { name: 'Add to Backends' }));
  const added = await drawer('Add to Backends');
  await u.type(within(added).getByLabelText(/^Name/), 'fresh');
  await u.click(within(added).getByRole('button', { name: 'Add' }));

  await u.click(screen.getByRole('tab', { name: 'Frontends' }));
  await u.click(screen.getByRole('button', { name: 'Edit web' }));
  const web = await drawer('Edit Frontends: web');
  await u.click(within(web).getByRole('combobox', { name: 'Default backend' }));
  expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['app', 'fresh']);
});

it('shows a field only while its conditions hold, and sends no hidden value', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('tab', { name: 'Frontends' }));
  await u.click(screen.getByRole('button', { name: 'Edit db' }));
  const db = await drawer('Edit Frontends: db');
  expect(within(db).queryByRole('switch', { name: 'HSTS' })).not.toBeInTheDocument();
  await u.click(within(db).getByRole('combobox', { name: 'Type' }));
  await u.click(screen.getByRole('option', { name: 'HTTPS' }));
  expect(within(db).getByRole('switch', { name: 'HSTS' })).toBeInTheDocument();
  await u.click(within(db).getByRole('switch', { name: 'HSTS' }));
  await u.click(within(db).getByRole('switch', { name: 'Shared' }));
  expect(within(db).queryByRole('switch', { name: 'HSTS' })).not.toBeInTheDocument();
  expect(within(db).queryByRole('combobox', { name: 'Default backend' })).not.toBeInTheDocument();
  await u.click(within(db).getByRole('button', { name: 'Done' }));

  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect((bodies[0].settings?.frontends as unknown[])[1]).toEqual({ name: 'db', type: ['https'], shared: true });
});

it('makes a grouped enum a searchable select, with option descriptions as help', async () => {
  const u = user();
  show();
  await u.click(await screen.findByRole('tab', { name: 'HTTP rules' }));
  await u.click(screen.getByRole('button', { name: 'Edit api' }));
  const api = await drawer('Edit HTTP rules: api');
  expect(api.querySelector('.addon-option-note')).toHaveTextContent("Matches the request's path_beg.");
  const condition = within(api).getByRole('combobox', { name: 'Condition' });
  await u.clear(condition);
  await u.type(condition, 'server name');
  const listbox = screen.getByRole('listbox');
  expect(within(listbox).getByText('TLS')).toBeInTheDocument();
  expect(within(listbox).getAllByRole('option').map((o) => o.querySelector('p')?.textContent)).toEqual(['TLS server name', 'Old TLS server name (deprecated)']);
  expect(within(listbox).getByText('Needs TLS terminated here.')).toBeInTheDocument();
});

it('puts each engine error on its tab, row and field, and focuses the first', async () => {
  const u = user();
  let refuse = true;
  show((body) => {
    if (!refuse) return jsonResponse(200, { value: body, version: '5' });
    refuse = false;
    return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [
      { path: '/settings/backends/0/servers/1/port', message: 'must be at most 65535' },
    ] } });
  });
  await u.click(await screen.findByRole('button', { name: 'Save settings' }));
  const backendsTab = await screen.findByRole('tab', { name: /Backends/ });
  await waitFor(() => expect(backendsTab).toHaveAttribute('aria-selected', 'true'));
  expect(backendsTab).toHaveAttribute('data-error');
  expect(screen.getByRole('tab', { name: 'Frontends' })).not.toHaveAttribute('data-error');
  const edit = screen.getByRole('button', { name: 'Edit app' });
  expect(edit.closest('tr')).toHaveAttribute('data-error-row');
  expect(screen.getByRole('button', { name: 'Edit pg' }).closest('tr')).not.toHaveAttribute('data-error-row');
  await waitFor(() => expect(edit).toHaveFocus());

  await u.click(edit);
  const app = await drawer('Edit Backends: app');
  const edit2 = within(app).getByRole('button', { name: 'Edit a2' });
  expect(edit2.closest('tr')).toHaveAttribute('data-error-row');
  await waitFor(() => expect(edit2).toHaveFocus());
  await u.click(edit2);
  const a2 = await drawer('Edit Servers: a2');
  const port = within(a2).getByLabelText('Port');
  expect(port).toHaveAttribute('aria-invalid', 'true');
  expect(within(a2).getByText('must be at most 65535')).toBeInTheDocument();
  await waitFor(() => expect(port).toHaveFocus());
});

it('keeps an error on its row when other rows go, and a new refusal moves the focus again', async () => {
  const u = user();
  // pg is row 1, and row 0 once app goes.
  show((body) => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [
    { path: `/settings/backends/${(body.settings?.backends as unknown[]).length - 1}/name`, message: 'still referenced' },
  ] } }));
  await u.click(await screen.findByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Edit pg' })).toHaveFocus());
  await u.click(screen.getByRole('button', { name: 'Delete app' }));
  expect(screen.getByRole('button', { name: 'Edit pg' }).closest('tr')).toHaveAttribute('data-error-row');
  expect(screen.getByRole('button', { name: 'Edit pg' })).not.toHaveFocus();
  await u.click(screen.getByRole('tab', { name: 'General' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Edit pg' })).toHaveFocus());
});

it('puts a nested row\'s error back where it was when its drawer is cancelled', async () => {
  const u = user();
  show(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [
    { path: '/settings/backends/0/servers/1/port', message: 'must be at most 65535' },
  ] } }));
  await u.click(await screen.findByRole('button', { name: 'Save settings' }));
  await u.click(await screen.findByRole('button', { name: 'Edit app' }));
  let app = await drawer('Edit Backends: app');
  await u.click(within(app).getByRole('button', { name: 'Delete a1' }));
  expect(within(app).getByRole('button', { name: 'Edit a2' }).closest('tr')).toHaveAttribute('data-error-row');
  await u.click(within(app).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  app = await drawer('Edit Backends: app');
  expect(within(app).getByRole('button', { name: 'Edit a1' }).closest('tr')).not.toHaveAttribute('data-error-row');
  expect(within(app).getByRole('button', { name: 'Edit a2' }).closest('tr')).toHaveAttribute('data-error-row');
});

it('takes a nested row\'s error along with it when its drawer is done', async () => {
  const u = user();
  show(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [
    { path: '/settings/backends/0/servers/1/port', message: 'must be at most 65535' },
  ] } }));
  await u.click(await screen.findByRole('button', { name: 'Save settings' }));
  await u.click(await screen.findByRole('button', { name: 'Edit app' }));
  let app = await drawer('Edit Backends: app');
  await u.click(within(app).getByRole('button', { name: 'Delete a1' }));
  await u.click(within(app).getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  app = await drawer('Edit Backends: app');
  await u.click(within(app).getByRole('button', { name: 'Edit a2' }));
  expect(within(await drawer('Edit Servers: a2')).getByLabelText('Port')).toHaveAttribute('aria-invalid', 'true');
});

it('closes only the innermost drawer on Escape, keeping the edits of the one under it', async () => {
  const u = user();
  show();
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  const app = await drawer('Edit Backends: app');
  await u.click(within(app).getByRole('button', { name: 'Delete a1' }));
  await u.click(within(app).getByRole('button', { name: 'Edit a2' }));
  await drawer('Edit Servers: a2');
  await u.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Servers: a2' })).not.toBeInTheDocument());
  expect(screen.getByRole('dialog', { name: 'Edit Backends: app' })).toBeInTheDocument();
  expect(rowNames(table('Servers', app))).toEqual(['a2']);
});

it('shows an error on an item of a field on the field, and opens Advanced for one inside it', async () => {
  const u = user();
  show(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [
    { path: '/settings/logLevel/0', message: 'unknown option' },
    { path: '/settings/globalCustom', message: 'too long' },
  ] } }));
  await u.click(await screen.findByRole('button', { name: 'Save settings' }));
  expect(await screen.findByText('unknown option')).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Log level' })).toHaveFocus());
  const custom = screen.getByLabelText('Global custom lines');
  await waitFor(() => expect(custom).toBeVisible());
  expect(custom).toHaveAttribute('aria-invalid', 'true');
  await u.click(screen.getByRole('button', { name: 'Advanced' }));
  await waitFor(() => expect(custom).not.toBeVisible());
});

it('lets a reader view rows but not change them', async () => {
  const u = user();
  const detail = listDetail();
  fetchRoutes({ '/api/v1/addons/haproxy': detail, '/api/v1/config/zones': { items: [] }, [`/api/v1/config/addons/${detail.id}`]: { value: detail.saved, version: '4' } });
  render(
    <MemoryRouter initialEntries={['/system/addons/haproxy']}>
      <Routes>
        <Route path="/system/addons/:slug" element={<AddonDetailScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'configuration.read'])} onSaved={vi.fn()} onSessionLost={() => {}} />} />
      </Routes>
    </MemoryRouter>,
  );
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  expect(screen.queryByRole('button', { name: 'Add to Backends' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Delete app' })).not.toBeInTheDocument();
  await u.click(screen.getByRole('button', { name: 'View app' }));
  expect(within(await drawer('View Backends: app')).getByLabelText(/^Name/)).toBeDisabled();
});

it('moves a row by its grip with the keyboard', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('tab', { name: 'Frontends' }));
  await u.click(screen.getByRole('button', { name: 'Edit order of Frontends' }));
  const rows = within(table('Frontends')).getAllByRole('row').slice(1);
  // jsdom lays nothing out, so every row sits at the origin: the test gives each a place.
  rows.forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
  screen.getByRole('button', { name: 'Move db' }).focus();
  await u.keyboard('[Space]');
  await u.keyboard('[ArrowUp]');
  await u.keyboard('[Space]');
  await waitFor(() => expect(rowNames(table('Frontends'))).toEqual(['db', 'web']));
  await u.click(screen.getByRole('button', { name: 'Done ordering Frontends' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect((bodies[0].settings?.frontends as Array<{ name: string }>).map((f) => f.name)).toEqual(['db', 'web']);
});

it('keeps a manifest without pages on one form', async () => {
  const detail = listDetail();
  show(undefined, { ...detail, manifest: { ...detail.manifest, pages: undefined } });
  expect(await screen.findByRole('table', { name: 'Frontends' })).toBeInTheDocument();
  expect(screen.queryByRole('tab')).not.toBeInTheDocument();
});

it('renaming a row moves the references to it, so the save keeps them', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('tab', { name: 'Backends' }));
  await u.click(screen.getByRole('button', { name: 'Edit app' }));
  const appDrawer = await drawer('Edit Backends: app');
  const name = within(appDrawer).getByLabelText(/^Name/);
  await u.clear(name);
  await u.type(name, 'web-app');
  await u.click(within(appDrawer).getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect((bodies[0].settings?.frontends as Array<Record<string, unknown>>)[0].defaultBackend).toBe('web-app');
});
