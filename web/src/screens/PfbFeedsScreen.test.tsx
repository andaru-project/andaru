import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { PfbIPList } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import type { Snapshot } from '../types';
import { PfbFeedsScreen } from './PfbFeedsScreen';

const allCaps = ['configuration.read', 'configuration.write', 'status.read'];
const snapshot: Snapshot = { state: 'saved', savedVersion: '8', value: { links: [], segments: [], zones: [] } };
const empty = { state: 'saved', savedVersion: '8', items: [] };
const ordered = (...items: PfbIPList[]) => ({ state: 'saved', savedVersion: '8', version: '5', items: items.map((value) => ({ value, version: '2' })) });

// As the engine serves it: the texts are keys of the catalog's own texts, i18n.
const catalog = {
  ipv4: [
    {
      name: 'PRI1', description: { i18n: 'group.pri1' }, info: [{ text: { i18n: 'info.false' }, warning: true }, { text: { i18n: 'info.hourly' } }],
      action: 'deny', every: '1h', feeds: [
        { provider: 'Internet Storm Center', website: 'https://isc.sans.edu/', variants: [{ name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt', pastSources: ['https://isc.sans.edu/old.txt'] }] },
        { provider: 'Gone', discontinued: true, variants: [{ name: 'Gone', source: 'https://gone.example/list.txt' }] },
        { provider: 'Q-Feeds', variants: [{ name: 'QFeeds_Malware_IP', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds', info: [{ text: { i18n: 'info.daily' } }] }] },
        { provider: 'CINS Army', variants: [{ name: 'CINS_army', source: 'https://cinsscore.com/list/ci-badguys.txt' }] },
      ],
    },
    { name: 'VPN_4', description: { i18n: 'group.vpn' }, action: 'deny', discontinued: true, feeds: [{ provider: 'Ejrv', discontinued: true, variants: [{ name: 'Ejrv_VPN', source: 'https://ejrv.example/vpn.txt' }] }] },
    { name: 'HoneyPot', description: { i18n: 'group.honeypot' }, action: 'deny', feeds: [{ provider: 'Project Honey Pot', variants: [{ name: 'HoneyPot_IPs', source: 'https://www.projecthoneypot.org/list.php', script: 'ip_pre_pfB_ProjectHoneyPot.star' }] }] },
    { name: 'NEW_GROUP', description: { i18n: 'group.new' }, action: 'permit', feeds: [{ provider: 'Somebody', variants: [{ name: 'Some', source: 'https://some.example/a.txt' }] }] },
  ],
  ipv6: [],
  credentials: { qfeeds: { label: { i18n: 'cred.qfeeds' }, register: 'https://qfeeds.com/register', fields: [{ id: 'api_token', label: { i18n: 'cred.token' } }] } },
  i18n: { en: {
    'group.pri1': 'The first tier.', 'group.vpn': 'VPN providers.', 'group.honeypot': 'Honey pots.', 'group.new': 'Something new.',
    'info.false': 'May block by mistake.', 'info.hourly': 'Updates each hour.', 'info.daily': 'Community data refreshes daily.',
    'cred.qfeeds': 'Q-Feeds', 'cred.token': 'API token',
  } },
};

const isc: PfbIPList = { id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: 'daily' }, feeds: [{ name: 'isc', source: 'http://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' }] };

function renderFeeds(caps = allCaps, path = '/pfblockerng/feeds') {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter initialEntries={[path]}><PfbFeedsScreen api={api} session={session(caps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
}

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/pfblockerng/ipLists': ordered(isc),
  '/api/v1/config/pfblockerng/scripts': empty,
  '/api/v1/config/pfblockerng/credentials': empty,
  '/api/v1/pfblockerng/catalog': catalog,
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

const section = (name: string) => screen.getByRole('region', { name });
const rowOf = (table: HTMLElement, name: string) => within(table).getByText(name).closest('tr')!;

describe('PfbFeedsScreen', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows the groups, which feeds a list has by any of their sources, and which are discontinued', async () => {
    const fetched = routes();
    renderFeeds();
    const pri1 = await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(fetched.mock.calls.map(([url]) => String(url))).toContain('/api/v1/pfblockerng/catalog?locale=en');
    expect(section('PRI1').textContent).toContain('The first tier.Warning May block by mistake.');
    expect(within(section('PRI1')).getByText('May block by mistake.')).toHaveClass('warning-text');
    expect(within(section('PRI1')).getByText('Updates each hour.').closest('details')).toHaveTextContent('More about PRI1');
    expect(section('PRI1').textContent).toContain('For a new list:DenyEvery hour');
    expect(section('NEW_GROUP').textContent).toContain('Something new.');
    expect(within(section('NEW_GROUP')).getByText('Permit')).toBeInTheDocument();
    const found = rowOf(pri1, 'ISC_Block');
    expect(within(found).getByRole('button', { name: 'Open list Mine' })).toBeInTheDocument();
    expect(found.textContent).toContain('Uses the other scheme, http or https');
    expect(within(found).getByRole('link', { name: 'Internet Storm Center' })).toHaveAttribute('href', 'https://isc.sans.edu/');
    // A feed a list has cannot be added again.
    expect(within(found).getByRole('button', { name: 'Add ISC_Block' })).toBeDisabled();
    expect(found.textContent).toContain('Already in list Mine');
    const gone = within(pri1).getByRole('button', { name: 'Add Gone' }).closest('tr')!;
    expect(gone.textContent).toContain('Discontinued');
    expect(within(gone).getByRole('button', { name: 'Add Gone' })).toBeDisabled();
    expect(rowOf(screen.getByRole('table', { name: 'Feeds of HoneyPot' }), 'HoneyPot_IPs').textContent).toContain('Needs script ip_pre_pfB_ProjectHoneyPot.star');
    // A group the provider stopped, and one with nothing that can be added, cannot be added.
    expect(within(section('VPN_4')).getByRole('button', { name: 'Add as list' })).toBeDisabled();
    expect(section('VPN_4').textContent).toContain('Nothing to add: its feeds are discontinued');
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter' }), { target: { value: 'cins' } });
    expect(section('PRI1').textContent).toContain('Showing 1 of 4 feeds');
    expect(within(section('PRI1')).getByRole('button', { name: 'Add as list' })).toBeEnabled();
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter' }), { target: { value: 'honey' } });
    expect(screen.queryByRole('table', { name: 'Feeds of PRI1' })).toBeNull();
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6' }));
    expect(await screen.findByText('No IPv6 feeds in the catalog')).toBeInTheDocument();
  });

  it('adds a feed that needs an account only once its credentials are saved, named as the catalog has them', async () => {
    let body: unknown;
    const saved = { value: { id: 'fcr_1', name: 'qfeeds', secrets: { api_token: { secret: 'pfb_credential_1', isSet: true, version: '1' } } }, version: '1' };
    routes({
      '/api/v1/config/pfblockerng/credentials': () => jsonResponse(200, body ? { ...empty, items: [saved] } : empty),
      'POST /api/v1/config/pfblockerng/credentials': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, saved); },
    });
    renderFeeds();
    const row = rowOf(await screen.findByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP');
    expect(row.textContent).toContain('Needs an account with Q-Feeds');
    expect(row.textContent).toContain('Community data refreshes daily.');
    expect(within(row).getByRole('link', { name: 'Register with Q-Feeds' })).toHaveAttribute('href', 'https://qfeeds.com/register');
    expect(within(row).getByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeDisabled();
    fireEvent.click(within(row).getByRole('button', { name: 'Add credentials for Q-Feeds' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credentials' });
    expect(modal.textContent).toContain('The fields Q-Feeds asks for');
    expect(within(modal).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('qfeeds');
    await waitFor(() => expect(within(modal).getByLabelText('Value of API token')).toHaveFocus());
    fireEvent.change(within(modal).getByLabelText('Value of API token'), { target: { value: 's3cret' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'qfeeds', description: 'Q-Feeds', secrets: { api_token: { set: 's3cret' } } }));
    // The page reads the credentials again, and the feed can be added.
    await waitFor(() => expect(within(rowOf(screen.getByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP')).getByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeEnabled());
  });

  it('says that a list\'s feed of a provider uses no saved credentials', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, feeds: [{ name: 'q', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token=x', format: 'auto', state: 'enabled' }] }) });
    renderFeeds();
    const row = rowOf(await screen.findByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP');
    expect(row.textContent).toContain('The feed in list Mine uses no saved credentials for Q-Feeds');
    expect(row.textContent).not.toContain('Signs in');
  });

  it('says of a feed\'s chosen variant what it needs, not of another that a list has, and why a group cannot be added', async () => {
    const variant = (name: string) => ({ name, source: `https://bambenek.example/${name}?key={key}`, credential: 'qfeeds' });
    routes({
      '/api/v1/pfblockerng/catalog': { ...catalog, ipv4: [{ name: 'PRI3', description: { i18n: 'group.new' }, action: 'deny', feeds: [{ provider: 'Bambenek', variants: [variant('BBC_C2'), variant('BBC_C2_Agr')] }] }] },
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, feeds: [{ name: 'c2', source: 'https://bambenek.example/BBC_C2?key=x', format: 'auto', state: 'enabled' }] }),
    });
    renderFeeds();
    const pri3 = await screen.findByRole('table', { name: 'Feeds of PRI3' });
    const row = within(pri3).getAllByRole('row')[1];
    expect(row.textContent).toContain('The feed in list Mine uses no saved credentials for Q-Feeds');
    expect(section('PRI3').textContent).toContain('Nothing to add: lists have its feeds, or feeds of the same names');
    fireEvent.change(within(row).getByRole('combobox', { name: 'Feed of Bambenek' }), { target: { value: '1' } });
    expect(row.textContent).toContain('Needs an account with Q-Feeds');
    expect(within(section('PRI3')).getByRole('button', { name: 'Add as list' })).toBeDisabled();
    expect(section('PRI3').textContent).toContain('Nothing to add until credentials are saved');
  });

  it('adds a group as a new list of the feeds that can join it, and names those left out', async () => {
    let body: unknown;
    routes({ 'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, { value: { ...isc, id: 'ipl_2', name: 'PRI1' }, version: '1' }); } });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    fireEvent.click(within(section('PRI1')).getByRole('button', { name: 'Add as list' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('PRI1');
    const notice = within(drawer).getByRole('status', { name: 'Not saved yet' });
    expect(notice.textContent).toContain('Left out until their credentials are saved: QFeeds_Malware_IP.');
    expect(notice.textContent).toContain('Left out, as a list has them already: ISC_Block.');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add list' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', update: { every: '1h' } }));
    expect((body as { feeds: unknown[] }).feeds).toEqual([expect.objectContaining({ name: 'CINS_army', state: 'enabled' })]);
  });

  it('adds a feed to a list whose script reads it, with what the list held kept, unsaved until saved', async () => {
    let body: { feeds?: unknown[]; script?: string } = {};
    routes({ 'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: isc, version: '3' }); } });
    renderFeeds();
    // A feed that needs a script cannot join a list whose feeds need none.
    fireEvent.click(within(rowOf(await screen.findByRole('table', { name: 'Feeds of HoneyPot' }), 'HoneyPot_IPs')).getByRole('button', { name: 'Add HoneyPot_IPs' }));
    const mine = await screen.findByRole('menuitem', { name: /^Mine/ });
    expect(mine).toBeDisabled();
    expect(mine.textContent).toContain('Runs no script on its feeds and entries');
    fireEvent.keyDown(mine, { key: 'Escape' });
    fireEvent.click(within(rowOf(screen.getByRole('table', { name: 'Feeds of PRI1' }), 'CINS_army')).getByRole('button', { name: 'Add CINS_army' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Mine' }));
    const drawer = await screen.findByRole('dialog');
    const notice = within(drawer).getByRole('status', { name: 'Not saved yet' });
    expect(notice.textContent).toContain('CINS_army is added to this list.');
    expect(notice.textContent).not.toContain('catalog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body.feeds).toEqual([
      { name: 'isc', source: 'http://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' },
      expect.objectContaining({ name: 'CINS_army', source: 'https://cinsscore.com/list/ci-badguys.txt' }),
    ]));
    expect(body.script).toBeUndefined();
  });

  it('offers a list with entries of its own only to a feed that needs no other script', async () => {
    const typed: PfbIPList = { ...isc, id: 'ipl_2', name: 'Typed', feeds: [], entries: '192.0.2.1\n' };
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, typed) });
    renderFeeds();
    fireEvent.click(within(rowOf(await screen.findByRole('table', { name: 'Feeds of HoneyPot' }), 'HoneyPot_IPs')).getByRole('button', { name: 'Add HoneyPot_IPs' }));
    const item = await screen.findByRole('menuitem', { name: /^Typed/ });
    expect(item).toBeDisabled();
    expect(item.textContent).toContain('Runs no script on its feeds and entries');
  });

  it('holds back a feed whose credentials lack a field it signs in with, and points to them', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, version: '1' };
    routes({ '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'qfeeds', secrets: { key } }, version: '1' }] } });
    renderFeeds();
    const row = rowOf(await screen.findByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP');
    expect(within(row).getByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeDisabled();
    expect(row.textContent).toContain('Credentials qfeeds have no field api_token: add it to them to use this feed');
    expect(row.textContent).not.toContain('Signs in');
    fireEvent.click(within(row).getByRole('button', { name: 'See credentials' }));
    expect(await screen.findByRole('tab', { name: 'Credentials', selected: true })).toBeInTheDocument();
  });

  it('adds a group as a new list beside a list of its name that has none of its feeds', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'PRI1', feeds: [], entries: '192.0.2.1\n' }) });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(within(section('PRI1')).queryByRole('button', { name: 'Open list PRI1' })).toBeNull();
    fireEvent.click(within(section('PRI1')).getByRole('button', { name: 'Add as list' }));
    const drawer = await screen.findByRole('dialog');
    // The group's name is taken, so the new list has none yet.
    expect(within(drawer).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('');
  });

  it('opens the list made of a group, also while other feeds of the group can be added', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, name: 'PRI1' }) });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    // In the group's head, and in the row of the feed that the list has.
    expect(within(section('PRI1')).getAllByRole('button', { name: 'Open list PRI1' })).toHaveLength(2);
    expect(within(section('PRI1')).queryByRole('button', { name: 'Add as list' })).toBeNull();
    expect(within(section('PRI1')).getByRole('button', { name: 'Add CINS_army' })).toBeEnabled();
  });

  it('holds back a feed whose name a list has', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, feeds: [{ name: 'CINS_army', source: 'https://mine.example/cins.txt', format: 'auto', state: 'enabled' }] }) });
    renderFeeds();
    const row = rowOf(await screen.findByRole('table', { name: 'Feeds of PRI1' }), 'CINS_army');
    expect(within(row).getByRole('button', { name: 'Add CINS_army' })).toBeDisabled();
    expect(row.textContent).toContain('List Mine has a feed named CINS_army');
  });

  it('shows a viewer the catalog and the lists, and offers no change', async () => {
    routes();
    renderFeeds(['configuration.read']);
    const pri1 = await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(screen.queryByRole('button', { name: 'Add as list' })).toBeNull();
    expect(within(pri1).queryByRole('button', { name: /^Add / })).toBeNull();
    expect(screen.queryByText(/Adding a feed or a group/)).toBeNull();
    expect(screen.getByText("Known feeds from pfBlockerNG's catalog, in groups, and the lists that have them.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Credentials' }));
    expect((await screen.findByRole('table', { name: 'Providers that need an account' })).textContent).toContain('None saved');
    expect(screen.queryByText(/add its credentials/)).toBeNull();
  });

  it('opens on the Credentials tab when a link asks for it', async () => {
    routes();
    renderFeeds(allCaps, '/pfblockerng/feeds?tab=credentials');
    expect(await screen.findByRole('table', { name: 'Providers that need an account' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Credentials' })).toHaveAttribute('aria-selected', 'true');
  });

  it('keeps the lists and credentials when the catalog cannot be read', async () => {
    routes({ '/api/v1/pfblockerng/catalog': jsonResponse(503, { error: { code: 'CATALOG_UNAVAILABLE', message: 'The catalog of known feeds cannot be read. Lists can still be added by hand.' } }) });
    renderFeeds();
    expect(await screen.findByText(/The catalog of known feeds cannot be read/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Credentials' }));
    expect(await screen.findByRole('button', { name: 'Add credentials' })).toBeInTheDocument();
    expect(screen.getByRole('alert', { name: 'The catalog of known feeds is unavailable' })).toBeInTheDocument();
  });

  it('keeps a stored field named __proto__, and takes a new value of blanks as typed', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
    let body: { secrets?: object } = {};
    routes({
      '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'Vendor', secrets: JSON.parse('{"__proto__":' + JSON.stringify(key) + '}') }, version: '4' }] },
      'PUT /api/v1/config/pfblockerng/credentials/fcr_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: { id: 'fcr_1', name: 'Vendor', secrets: {} }, version: '5' }); },
    });
    renderFeeds();
    fireEvent.click(await screen.findByRole('tab', { name: 'Credentials' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Edit Vendor' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Add field' }));
    fireEvent.change(within(dialog).getByRole('textbox', { name: 'Name of field 2' }), { target: { value: 'pad' } });
    fireEvent.change(within(dialog).getByLabelText('Value of field 2'), { target: { value: '  ' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body.secrets).toBeDefined());
    expect(Object.hasOwn(body.secrets!, '__proto__')).toBe(true);
    expect(body.secrets).toMatchObject({ pad: { set: '  ' } });
  });

  it('keeps credentials a list uses and their stored values on an edit, and holds the fields while a save runs', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
    const lost = { ...key, secret: 'pfb_credential_2', isSet: false, unresolved: true };
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, name: 'Drop', feeds: [{ ...isc.feeds![0], credential: 'fcr_1' }] }),
      '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'Vendor', secrets: { key, token: lost } }, version: '4' }] },
      'PUT /api/v1/config/pfblockerng/credentials/fcr_1': () => new Promise<Response>(() => {}),
    });
    const fetch = vi.mocked(globalThis.fetch);
    renderFeeds();
    fireEvent.click(await screen.findByRole('tab', { name: 'Credentials' }));
    expect(await screen.findByRole('button', { name: 'Delete Vendor' })).toBeDisabled();
    expect(screen.getByText('Drop (IPv4)')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Edit Vendor' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(dialog).getByLabelText('Value of field 1')).toBeDisabled());
    const put = fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ name: 'Vendor', secrets: { key: {}, token: {} } });
  });
});
