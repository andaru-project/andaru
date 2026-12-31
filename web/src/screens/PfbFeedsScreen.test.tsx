import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Link, MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { PfbFeed, PfbIPList, PfbStatus } from '../pfblockerng';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import { setTimeZone } from '../timezone';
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
        { provider: 'Internet Storm Center', website: 'https://isc.sans.edu/', variants: [{ id: 'id-isc', name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt' }] },
        { provider: 'Gone', discontinued: true, variants: [{ id: 'id-gone', name: 'Gone', source: 'https://gone.example/list.txt' }] },
        { provider: 'Q-Feeds', variants: [{ id: 'id-q', name: 'QFeeds_Malware_IP', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds', info: [{ text: { i18n: 'info.daily' } }] }] },
        { provider: 'CINS Army', variants: [{ id: 'id-cins', name: 'CINS_army', source: 'https://cinsscore.com/list/ci-badguys.txt' }] },
      ],
    },
    { name: 'VPN_4', description: { i18n: 'group.vpn' }, action: 'deny', discontinued: true, feeds: [{ provider: 'Ejrv', discontinued: true, variants: [{ id: 'id-ejrv', name: 'Ejrv_VPN', source: 'https://ejrv.example/vpn.txt' }] }] },
    { name: 'HoneyPot', description: { i18n: 'group.honeypot' }, action: 'deny', feeds: [{ provider: 'Project Honey Pot', variants: [{ id: 'id-honey', name: 'HoneyPot_IPs', source: 'https://www.projecthoneypot.org/list.php', script: 'ip_pre_pfB_ProjectHoneyPot.star' }] }] },
    { name: 'NEW_GROUP', description: { i18n: 'group.new' }, action: 'permit', feeds: [{ provider: 'Somebody', variants: [{ id: 'id-some', name: 'Some', source: 'https://some.example/a.txt' }] }] },
  ],
  ipv6: [],
  credentials: { qfeeds: { label: { i18n: 'cred.qfeeds' }, register: 'https://qfeeds.com/register', fields: [{ id: 'api_token', label: { i18n: 'cred.token' } }] } },
  i18n: { en: {
    'group.pri1': 'The first tier.', 'group.vpn': 'VPN providers.', 'group.honeypot': 'Honey pots.', 'group.new': 'Something new.',
    'info.false': 'May block by mistake.', 'info.hourly': 'Updates each hour.', 'info.daily': 'Community data refreshes daily.',
    'cred.qfeeds': 'Q-Feeds', 'cred.token': 'API token',
  } },
};

const feed: PfbFeed = { id: 'id-isc', name: 'isc', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://isc.sans.edu/block.txt', format: 'auto' };
const saved = (...feeds: PfbFeed[]) => ({ ...empty, items: feeds.map((value) => ({ value, version: '3' })) });
const has = (...refs: string[]): PfbIPList['entries'] => refs.map((ref) => ({ kind: 'feed', ref, enabled: true }));
const isc: PfbIPList = { id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: has('id-isc') };

function renderFeeds(caps = allCaps, path = '/pfblockerng/feeds') {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter initialEntries={[path]}><PfbFeedsScreen api={api} session={session(caps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
}

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/pfblockerng/ipLists': ordered(isc),
  '/api/v1/config/pfblockerng/ipFeeds': saved(feed),
  '/api/v1/config/pfblockerng/scripts': empty,
  '/api/v1/config/pfblockerng/credentials': empty,
  '/api/v1/pfblockerng/catalog': catalog,
  '/api/v1/pfblockerng/status': { feeds: [], failures: [] },
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

const section = (name: string) => screen.getByRole('region', { name });
const rowOf = (table: HTMLElement, name: string) => within(table).getByText(name).closest('tr')!;

describe('PfbFeedsScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => { vi.unstubAllGlobals(); setTimeZone('local'); });

  it('shows the groups, which feeds are there by their ID, and which are discontinued', async () => {
    const fetched = routes();
    renderFeeds();
    const pri1 = await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(fetched.mock.calls.map(([url]) => String(url))).toContain('/api/v1/pfblockerng/catalog?locale=en');
    expect(section('PRI1').textContent).toContain('The first tier.Warning May block by mistake.');
    expect(within(section('PRI1')).getByText('May block by mistake.')).toHaveClass('warning-text');
    expect(within(section('PRI1')).getByText('Updates each hour.').closest('details')).toHaveTextContent('More about PRI1');
    expect(section('PRI1').textContent).toContain('For a new group:DenyEvery hour');
    expect(section('NEW_GROUP').textContent).toContain('Something new.');
    expect(within(section('NEW_GROUP')).getByText('Permit')).toBeInTheDocument();
    const found = rowOf(pri1, 'ISC_Block');
    expect(within(found).getByRole('button', { name: 'Open group Mine' })).toBeInTheDocument();
    expect(within(found).getByRole('link', { name: 'Internet Storm Center' })).toHaveAttribute('href', 'https://isc.sans.edu/');
    // A feed that is there is edited, under the name it was given, and not added again.
    expect(within(found).queryByRole('button', { name: 'Add ISC_Block' })).toBeNull();
    expect(within(found).getByRole('button', { name: 'Edit isc' })).toBeInTheDocument();
    // One that cannot be added says why, in words that anybody gets.
    const gone = within(pri1).getByText('Cannot be added: discontinued').closest('tr')!;
    expect(gone.textContent).toContain('GoneDiscontinued');
    expect(within(gone).queryByRole('button', { name: 'Add Gone' })).toBeNull();
    expect(rowOf(screen.getByRole('table', { name: 'Feeds of HoneyPot' }), 'HoneyPot_IPs').textContent).toContain('Needs script ip_pre_pfB_ProjectHoneyPot.star');
    // A group the provider stopped, and one with nothing that can be added, cannot be added.
    expect(within(section('VPN_4')).queryByRole('button', { name: 'Add group' })).toBeNull();
    expect(section('VPN_4').textContent).toContain('Nothing to add: its feeds are discontinued');
    // Its feeds are closed until asked for, or while the filter finds one.
    expect(screen.queryByRole('table', { name: 'Feeds of VPN_4' })).toBeNull();
    fireEvent.click(within(section('VPN_4')).getByRole('button', { name: 'Feeds of VPN_4', expanded: false }));
    expect(await screen.findByRole('table', { name: 'Feeds of VPN_4' })).toBeInTheDocument();
    fireEvent.click(within(section('VPN_4')).getByRole('button', { name: 'Feeds of VPN_4', expanded: true }));
    await waitFor(() => expect(screen.queryByRole('table', { name: 'Feeds of VPN_4' })).toBeNull());
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter' }), { target: { value: 'ejrv' } });
    expect(await screen.findByRole('table', { name: 'Feeds of VPN_4' })).toBeInTheDocument();
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter' }), { target: { value: 'cins' } });
    expect(section('PRI1').textContent).toContain('Showing 1 of 4 feeds');
    expect(within(section('PRI1')).getByRole('button', { name: 'Add group' })).toBeEnabled();
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter' }), { target: { value: 'honey' } });
    expect(screen.queryByRole('table', { name: 'Feeds of PRI1' })).toBeNull();
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6' }));
    expect(await screen.findByText('No IPv6 feeds in the feeds catalog')).toBeInTheDocument();
  });

  describe('finding a feed of your own', () => {
    const own: PfbFeed = { ...feed, id: 'id-own', name: 'own', description: 'Bad hosts', source: 'https://lists.example/a.txt' };
    const typed: PfbFeed = { id: 'id-typed', name: 'typed', family: 'ipv6', kind: 'custom', text: '2001:db8::7\nexample.com' };
    const failing = { core: true, feeds: [], failures: [{ kind: 'feed', id: 'id-own', name: 'own', family: 'ipv4', since: null, reason: null }] };
    const lost = 'The linked feed is no longer in your saved settings.';
    const namesShown = () => within(screen.getByRole('table', { name: 'Your feeds' })).getAllByRole('row').slice(1).map((row) => row.querySelector('p')!.textContent);
    const mine = { '/api/v1/config/pfblockerng/ipFeeds': saved(feed, own, { ...feed, id: 'id-six', name: 'six', family: 'ipv6' }, typed), '/api/v1/pfblockerng/status': failing };

    it('filters by name, description and address, and by failure', async () => {
      routes(mine);
      renderFeeds();
      const filter = await screen.findByRole('textbox', { name: 'Filter your feeds' });
      expect(namesShown()).toEqual(['isc', 'own']);
      expect(screen.queryByText(lost)).toBeNull();
      for (const text of ['OWN', 'bad hosts', 'lists.example', 'hosts own']) {
        fireEvent.change(filter, { target: { value: text } });
        expect(namesShown()).toEqual(['own']);
      }
      const said = within(section('Your feeds')).getByRole('status');
      expect(said).toHaveTextContent('Showing 1 of 2 feeds');
      // The catalog has a filter of its own.
      expect(screen.getByRole('table', { name: 'Feeds of PRI1' })).toBeInTheDocument();
      fireEvent.change(filter, { target: { value: 'nothing' } });
      expect(said).toHaveTextContent('None of your IPv4 feeds matches the filter.');
      fireEvent.change(filter, { target: { value: '' } });
      expect(said).toBeEmptyDOMElement();
      // One that every feed matches says so too.
      fireEvent.change(filter, { target: { value: 'https' } });
      expect(said).toHaveTextContent('Showing 2 of 2 feeds');
      fireEvent.change(filter, { target: { value: '' } });
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Failed only' }));
      expect(namesShown()).toEqual(['own']);
      fireEvent.change(filter, { target: { value: 'isc' } });
      expect(said).toHaveTextContent('No failed IPv4 feed matches the filter.');
    });

    it('finds a predefined feed by the address that the catalog has for it now', async () => {
      routes({ ...mine, '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, source: 'https://old.example/block.txt' }, own) });
      renderFeeds();
      await screen.findByRole('table', { name: 'Feeds of PRI1' });
      fireEvent.change(screen.getByRole('textbox', { name: 'Filter your feeds' }), { target: { value: 'isc.sans.edu' } });
      expect(namesShown()).toEqual(['isc']);
    });

    it('offers "Failed only" only to whom may read what failed', async () => {
      const fetched = routes(mine);
      renderFeeds(['configuration.read']);
      expect(await screen.findByRole('textbox', { name: 'Filter your feeds' })).toBeInTheDocument();
      expect(screen.queryByRole('checkbox', { name: 'Failed only' })).toBeNull();
      expect(fetched.mock.calls.filter(([url]) => String(url).includes('/pfblockerng/status'))).toHaveLength(0);
    });

    it.each([
      ['Core does not answer', () => jsonResponse(200, { ...failing, core: false })],
      ['the state cannot be read', () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No state.' } })],
    ])('drops "Failed only" when %s: what it knew may be old', async (_, broken) => {
      let answer = () => jsonResponse(200, { core: true, feeds: [], failures: [] });
      routes({ ...mine, '/api/v1/pfblockerng/status': () => answer() });
      renderFeeds();
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Failed only' }));
      expect(within(section('Your feeds')).getByRole('status')).toHaveTextContent('None of your IPv4 feeds failed.');
      answer = broken;
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      await waitFor(() => expect(screen.queryByRole('checkbox', { name: 'Failed only' })).toBeNull());
      expect(namesShown()).toEqual(['isc', 'own']);
    });

    it('opens on the tab of the linked feed also when its family is another now, and again on the way back', async () => {
      routes(mine);
      const api = new ApiClient('');
      render(<MemoryRouter initialEntries={['/pfblockerng/feeds']}><Link to="/pfblockerng/feeds?family=ipv4#feed-id-six">six</Link><Link to="/pfblockerng/feeds">menu</Link><PfbFeedsScreen api={api} session={session(allCaps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
      await screen.findByRole('table', { name: 'Your feeds' });
      fireEvent.click(screen.getByRole('link', { name: 'six' }));
      await waitFor(() => expect(namesShown()).toEqual(['six', 'typed']));
      expect(screen.queryByText(lost)).toBeNull();
      // Another tab may be chosen while the address names the feed.
      fireEvent.click(screen.getByRole('tab', { name: 'IPv4' }));
      await waitFor(() => expect(namesShown()).toEqual(['isc', 'own']));
      fireEvent.click(screen.getByRole('link', { name: 'menu' }));
      fireEvent.click(screen.getByRole('link', { name: 'six' }));
      await waitFor(() => expect(namesShown()).toEqual(['six', 'typed']));
    });

    it('opens on the tab of the feed that a link names, and marks it', async () => {
      routes(mine);
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv6#feed-id-six');
      const row = rowOf(await screen.findByRole('table', { name: 'Your feeds' }), 'six');
      expect(screen.getByRole('tab', { name: 'IPv6' })).toHaveAttribute('aria-selected', 'true');
      expect(row).toHaveAttribute('id', 'feed-id-six');
      expect(within(screen.getByRole('table', { name: 'Your feeds' })).getAllByRole('row').filter((r) => r.hasAttribute('aria-current'))).toEqual([row]);
      expect(screen.queryByText(lost)).toBeNull();
    });

    it('finds what a Custom List holds, and says when no feed of the tab failed', async () => {
      routes(mine);
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv6');
      const filter = await screen.findByRole('textbox', { name: 'Filter your feeds' });
      for (const text of ['2001:db8::7', 'example.com']) {
        fireEvent.change(filter, { target: { value: text } });
        expect(namesShown()).toEqual(['typed']);
      }
      fireEvent.change(filter, { target: { value: '' } });
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Failed only' }));
      expect(within(section('Your feeds')).getByRole('status')).toHaveTextContent('None of your IPv6 feeds failed.');
    });

    it('keeps the filter when the menu leads to the page that is open', async () => {
      const fetched = routes(mine);
      const api = new ApiClient('');
      render(<MemoryRouter initialEntries={['/pfblockerng/feeds']}><Link to="/pfblockerng/feeds">menu</Link><PfbFeedsScreen api={api} session={session(allCaps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
      fireEvent.change(await screen.findByRole('textbox', { name: 'Filter your feeds' }), { target: { value: 'isc' } });
      const read = fetched.mock.calls.length;
      fireEvent.click(screen.getByRole('link', { name: 'menu' }));
      expect(namesShown()).toEqual(['isc']);
      expect(fetched.mock.calls.length).toBe(read);
    });

    it('does not call the linked feed gone after it was deleted here', async () => {
      let feeds = saved(feed, own);
      const fetched = routes({ ...mine, '/api/v1/config/pfblockerng/ipFeeds': () => jsonResponse(200, feeds), 'DELETE /api/v1/config/pfblockerng/ipFeeds/id-own': () => { feeds = saved(feed); return new Response(null, { status: 204 }); } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv4#feed-id-own');
      fireEvent.click(await screen.findByRole('button', { name: 'Delete own' }));
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete feed' })).getByRole('button', { name: 'Delete feed' }));
      await waitFor(() => expect(namesShown()).toEqual(['isc']));
      expect(fetched.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(1);
      expect(screen.queryByText(lost)).toBeNull();
    });

    it('says why the linked feed was not deleted, also when its family is another now', async () => {
      routes({ ...mine, 'DELETE /api/v1/config/pfblockerng/ipFeeds/id-six': () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Try again.' } }) });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv4#feed-id-six');
      fireEvent.click(await screen.findByRole('button', { name: 'Delete six' }));
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete feed' })).getByRole('button', { name: 'Delete feed' }));
      expect(await screen.findByText('Try again.')).toBeInTheDocument();
      expect(namesShown()).toEqual(['six', 'typed']);
    });

    it('keeps the linked feed marked when another is deleted', async () => {
      let feeds = saved(feed, own);
      routes({ ...mine, '/api/v1/config/pfblockerng/ipLists': ordered(), '/api/v1/config/pfblockerng/ipFeeds': () => jsonResponse(200, feeds), 'DELETE /api/v1/config/pfblockerng/ipFeeds/id-own': () => { feeds = saved(feed); return new Response(null, { status: 204 }); } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv4#feed-id-isc');
      fireEvent.click(await screen.findByRole('button', { name: 'Delete own' }));
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete feed' })).getByRole('button', { name: 'Delete feed' }));
      await waitFor(() => expect(namesShown()).toEqual(['isc']));
      expect(rowOf(screen.getByRole('table', { name: 'Your feeds' }), 'isc')).toHaveAttribute('aria-current', 'true');
    });

    it('says so when the feed that a link names is gone, where the link leads', async () => {
      routes(mine);
      renderFeeds(allCaps, '/pfblockerng/feeds?family=ipv4#feed-id-lost');
      expect((await screen.findByText(lost)).closest('#feed-id-lost')).not.toBeNull();
      expect(namesShown()).toEqual(['isc', 'own']);
    });
  });

  it('gives the action of a group no color of a state', async () => {
    routes();
    renderFeeds();
    expect((await screen.findAllByText('Deny')).map(badgeColor)).toEqual(['gray', 'gray', 'gray']);
    expect(badgeColor(screen.getByText('Permit'))).toBe('gray');
  });

  it('shows every feed that is there: what it is, how it updates, its state and its lists', async () => {
    const status = { feeds: [{ id: 'id-isc', checkedAt: '2026-12-21T08:00:00Z' }], failures: [{ kind: 'feed', id: 'id-own', name: 'own', family: 'ipv4', since: '2026-12-20T08:00:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.hostUnknown' } }] } as unknown as PfbStatus;
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'Off', enabled: false }, { ...isc, id: 'ipl_3', name: 'Without', entries: [{ kind: 'feed', ref: 'id-isc', enabled: false }] }),
      '/api/v1/config/pfblockerng/ipFeeds': saved(feed, { ...feed, id: 'id-own', name: 'own', state: 'hold', skipCertificateCheck: true }, { ...feed, id: 'id-version', name: 'version', catalogFeed: 'id-isc', skipCertificateCheck: true, allowOldTls: true },
        { id: 'id-names', name: 'names', family: 'ipv4', kind: 'custom', text: 'example.com', update: { every: 'weekly' } }, { id: 'id-typed', name: 'typed', family: 'ipv4', kind: 'custom', text: '192.0.2.1' }, { ...feed, id: 'id-six', name: 'six', family: 'ipv6' }),
      '/api/v1/pfblockerng/status': status,
    });
    renderFeeds();
    const table = await screen.findByRole('table', { name: 'Your feeds' });
    await waitFor(() => expect(rowOf(table, 'isc').textContent).toContain('iscPredefined'));
    expect(within(table).getAllByRole('row').slice(1).map((row) => row.querySelector('p')!.textContent)).toEqual(['isc', 'names', 'own', 'typed', 'version']);
    await waitFor(() => expect(rowOf(table, 'isc').textContent).toContain('DailyLast checked 2026-12-21 08:00'));
    expect(rowOf(table, 'isc').textContent).toContain('MineOffGroup offWithoutFeed off');
    // The state stands beside the name on a phone too, where the styles show it.
    expect(within(rowOf(table, 'own')).getAllByText('Failed').map((b) => b.closest('.narrow-only') !== null)).toEqual([true, false]);
    // A list has any name, so it stands on a line of its own.
    expect(within(rowOf(table, 'isc')).getByRole('button', { name: 'Open group Mine' }).closest('td')).not.toHaveClass('beside');
    expect(within(rowOf(table, 'own')).getByText('In no group')).toBeInTheDocument();
    expect(rowOf(table, 'own').textContent).toMatch(/ownFailedOwn feedDownload onceNo certificate checkFailed.*2026-12-20.*The name of the server did not resolve\.In no group/);
    expect(within(rowOf(table, 'own')).getByRole('link', { name: 'pfBlockerNG › Update' })).toHaveAttribute('href', '/pfblockerng/update');
    expect(rowOf(table, 'version').textContent).toContain('Own versionDailyNo certificate checkTLS 1.0 and 1.1 allowed');
    // What it says of the feed has the width of a phone, so its lists are not beside it.
    expect(rowOf(table, 'version').querySelector('.beside')).toBeNull();
    expect(rowOf(table, 'names').textContent).toContain('namesCustom ListWeekly');
    expect(rowOf(table, 'typed').textContent).toContain('typedCustom ListNothing to update');
    // The predefined feed names its own version beside it, and each can be edited.
    const known = rowOf(screen.getByRole('table', { name: 'Feeds of PRI1' }), 'ISC_Block');
    expect(within(known).getByRole('button', { name: 'Edit isc' })).toHaveTextContent('Edit isc');
    expect(within(known).getByRole('button', { name: 'Edit version' })).toHaveTextContent('Edit version');
    // One that lists have is not deleted: the dialog says which, without a way to delete.
    fireEvent.click(within(rowOf(table, 'isc')).getByRole('button', { name: 'Delete isc' }));
    const ask = await screen.findByRole('dialog', { name: 'Delete feed' });
    expect(ask).toHaveTextContent('Groups have this feed: Mine, Off, and Without. Remove it from those groups first.');
    expect(within(ask).queryByRole('button', { name: 'Delete feed' })).toBeNull();
  });

  it('shows the feeds without their state when the state cannot be read, says so, and reads it again', async () => {
    let answer: (response: Response) => void = () => {};
    let again = false;
    routes({ '/api/v1/pfblockerng/status': () => (again ? new Promise<Response>((resolve) => { answer = resolve; }) : jsonResponse(500, { error: { code: 'INTERNAL', message: 'No state.' } })) });
    renderFeeds();
    expect(await screen.findByRole('table', { name: 'Your feeds' })).toBeInTheDocument();
    expect(await screen.findByRole('alert', { name: 'The state of the feeds is unavailable' })).toHaveTextContent('No state.');
    const refresh = screen.getByRole('button', { name: 'Refresh' });
    await waitFor(() => expect(refresh).toBeEnabled());
    again = true;
    fireEvent.click(refresh);
    // The feeds and the catalog are there again; the button still waits for the state.
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(refresh).toBeDisabled();
    answer(jsonResponse(200, { feeds: [], failures: [] }));
    await waitFor(() => expect(refresh).toBeEnabled());
    expect(screen.queryByRole('alert', { name: 'The state of the feeds is unavailable' })).toBeNull();
  });

  it('does not offer lists that are not there', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, id: 'ipl_6', name: 'Six', family: 'ipv6', entries: [] }) });
    renderFeeds();
    fireEvent.click(await screen.findByRole('button', { name: 'Add CINS_army' }));
    expect(await screen.findByRole('menuitem', { name: 'To a new group' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'To existing groups' })).toBeNull();
  });

  it('deletes a feed that no group has, once asked', async () => {
    const fetched = routes({ '/api/v1/config/pfblockerng/ipLists': ordered(), 'DELETE /api/v1/config/pfblockerng/ipFeeds/id-isc': () => new Response(null, { status: 204 }) });
    renderFeeds();
    fireEvent.click(await screen.findByRole('button', { name: 'Delete isc' }));
    const deletes = () => fetched.mock.calls.filter(([, init]) => init?.method === 'DELETE');
    const ask = await screen.findByRole('dialog', { name: 'Delete feed' });
    expect(deletes()).toHaveLength(0);
    fireEvent.click(within(ask).getByRole('button', { name: 'Delete feed' }));
    await waitFor(() => expect(deletes()).toHaveLength(1));
    expect(new Headers(deletes()[0][1]?.headers).get('If-Match')).toBe('"id-isc.3"');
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
    expect(within(row).queryByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeNull();
    expect(row.textContent).toContain('Cannot be added until its credential set is complete');
    fireEvent.click(within(row).getByRole('button', { name: 'Add a credential set for Q-Feeds' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credential set' });
    expect(modal.textContent).toContain('The fields Q-Feeds asks for');
    expect(within(modal).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('qfeeds');
    await waitFor(() => expect(within(modal).getByLabelText('Value of API token')).toHaveFocus());
    fireEvent.change(within(modal).getByLabelText('Value of API token'), { target: { value: 's3cret' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'qfeeds', description: 'Q-Feeds', secrets: { api_token: { set: 's3cret' } } }));
    // The page reads the credentials again, and the feed can be added.
    await waitFor(() => expect(within(rowOf(screen.getByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP')).getByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeEnabled());
  });

  it('says of a feed\'s chosen variant what it needs, and why a group cannot be added', async () => {
    const variant = (id: string, name: string, credential?: string) => ({ id, name, source: `https://bambenek.example/${name}`, credential });
    routes({ '/api/v1/pfblockerng/catalog': { ...catalog, ipv4: [{ name: 'PRI3', description: { i18n: 'group.new' }, action: 'deny', feeds: [{ provider: 'Bambenek', variants: [variant('id-a', 'BBC_C2'), variant('id-b', 'BBC_C2_Agr', 'qfeeds')] }] }] } });
    renderFeeds();
    const row = within(await screen.findByRole('table', { name: 'Feeds of PRI3' })).getAllByRole('row')[1];
    expect(within(section('PRI3')).getByRole('button', { name: 'Add group' })).toBeEnabled();
    fireEvent.change(within(row).getByRole('combobox', { name: 'Feed of Bambenek' }), { target: { value: '1' } });
    expect(row.textContent).toContain('Needs an account with Q-Feeds');
    expect(within(section('PRI3')).queryByRole('button', { name: 'Add group' })).toBeNull();
    expect(section('PRI3').textContent).toContain('Nothing to add until a credential set is saved');
  });

  it('adds a group as a new group, with the feeds that are not there yet, and names those left out', async () => {
    let body: { operations?: Array<{ value: Record<string, unknown> }> } = {};
    routes({ 'POST /api/v1/config/changes': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { savedVersion: '9', results: [] }); } });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    fireEvent.click(within(section('PRI1')).getByRole('button', { name: 'Add group' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('PRI1');
    expect(within(drawer).getByRole('status', { name: 'Not saved yet' }).textContent).toContain('Left out until their credential set is saved: QFeeds_Malware_IP.');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(body.operations).toHaveLength(2));
    // The feed that is there is used as it is; only the other is made.
    expect(body.operations![0]).toMatchObject({ op: 'create', collection: 'pfblockerng.ipFeeds', value: { id: 'id-cins', name: 'CINS_army', update: { every: '1h' } } });
    expect(body.operations![1]).toMatchObject({ op: 'create', collection: 'pfblockerng.ipLists', value: { name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', entries: has('id-isc', 'id-cins') } });
  });

  it('adds a predefined feed to lists that are there, in one save', async () => {
    let body: { operations?: Array<{ value: Record<string, unknown> }> } = {};
    routes({ 'POST /api/v1/config/changes': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { savedVersion: '9', results: [] }); } });
    renderFeeds();
    fireEvent.click(within(rowOf(await screen.findByRole('table', { name: 'Feeds of HoneyPot' }), 'HoneyPot_IPs')).getByRole('button', { name: 'Add HoneyPot_IPs' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'To existing groups' }));
    const drawer = await screen.findByRole('dialog', { name: 'Add IPv4 feed' });
    expect(within(drawer).getByText('A predefined feed')).toBeInTheDocument();
    expect(within(drawer).getByRole('textbox', { name: 'Pre-process script' })).toHaveValue('ip_pre_pfB_ProjectHoneyPot.star');
    await waitFor(() => expect(within(drawer).getByRole('textbox', { name: /^Name/ })).toHaveFocus());
    fireEvent.click(within(drawer).getByRole('combobox', { name: 'In groups' }));
    fireEvent.click(await screen.findByRole('option', { name: 'Mine' }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save feed' }));
    await waitFor(() => expect(body.operations).toHaveLength(2));
    expect(body.operations![0]).toMatchObject({ op: 'create', value: { id: 'id-honey', name: 'HoneyPot_IPs', script: 'ip_pre_pfB_ProjectHoneyPot.star' } });
    expect(body.operations![1]).toMatchObject({ op: 'replace', id: 'ipl_1', value: { entries: has('id-isc', 'id-honey') } });
  });

  it('holds back a feed whose credentials lack a field it signs in with, and points to them', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, version: '1' };
    routes({ '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'qfeeds', secrets: { key } }, version: '1' }] } });
    renderFeeds();
    const row = rowOf(await screen.findByRole('table', { name: 'Feeds of PRI1' }), 'QFeeds_Malware_IP');
    expect(within(row).queryByRole('button', { name: 'Add QFeeds_Malware_IP' })).toBeNull();
    expect(row.textContent).toContain('The credential set qfeeds has no field api_token: add it there to use this feed');
    expect(row.textContent).not.toContain('Signs in');
    fireEvent.click(within(row).getByRole('button', { name: 'See credential set' }));
    expect(await screen.findByRole('tab', { name: 'Credentials', selected: true })).toBeInTheDocument();
  });

  it('keeps the buttons of a saved feed beside its name when the catalog holds it back, and labels its lists', async () => {
    routes({ '/api/v1/config/pfblockerng/ipFeeds': saved(feed, { ...feed, id: 'id-gone', name: 'Gone' }), '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, entries: has('id-gone') }) });
    renderFeeds();
    const table = await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(within(table).getByRole('button', { name: 'Edit Gone' }).closest('td')).toHaveClass('row-actions');
    expect(within(table).getByRole('button', { name: 'Open group Mine' }).closest('td')).toHaveClass('labelled');
    // None alone would read as if the feed's name were a list.
    expect(rowOf(table, 'ISC_Block').textContent).toContain('iscIn no group');
    expect(within(rowOf(table, 'CINS_army')).getByText('None').closest('td')).toHaveClass('labelled');
    // One that is not saved has a sentence there, which needs the width of the row.
    expect(within(rowOf(table, 'QFeeds_Malware_IP')).getByRole('button', { name: 'Add a credential set for Q-Feeds' }).closest('td')).not.toHaveClass('row-actions');
  });

  it('says None for a saved feed in no group, and In no group where a feed\'s name stands above it', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, id: 'id-cins', name: 'CINS_army' }, { ...feed, name: 'ISC_Block' }, { ...feed, id: 'copy', name: 'Copy', catalogFeed: 'id-isc' }),
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, entries: [] }),
    });
    renderFeeds();
    const table = await screen.findByRole('table', { name: 'Feeds of PRI1' });
    const inLists = (edit: string) => within(table).getByRole('button', { name: edit }).closest('tr')!.querySelector('[data-label="In groups"]')!.textContent;
    expect(inLists('Edit CINS_army')).toBe('None');
    expect(inLists('Edit Copy')).toBe('ISC_BlockIn no groupCopyIn no group');
  });

  it('adds a group as a new group beside a list of its name that has none of its feeds', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'PRI1', entries: [] }) });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(within(section('PRI1')).queryByRole('button', { name: 'Open group PRI1' })).toBeNull();
    fireEvent.click(within(section('PRI1')).getByRole('button', { name: 'Add group' }));
    const drawer = await screen.findByRole('dialog');
    // The group's name is taken, so the new group has none yet.
    expect(within(drawer).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('');
  });

  it('opens the list made of a group, also while other feeds of the group can be added', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, name: 'PRI1' }) });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    // In the group's head, and in the row of the feed that the list has.
    expect(within(section('PRI1')).getAllByRole('button', { name: 'Open group PRI1' })).toHaveLength(2);
    expect(within(section('PRI1')).queryByRole('button', { name: 'Add group' })).toBeNull();
    expect(within(section('PRI1')).getByRole('button', { name: 'Add CINS_army' })).toBeEnabled();
  });

  it('opens the list made of a group whose feed was replaced there by a version of one\'s own', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, id: 'copy', name: 'My block', catalogFeed: 'id-isc' }),
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, name: 'PRI1', entries: has('copy') }),
    });
    renderFeeds();
    await screen.findByRole('region', { name: 'PRI1' });
    expect(within(section('PRI1')).queryByRole('button', { name: 'Add group' })).toBeNull();
    expect(within(section('PRI1')).getAllByRole('button', { name: 'Open group PRI1' })).toHaveLength(2);
  });

  it('takes your own version of a feed into a group\'s new group, and says so', async () => {
    let body: Partial<PfbIPList> = {};
    const mine: PfbFeed = { ...feed, id: 'copy', name: 'My_block', catalogFeed: 'id-isc' };
    routes({
      // The original is there too, and so are versions of feeds that cannot be added themselves, and one of the other family. Two feeds have
      // a second version, and one version has the name of its original, which is not there.
      '/api/v1/config/pfblockerng/ipFeeds': saved(feed, mine, { ...mine, id: 'copy-2', name: 'My_second' }, { ...mine, id: 'copy-gone', name: 'My_gone', catalogFeed: 'id-gone' }, { ...mine, id: 'copy-q', name: 'My_q', catalogFeed: 'id-q' }, { ...mine, id: 'copy-6', name: 'My_six', family: 'ipv6', catalogFeed: 'id-cins' }, { ...mine, id: 'copy-c', name: 'CINS_army', catalogFeed: 'id-cins' }, { ...mine, id: 'copy-c2', name: 'My_cins', catalogFeed: 'id-cins' }),
      'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, { value: body, version: '9' }); },
    });
    renderFeeds();
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    fireEvent.click(within(section('PRI1')).getByRole('button', { name: 'Add group' }));
    const drawer = await screen.findByRole('dialog');
    const notice = within(drawer).getByRole('status', { name: 'Not saved yet' });
    expect(notice).toHaveTextContent('Your own versions were added: My_block instead of ISC_Block, My_gone instead of Gone, My_q instead of QFeeds_Malware_IP, and CINS_army.');
    expect(notice).toHaveTextContent('You have more than one version of ISC_Block and CINS_army. To use another one, remove the one that was added and pick it below.');
    expect(notice).not.toHaveTextContent('Left out');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(body.entries).toBeDefined());
    expect(body).toMatchObject({ name: 'PRI1', entries: has('copy', 'copy-gone', 'copy-q', 'copy-c') });
  });

  describe('a feed with several variants', () => {
    const variant = (id: string, name: string) => ({ id, name, source: `https://bambenek.example/${name}` });
    const own: PfbFeed = { ...feed, id: 'copy', name: 'Mine_Agr', catalogFeed: 'id-b' };
    // What a new group of the group is made of, with the variant shown first.
    const added = async (feeds: PfbFeed[], choose?: string, add: () => void = () => fireEvent.click(within(section('PRI3')).getByRole('button', { name: 'Add group' }))) => {
      let body: Partial<PfbIPList> = {};
      let created: string[] = [];
      routes({
        '/api/v1/pfblockerng/catalog': { ...catalog, ipv4: [{ name: 'PRI3', description: { i18n: 'group.new' }, action: 'deny', feeds: [{ provider: 'Bambenek', variants: [variant('id-a', 'BBC_C2'), variant('id-b', 'BBC_C2_Agr')] }] }] },
        '/api/v1/config/pfblockerng/ipFeeds': saved(...feeds),
        'POST /api/v1/config/changes': (init: RequestInit) => {
          const values = JSON.parse(String(init.body)).operations.map((o: { value: { id: string } }) => o.value);
          body = values.pop();
          created = values.map((v: { id: string }) => v.id);
          return jsonResponse(200, { savedVersion: '9', results: [] });
        },
        // Without a feed to create, the list is saved alone.
        'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, { value: body, version: '9' }); },
      });
      renderFeeds();
      await screen.findByRole('table', { name: 'Feeds of PRI3' });
      const choice = screen.getByRole<HTMLSelectElement>('combobox', { name: 'Feed of Bambenek' });
      const shown = choice.selectedOptions[0].text;
      if (choose) fireEvent.change(choice, { target: { value: choose } });
      add();
      const drawer = await screen.findByRole('dialog');
      const notice = within(drawer).getByRole('status', { name: 'Not saved yet' }).textContent;
      fireEvent.click(within(drawer).getByRole('button', { name: 'Add group' }));
      await waitFor(() => expect(body.entries).toBeDefined());
      return { shown, notice, entries: body.entries, created };
    };

    it('shows the one first that you have your own version of, and adds that version', async () => {
      const { shown, notice, entries, created } = await added([own]);
      expect(created).toEqual([]);
      expect(shown).toBe('BBC_C2_Agr');
      expect(notice).toContain('Your own version was added: Mine_Agr instead of BBC_C2_Agr.');
      expect(notice).not.toContain('more than one version');
      expect(entries).toEqual(has('copy'));
    });

    it('shows the one of your own version also beside another that is there', async () => {
      expect(await added([{ ...feed, id: 'id-a', name: 'BBC_C2' }, own])).toMatchObject({ shown: 'BBC_C2_Agr', entries: has('copy') });
    });

    it('does not count the original as another version of your own', async () => {
      const { notice, entries } = await added([{ ...feed, id: 'id-b', name: 'BBC_C2_Agr' }, own]);
      expect(notice).toContain('Your own version was added: Mine_Agr instead of BBC_C2_Agr.');
      expect(notice).not.toContain('more than one version');
      expect(entries).toEqual(has('copy'));
    });

    it('shows the one that is there when you have no version of your own', async () => {
      expect(await added([{ ...feed, id: 'id-b', name: 'BBC_C2_Agr' }])).toMatchObject({ shown: 'BBC_C2_Agr', entries: has('id-b') });
    });

    it('adds the one that you choose', async () => {
      const { notice, entries, created } = await added([own], '0');
      expect(notice).not.toContain('Your own version');
      expect(entries).toEqual(has('id-a'));
      expect(created).toEqual(['id-a']);
    });

    it('adds the original from its row, which names it', async () => {
      const { entries, created } = await added([own], undefined, () => {
        fireEvent.click(screen.getByRole('button', { name: 'Add BBC_C2_Agr' }));
        fireEvent.click(screen.getByRole('menuitem', { name: 'To a new group' }));
      });
      expect(entries).toEqual(has('id-b'));
      expect(created).toEqual(['id-b']);
    });
  });

  it('shows a viewer the catalog and the lists, and offers no change', async () => {
    routes();
    renderFeeds(['configuration.read']);
    await screen.findByRole('table', { name: 'Feeds of PRI1' });
    expect(screen.queryByRole('button', { name: 'Add group' })).toBeNull();
    expect(screen.queryByRole('button', { name: /^(Add|Edit|Delete) / })).toBeNull();
    expect(await screen.findByRole('button', { name: 'View isc' })).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'View group Mine' })).toHaveLength(2);
    expect(screen.queryByRole('button', { name: 'Open group Mine' })).toBeNull();
    expect(screen.queryByText(/Adding a feed or a group/)).toBeNull();
    expect(screen.getByText("The feeds of the IP groups, and pfBlockerNG's feeds catalog.")).toBeInTheDocument();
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
    routes({ '/api/v1/pfblockerng/catalog': jsonResponse(503, { error: { code: 'CATALOG_UNAVAILABLE', message: 'The catalog of predefined feeds cannot be read. Lists can still be added by hand.' } }) });
    renderFeeds();
    expect(await screen.findByText(/The catalog of predefined feeds cannot be read/)).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Your feeds' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Credentials' }));
    expect(await screen.findByRole('button', { name: 'Add credential set' })).toBeInTheDocument();
    expect(screen.getByRole('alert', { name: 'The feeds catalog is unavailable' })).toBeInTheDocument();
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
      '/api/v1/config/pfblockerng/ipLists': ordered(isc),
      '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, credential: 'fcr_1' }),
      '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'Vendor', secrets: { key, token: lost } }, version: '4' }] },
      'PUT /api/v1/config/pfblockerng/credentials/fcr_1': () => new Promise<Response>(() => {}),
    });
    const fetch = vi.mocked(globalThis.fetch);
    renderFeeds();
    fireEvent.click(await screen.findByRole('tab', { name: 'Credentials' }));
    const row = (await screen.findByRole('button', { name: 'Delete Vendor' })).closest('tr')!;
    expect(within(row).getByText('key').closest('td')).toHaveClass('labelled');
    expect(within(row).getByText('isc (IPv4)').closest('td')).toHaveClass('labelled');
    fireEvent.click(screen.getByRole('button', { name: 'Delete Vendor' }));
    const ask = await screen.findByRole('dialog', { name: 'Delete credential set' });
    expect(ask).toHaveTextContent('isc (IPv4)');
    expect(within(ask).queryByRole('button', { name: 'Delete credential set' })).toBeNull();
    fireEvent.click(within(ask).getAllByRole('button', { name: 'Close' })[1]);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'Edit Vendor' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(dialog).getByLabelText('Value of field 1')).toBeDisabled());
    const put = fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ name: 'Vendor', secrets: { key: {}, token: {} } });
  });
});
