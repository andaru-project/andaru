import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Link, MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { PfbFeed, PfbIPList, PfbStatus } from '../pfblockerng';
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
  categories: {
    ip: [
      { id: 'cat.ip.attackers', label: { i18n: 'cat.attackers' }, description: { i18n: 'cat.attackers.about' } },
      { id: 'cat.ip.malware', label: { i18n: 'cat.malware' }, description: { i18n: 'cat.malware.about' } },
      { id: 'cat.ip.allow', label: { i18n: 'cat.allow' }, description: { i18n: 'cat.allow.about' } },
      { id: 'cat.ip.scanners', label: { i18n: 'cat.scanners' }, description: { i18n: 'cat.scanners.about' } },
    ],
    dnsbl: [],
  },
  ipv4: [
    { id: 'id-isc', name: 'Internet Storm Center', shortName: 'ISC_Block', categories: ['cat.ip.attackers'], website: 'https://isc.sans.edu/', source: 'https://isc.sans.edu/block.txt', every: '1h', method: 'honeypot', updateFrequency: 'PT1H', firstPublished: '2010-05', license: 'CC-BY-4.0', licenseUrl: 'https://isc.sans.edu/license', commercialUse: 'yes' },
    { id: 'id-gone', name: 'Gone', shortName: 'Gone', categories: ['cat.ip.attackers'], discontinued: true, source: 'https://gone.example/list.txt' },
    { id: 'id-q', name: 'Q-Feeds - Malware', shortName: 'QFeeds_Malware_IP', categories: ['cat.ip.malware'], source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds', license: 'custom', commercialUse: 'no', method: 'curated', updateFrequency: 'PT30M', firstPublished: '2009', firstPublishedUrl: 'https://qfeeds.com/about' },
    { id: 'id-cins', name: 'CINS Army', shortName: 'CINS_army', categories: ['cat.ip.attackers', 'cat.ip.malware'], source: 'https://cinsscore.com/list/ci-badguys.txt', every: '1h', includedIn: ['id-isc'], firstPublished: '< 2010', updateFrequency: 'irregular', info: [{ text: { i18n: 'info.false' }, warning: true }, { text: { i18n: 'info.hourly' } }] },
    { id: 'id-honey', name: 'Project Honey Pot', shortName: 'HoneyPot_IPs', categories: ['cat.ip.attackers'], alternativeOf: 'id-cins', experimental: true, source: 'https://www.projecthoneypot.org/list.php', script: 'ip_pre_pfB_ProjectHoneyPot.star' },
    { id: 'id-some', name: 'Somebody', shortName: 'Some', categories: ['cat.ip.allow'], permit: true, source: 'https://some.example/a.txt', method: 'compiled', updateFrequency: 'P1M' },
  ],
  ipv6: [], dnsbl: [],
  credentials: {
    qfeeds: { label: { i18n: 'cred.qfeeds' }, register: 'https://qfeeds.com/register', fields: [{ id: 'api_token', label: { i18n: 'cred.token' } }] },
    other: { label: { i18n: 'cred.other' }, fields: [{ id: 'key', label: { i18n: 'cred.token' } }] },
  },
  i18n: { en: {
    'cat.attackers': 'Attackers', 'cat.attackers.about': 'Hosts that attack.', 'cat.malware': 'Malware', 'cat.malware.about': 'Hosts of malware.',
    'cat.allow': 'Allow lists', 'cat.allow.about': 'Hosts to allow.', 'cat.scanners': 'Scanners', 'cat.scanners.about': 'Hosts that scan.',
    'info.false': 'May block by mistake.', 'info.hourly': 'Updates each hour.',
    'cred.qfeeds': 'Q-Feeds', 'cred.token': 'API token', 'cred.other': 'For domain names',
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
  '/api/v1/config/pfblockerng/dnsLists': { ...empty, version: '1' },
  '/api/v1/config/pfblockerng/dnsFeeds': empty,
  '/api/v1/config/pfblockerng/scripts': empty,
  '/api/v1/config/pfblockerng/credentials': empty,
  '/api/v1/pfblockerng/catalog': catalog,
  '/api/v1/pfblockerng/status': { feeds: [], failures: [] },
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

const section = (name: string) => screen.getByRole('region', { name });
// The table of a category, which is open once it was clicked.
async function category(name: string) {
  fireEvent.click(await screen.findByRole('button', { name: new RegExp(`^${name}`) }));
  return screen.findByRole('table', { name: `Feeds in ${name}` });
}
const searchBox = () => screen.findByRole('searchbox', { name: 'Search' });
// The names of the rows of a table of feeds.
const namesIn = (table: HTMLElement) => within(table).getAllByRole('row').slice(1).map((row) => row.querySelector('.mantine-Text-root')!.textContent.trim());
const found = () => within(section('Predefined feeds')).queryAllByRole('table').map((table) => [table.getAttribute('aria-label')!.replace('Feeds in ', ''), ...namesIn(table)]);
// What a save of several changes at once sends.
function changes() {
  const sent: { operations?: Array<{ op: string; id?: string; value: Record<string, unknown> }> } = {};
  routes({ 'POST /api/v1/config/changes': (init: RequestInit) => { Object.assign(sent, JSON.parse(String(init.body))); return jsonResponse(200, { savedVersion: '9', results: [] }); } });
  return sent;
}
const rowOf = (table: HTMLElement, name: string) => within(table).getByText(name).closest('tr')!;

describe('PfbFeedsScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => { vi.unstubAllGlobals(); setTimeZone('local'); });

  it('shows the feeds by what they block, each in all of its categories, with what is known of them', async () => {
    const fetched = routes();
    renderFeeds();
    const attackers = await category('Attackers');
    expect(fetched.mock.calls.map(([url]) => String(url))).toContain('/api/v1/pfblockerng/catalog?locale=en');
    // One that its provider stopped is not offered, and a category without feeds not shown.
    expect(namesIn(attackers)).toEqual(['CINS Army', 'Internet Storm Center', 'Project Honey Pot']);
    expect(namesIn(await category('Malware'))).toEqual(['CINS Army', 'Q-Feeds - Malware']);
    expect(screen.getByText('Hosts that attack.')).toBeInTheDocument();
    expect(screen.queryByText('Scanners')).toBeNull();
    expect(section('Predefined feeds')).toHaveTextContent('5 feeds');
    const cells = (name: string) => [...rowOf(attackers, name).querySelectorAll('td')].slice(1, -1).map((td) => td.textContent);
    expect(cells('Internet Storm Center')).toEqual(['Honeypots', 'Every hour', '2010-05', 'CC-BY-4.0', 'Allowed', 'Mine']);
    expect(cells('CINS Army')).toEqual(['Unknown', 'Irregular', 'Before 2010', 'Unknown', 'Unknown', 'None']);
    const malware = rowOf(screen.getByRole('table', { name: 'Feeds in Malware' }), 'Q-Feeds - Malware');
    expect([...malware.querySelectorAll('td')].slice(1, -1).map((td) => td.textContent)).toEqual(['Curated by hand', 'Every 30 minutes', '2009', "Provider's own terms", 'Not allowed', 'None']);
    expect(within(malware).getByRole('link', { name: '2009' })).toHaveAttribute('href', 'https://qfeeds.com/about');
    expect(rowOf(await category('Allow lists'), 'Somebody')).toHaveTextContent(/Compiled.*Every month/);
    const row = within(rowOf(attackers, 'Internet Storm Center'));
    expect(row.getByRole('link', { name: 'Internet Storm Center' })).toHaveAttribute('href', 'https://isc.sans.edu/');
    expect(row.getByRole('link', { name: 'CC-BY-4.0' })).toHaveAttribute('href', 'https://isc.sans.edu/license');
    expect(row.getByRole('button', { name: 'Open group Mine' })).toBeInTheDocument();
    expect(rowOf(attackers, 'CINS Army')).toHaveTextContent('Already included in Internet Storm Center, which you have');
    expect(rowOf(attackers, 'Project Honey Pot')).toHaveTextContent('Project Honey Pot AlternativeExperimental');
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6' }));
    expect(await screen.findByText('No IPv6 feeds in the feeds catalog')).toBeInTheDocument();
  });

  it('tells about a feed behind the button after its name', async () => {
    routes();
    renderFeeds();
    const table = await category('Attackers');
    fireEvent.click(within(table).getByRole('button', { name: 'About CINS Army' }));
    const about = await screen.findByRole('dialog');
    expect(about).toHaveTextContent('Short name: CINS_armyWarning: May block by mistake.Updates each hour.Address: https://cinsscore.com/list/ci-badguys.txtIncluded in: Internet Storm Center');
    expect(within(about).getByRole('link')).toHaveAttribute('href', 'https://cinsscore.com/list/ci-badguys.txt');
    fireEvent.click(within(table).getByRole('button', { name: 'About CINS Army' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // An address that is to hold a person's own key is none to open.
    fireEvent.click(within(await category('Malware')).getByRole('button', { name: 'About Q-Feeds - Malware' }));
    expect(within(await screen.findByRole('dialog')).queryByRole('link')).toBeNull();
  });

  it('searches, filters and sorts, with what it finds open', async () => {
    routes();
    renderFeeds();
    const search = await searchBox();
    expect(found()).toEqual([]);
    const said = within(section('Predefined feeds')).getByRole('status');
    const look = (value: string) => fireEvent.change(search, { target: { value } });
    look('pot honey');
    await waitFor(() => expect(found()).toEqual([['Attackers', 'Project Honey Pot']]));
    expect(said).toHaveTextContent('Showing 1 of 5 feeds');
    look('hnoey');
    expect(found()).toEqual([['Attackers', 'Project Honey Pot']]);
    expect(said).toHaveTextContent('No exact match. Similar names are shown. Showing 1 of 5 feeds');
    // Without a letter or a digit there is nothing to look for.
    look(' - ');
    await waitFor(() => expect(found()).toEqual([]));
    expect(said).toHaveTextContent(/^5 feeds$/);
    look('nothing like it');
    expect(found()).toEqual([]);
    expect(said).toHaveTextContent('No matching feeds.');
    look('');
    fireEvent.change(screen.getByRole('combobox', { name: 'Commercial use' }), { target: { value: 'unknown' } });
    await waitFor(() => expect(found()).toEqual([['Attackers', 'CINS Army', 'Project Honey Pot'], ['Malware', 'CINS Army'], ['Allow lists', 'Somebody']]));
    // One that was found can be closed, and is open again for the next question.
    fireEvent.click(screen.getByRole('button', { name: /^Attackers/ }));
    await waitFor(() => expect(found().map(([name]) => name)).toEqual(['Malware', 'Allow lists']));
    fireEvent.change(screen.getByRole('combobox', { name: 'Commercial use' }), { target: { value: '' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'Account' }), { target: { value: 'no' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'Sort by' }), { target: { value: 'first' } });
    await waitFor(() => expect(found()[0]).toEqual(['Attackers', 'CINS Army', 'Internet Storm Center', 'Project Honey Pot']));
    fireEvent.change(screen.getByRole('combobox', { name: 'Account' }), { target: { value: '' } });
    look('a');
    await waitFor(() => expect(found()[1]).toEqual(['Malware', 'Q-Feeds - Malware', 'CINS Army']));
    expect(within(screen.getByRole('combobox', { name: 'License' })).getAllByRole('option').map((o) => o.textContent)).toEqual(['Any', 'CC-BY-4.0', "Provider's own terms", 'Unknown']);
    // No feed here has a language, so there is nothing to choose.
    expect(screen.queryByRole('combobox', { name: 'Language' })).toBeNull();
  });

  it('shows a similar name when the filters leave out the feed of that very name', async () => {
    routes({ '/api/v1/pfblockerng/catalog': { ...catalog, ipv4: [...catalog.ipv4, { id: 'id-stork', name: 'Stork', shortName: 'Stork', categories: ['cat.ip.attackers'], source: 'https://stork.example/', commercialUse: 'no' }] } });
    renderFeeds();
    fireEvent.change(await searchBox(), { target: { value: 'stork' } });
    await waitFor(() => expect(found()).toEqual([['Attackers', 'Stork']]));
    fireEvent.change(screen.getByRole('combobox', { name: 'Commercial use' }), { target: { value: 'yes' } });
    await waitFor(() => expect(found()).toEqual([['Attackers', 'Internet Storm Center']]));
  });

  describe('finding a feed of your own', () => {
    const own: PfbFeed = { ...feed, id: 'id-own', name: 'own', description: 'Bad hosts', source: 'https://lists.example/a.txt' };
    const typed: PfbFeed = { id: 'id-typed', name: 'typed', family: 'ipv6', kind: 'custom', text: '2001:db8::7\nexample.com' };
    const failing = { core: true, feeds: [], failures: [{ kind: 'feed', id: 'id-own', name: 'own', family: 'ipv4', since: null, reason: null }] };
    const lost = 'The linked feed is no longer in your saved settings.';
    const namesShown = () => within(screen.getByRole('table', { name: 'Your feeds' })).getAllByRole('row').slice(1).map((row) => row.querySelector('.mantine-Text-root')!.textContent.trim());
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
      expect(section('Predefined feeds')).toHaveTextContent('5 feeds');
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
      await searchBox();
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
    await waitFor(() => expect(rowOf(table, 'isc').textContent).toContain('isc\u00a0Predefined'));
    expect(within(table).getAllByRole('row').slice(1).map((row) => row.querySelector('.mantine-Text-root')!.textContent.trim())).toEqual(['isc', 'names', 'own', 'typed', 'version']);
    await waitFor(() => expect(rowOf(table, 'isc').textContent).toContain('DailyLast checked 2026-12-21 08:00'));
    expect(rowOf(table, 'isc').textContent).toContain('MineOffGroup offWithoutFeed off');
    // A list has any name, so it stands on a line of its own.
    expect(within(rowOf(table, 'isc')).getByRole('button', { name: 'Open group Mine' }).closest('td')).not.toHaveClass('beside');
    expect(within(rowOf(table, 'own')).getByText('In no group')).toBeInTheDocument();
    expect(rowOf(table, 'own').textContent).toMatch(/ownOwn feedDownload onceNo certificate checkFailed.*2026-12-20.*The name of the server did not resolve\.In no group/);
    expect(within(rowOf(table, 'own')).getByRole('link', { name: 'pfBlockerNG › Update' })).toHaveAttribute('href', '/pfblockerng/update');
    expect(rowOf(table, 'version').textContent).toContain('Own versionDailyNo certificate checkTLS 1.0 and 1.1 allowed');
    // What it says of the feed has the width of a phone, so its lists are not beside it.
    expect(rowOf(table, 'version').querySelector('.beside')).toBeNull();
    expect(rowOf(table, 'names').textContent).toContain('namesCustom ListWeekly');
    expect(rowOf(table, 'typed').textContent).toContain('typedCustom ListNothing to update');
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
    await searchBox();
    expect(refresh).toBeDisabled();
    answer(jsonResponse(200, { feeds: [], failures: [] }));
    await waitFor(() => expect(refresh).toBeEnabled());
    expect(screen.queryByRole('alert', { name: 'The state of the feeds is unavailable' })).toBeNull();
  });

  it('calls a feed of the catalog by its long name, and says that its provider stopped it', async () => {
    routes({ '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, name: 'ISC_Block' }, { ...feed, id: 'id-gone', name: 'Gone', source: 'https://gone.example/list.txt' }) });
    renderFeeds();
    await searchBox();
    const table = screen.getByRole('table', { name: 'Your feeds' });
    expect(namesIn(table)).toEqual(['Gone', 'Internet Storm Center']);
    expect(rowOf(table, 'Gone')).toHaveTextContent('Discontinued');
    // Either name finds it.
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter your feeds' }), { target: { value: 'isc_block' } });
    expect(namesIn(table)).toEqual(['Internet Storm Center']);
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter your feeds' }), { target: { value: 'storm center' } });
    expect(namesIn(table)).toEqual(['Internet Storm Center']);
    fireEvent.click(within(table).getByRole('button', { name: 'Edit Internet Storm Center' }));
    expect(await screen.findByRole('dialog', { name: 'Edit Internet Storm Center' })).toBeInTheDocument();
  });

  it('offers only groups of the family that do not have the feed', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'Attackers', entries: [] }, { ...isc, id: 'ipl_6', name: 'Six', family: 'ipv6', entries: [] }) });
    renderFeeds();
    fireEvent.click(within(await category('Attackers')).getByRole('button', { name: 'Add Internet Storm Center' }));
    await screen.findByRole('menu');
    expect(screen.getAllByRole('menuitem').map((i) => i.textContent)).toEqual(['To a new group: Attackers_2', 'AttackersDeny']);
  });

  it('opens a group from the row of a feed, and marks what is off', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'Off', enabled: false }, { ...isc, id: 'ipl_3', name: 'Without', entries: [{ kind: 'feed', ref: 'id-isc', enabled: false }] }) });
    renderFeeds();
    const attackers = await category('Attackers');
    const row = rowOf(attackers, 'Internet Storm Center');
    expect(row).toHaveTextContent('MineOffGroup offWithoutFeed off');
    fireEvent.click(within(attackers).getByRole('button', { name: 'Add CINS Army' }));
    await screen.findByRole('menu');
    expect(screen.getAllByRole('menuitem').map((i) => i.textContent)).toEqual(['To a new group: Attackers', 'MineDeny', 'OffDenyGroup off', 'WithoutDeny']);
    fireEvent.click(within(row).getByRole('button', { name: 'Open group Without' }));
    expect(await screen.findByRole('dialog', { name: 'Edit Without' })).toBeInTheDocument();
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
    const row = rowOf(await category('Malware'), 'Q-Feeds - Malware');
    expect(row.textContent).toContain('Needs an account with Q-Feeds');
    expect(within(row).getByRole('link', { name: 'Register with Q-Feeds' })).toHaveAttribute('href', 'https://qfeeds.com/register');
    expect(within(row).queryByRole('button', { name: 'Add Q-Feeds - Malware' })).toBeNull();
    fireEvent.click(within(row).getByRole('button', { name: 'Add a credential set for Q-Feeds' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credential set' });
    expect(modal.textContent).toContain('The fields Q-Feeds asks for');
    expect(within(modal).getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('qfeeds');
    await waitFor(() => expect(within(modal).getByLabelText('Value of API token')).toHaveFocus());
    fireEvent.change(within(modal).getByLabelText('Value of API token'), { target: { value: 's3cret' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'qfeeds', description: 'Q-Feeds', secrets: { api_token: { set: 's3cret' } } }));
    // The page reads the credentials again, and the feed can be added.
    await waitFor(() => expect(within(rowOf(screen.getByRole('table', { name: 'Feeds in Malware' }), 'Q-Feeds - Malware')).getByRole('button', { name: 'Add Q-Feeds - Malware' })).toBeEnabled());
    expect(rowOf(screen.getByRole('table', { name: 'Feeds in Malware' }), 'Q-Feeds - Malware')).toHaveTextContent('Signs in to Q-Feeds with the credential set qfeeds');
  });

  it('adds a feed to a new group named for the category, in one save', async () => {
    const sent = changes();
    renderFeeds();
    fireEvent.click(within(await category('Malware')).getByRole('button', { name: 'Add CINS Army' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'To a new group: Malware' }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getAllByRole('textbox', { name: /^Name/ })[0]).toHaveValue('Malware');
    expect(drawer.getByRole('status', { name: 'Not saved yet' })).toHaveTextContent('May block by mistake.');
    fireEvent.click(drawer.getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(sent.operations).toHaveLength(2));
    expect(sent.operations![0]).toMatchObject({ op: 'create', collection: 'pfblockerng.ipFeeds', value: { id: 'id-cins', name: 'CINS_army', update: { every: '1h' } } });
    // Devices of the network ask for malware, so the group watches what goes out.
    expect(sent.operations![1]).toMatchObject({ op: 'create', collection: 'pfblockerng.ipLists', value: { name: 'Malware', description: 'Hosts of malware.', enabled: true, family: 'ipv4', action: 'deny', outbound: {}, entries: has('id-cins') } });
    expect(sent.operations![1].value).not.toHaveProperty('inbound');
  });

  it('adds a feed to a group that is there, and says what that group has of it already', async () => {
    const sent = changes();
    renderFeeds();
    fireEvent.click(within(await category('Attackers')).getByRole('button', { name: 'Add CINS Army' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: /^Mine/ }));
    const drawer = within(await screen.findByRole('dialog', { name: 'Edit Mine' }));
    const notice = drawer.getByRole('status', { name: 'Not saved yet' });
    expect(notice).toHaveTextContent('CINS Army was added to this group.');
    await waitFor(() => expect(notice).toHaveTextContent('This group already has its entries, from isc.'));
    // Only what warns is said here.
    expect(notice).toHaveTextContent('May block by mistake.');
    expect(notice).not.toHaveTextContent('Updates each hour.');
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent.operations).toHaveLength(2));
    expect(sent.operations![0]).toMatchObject({ op: 'create', value: { id: 'id-cins' } });
    expect(sent.operations![1]).toMatchObject({ op: 'replace', id: 'ipl_1', value: { name: 'Mine', entries: has('id-isc', 'id-cins') } });
  });

  it.each(['permit', 'exempt'] as const)('warns when the group does the opposite of what a feed is for: %s', async (action) => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(isc, { ...isc, id: 'ipl_2', name: 'Partners', action, inbound: undefined, entries: [{ kind: 'feed', ref: 'id-isc', enabled: false }] }) });
    renderFeeds();
    const noticeOf = async (from: string, feedName: string, group: RegExp) => {
      fireEvent.click(within(await category(from)).getByRole('button', { name: `Add ${feedName}` }));
      fireEvent.click(await screen.findByRole('menuitem', { name: group }));
      const notice = (await screen.findByRole('status', { name: 'Not saved yet' })).textContent;
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
      return notice;
    };
    expect(await noticeOf('Allow lists', 'Somebody', /^Mine/)).toContain('this feed lists addresses to allow, and this group blocks them');
    const block = await noticeOf('Attackers', 'CINS Army', /^Partners/);
    expect(block).toContain('this feed lists addresses to block, and this group keeps them from being blocked');
    // The feed that has its entries too is off in that group.
    expect(block).not.toContain('already has its entries');
    fireEvent.click(screen.getByRole('button', { name: /^Attackers/ }));
    expect(await noticeOf('Attackers', 'CINS Army', /^Mine/)).not.toContain('Check the action');
  });

  it('counts a version of your own as the feed, and tells the name that the logs have', async () => {
    routes({ '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, id: 'copy', name: 'My_block', catalogFeed: 'id-isc' }), '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, entries: has('copy') }) });
    renderFeeds();
    const row = within(rowOf(await category('Attackers'), 'Internet Storm Center'));
    expect(row.getByRole('button', { name: 'Open group Mine' })).toBeInTheDocument();
    fireEvent.click(row.getByRole('button', { name: 'Add Internet Storm Center' }));
    await screen.findByRole('menu');
    expect(screen.getAllByRole('menuitem').map((i) => i.textContent)).toEqual(['To a new group: Attackers']);
    fireEvent.click(screen.getByRole('button', { name: 'About My_block' }));
    expect(await screen.findByRole('dialog')).toHaveTextContent('Short name: My_block');
    // It counts too where the catalog says that it includes another feed.
    expect(rowOf(screen.getByRole('table', { name: 'Feeds in Attackers' }), 'CINS Army')).toHaveTextContent('Already included in Internet Storm Center, which you have');
  });

  it('takes a version of your own at another address for another list', async () => {
    routes({ '/api/v1/config/pfblockerng/ipFeeds': saved({ ...feed, id: 'copy', name: 'My_block', catalogFeed: 'id-isc', source: 'https://mirror.example/block.txt' }), '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, entries: has('copy') }) });
    renderFeeds();
    const attackers = await category('Attackers');
    expect(screen.queryByRole('button', { name: 'About My_block' })).toBeNull();
    expect(rowOf(attackers, 'CINS Army')).not.toHaveTextContent('Already included');
    fireEvent.click(within(attackers).getByRole('button', { name: 'Add Internet Storm Center' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: /^Mine/ }));
    expect(await screen.findByRole('dialog', { name: 'Edit Mine' })).toBeInTheDocument();
  });

  it('says of the group what is so now, also of a feed chosen in its editor', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...isc, action: 'permit' }), '/api/v1/config/pfblockerng/ipFeeds': saved(feed, { ...feed, id: 'id-mine', name: 'My_allow', catalogFeed: 'id-some', source: 'https://some.example/a.txt' }) });
    renderFeeds();
    fireEvent.click(within(await category('Attackers')).getByRole('button', { name: 'Add CINS Army' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: /^Mine/ }));
    const drawer = within(await screen.findByRole('dialog', { name: 'Edit Mine' }));
    const notice = drawer.getByRole('status', { name: 'Not saved yet' });
    const choose = async (name: string) => { fireEvent.click(drawer.getByRole('combobox', { name: 'Choose a feed' })); fireEvent.click(await screen.findByRole('option', { name })); };
    expect(notice).toHaveTextContent('Check the action: this feed lists addresses to block');
    await waitFor(() => expect(notice).toHaveTextContent('already has its entries'));
    fireEvent.click(drawer.getByRole('radio', { name: 'Deny' }));
    expect(notice).not.toHaveTextContent('Check the action');
    fireEvent.click(drawer.getByRole('switch', { name: 'isc enabled' }));
    expect(notice).not.toHaveTextContent('already has its entries');
    await choose('Somebody (Some)');
    const allows = 'Check the action: this feed lists addresses to allow';
    expect(within(drawer.getByRole('status', { name: 'Choose a feed' })).getByRole('group', { name: 'Somebody' })).toHaveTextContent(allows);
    // One that is off in the group does nothing there.
    fireEvent.click(drawer.getByRole('switch', { name: 'Somebody enabled' }));
    expect(drawer.queryByRole('group', { name: 'Somebody' })).toBeNull();
    // A version of your own is the same list.
    await choose('My_allow');
    expect(drawer.getByRole('group', { name: 'My_allow' })).toHaveTextContent(allows);
    expect(drawer.getByRole('group', { name: 'My_allow' })).not.toHaveTextContent('already has its entries');
    fireEvent.click(drawer.getByRole('switch', { name: 'Somebody enabled' }));
    expect(drawer.getByRole('group', { name: 'My_allow' })).toHaveTextContent('This group already has its entries, from Somebody.');
    fireEvent.click(drawer.getByRole('button', { name: 'Remove CINS Army' }));
    expect(notice).toHaveTextContent(/^Not saved yetReview the group, then save\.$/);
  });

  it('starts a new group of addresses to allow off, and says why', async () => {
    const sent = changes();
    renderFeeds();
    fireEvent.click(within(await category('Allow lists')).getByRole('button', { name: 'Add Somebody' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'To a new group: Allow' }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getByRole('status', { name: 'Not saved yet' })).toHaveTextContent('The group is off. It allows traffic to the addresses on the list');
    fireEvent.click(drawer.getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(sent.operations).toHaveLength(2));
    expect(sent.operations![1].value).toMatchObject({ name: 'Allow', enabled: false, action: 'permit', outbound: {} });
  });

  it('holds back a feed whose credentials lack a field it signs in with, and points to them', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, version: '1' };
    routes({ '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'qfeeds', secrets: { key } }, version: '1' }] } });
    renderFeeds();
    const row = rowOf(await category('Malware'), 'Q-Feeds - Malware');
    expect(within(row).queryByRole('button', { name: 'Add Q-Feeds - Malware' })).toBeNull();
    expect(row.textContent).toContain('The credential set qfeeds has no field api_token: add it there to use this feed');
    expect(row.textContent).not.toContain('Signs in');
    fireEvent.click(within(row).getByRole('button', { name: 'See credential set' }));
    expect(await screen.findByRole('tab', { name: 'Credentials', selected: true })).toBeInTheDocument();
  });

  it('shows a viewer the catalog and the lists, and offers no change', async () => {
    routes();
    renderFeeds(['configuration.read']);
    await category('Attackers');
    expect(screen.queryByRole('button', { name: /^(Add|Edit|Delete) / })).toBeNull();
    expect(await screen.findByRole('button', { name: 'View isc' })).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'View group Mine' })).toHaveLength(2);
    expect(screen.queryByRole('button', { name: 'Open group Mine' })).toBeNull();
    expect(screen.getByText("The lists that your groups use, and pfBlockerNG's feeds catalog.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Credentials' }));
    expect((await screen.findByRole('table', { name: 'Providers that need an account' })).textContent).toContain('None saved');
    // One that no IP feed signs in with is not of this page.
    expect(screen.queryByText('For domain names')).toBeNull();
    expect(screen.queryByText(/add its credential set/)).toBeNull();
  });

  it('opens on the Credentials tab when a link asks for it', async () => {
    routes();
    renderFeeds(allCaps, '/pfblockerng/feeds?tab=credentials');
    expect(await screen.findByRole('table', { name: 'Providers that need an account' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Credentials' })).toHaveAttribute('aria-selected', 'true');
  });

  it('keeps the lists and credentials when the catalog cannot be read', async () => {
    routes({ '/api/v1/pfblockerng/catalog': jsonResponse(503, { error: { code: 'CATALOG_UNAVAILABLE', message: 'The feeds catalog cannot be read. Feeds of your own can still be added.' } }) });
    renderFeeds();
    expect(await screen.findByText(/The feeds catalog cannot be read/)).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Your feeds' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Credentials' }));
    expect(await screen.findByRole('button', { name: 'Add credential set' })).toBeInTheDocument();
    expect(screen.getByRole('alert', { name: 'The feeds catalog is unavailable' })).toBeInTheDocument();
  });

  describe('with a newer catalog in waiting', () => {
    const canApply = [...allCaps, 'configuration.apply'];
    const newer = { ...catalog, waiting: 'v2026-12-30.1.abcdef0' };
    const title = 'A newer feeds catalog is available';

    it('puts it to use when asked, reads it, and says when the feeds follow it', async () => {
      const sent: unknown[] = [];
      let now: object = newer;
      routes({
        '/api/v1/pfblockerng/catalog': () => jsonResponse(200, now),
        'POST /api/v1/pfblockerng/catalog': (init: RequestInit) => {
          sent.push(JSON.parse(String(init.body)), new Headers(init.headers).get('X-Andaru-CSRF'));
          now = { ...catalog, ipv4: [{ id: 'id-new', name: 'New here', shortName: 'New', categories: ['cat.ip.attackers'], source: 'https://new.example/a.txt' }] };
          return jsonResponse(200, { version: newer.waiting });
        },
      });
      renderFeeds(canApply);
      expect(await screen.findByText(title)).toBeInTheDocument();
      expect(sent).toEqual([]);
      fireEvent.click(screen.getByRole('button', { name: 'Use new catalog' }));
      expect(await screen.findByText('The newer feeds catalog is in use')).toBeInTheDocument();
      expect(screen.getByText('Each predefined feed follows it from its next download on.')).toBeInTheDocument();
      expect(screen.queryByText(title)).toBeNull();
      expect(sent).toEqual([{ version: newer.waiting }, 'csrf']);
      await waitFor(() => expect(section('Predefined feeds')).toHaveTextContent('1 feed'));
    });

    it('does not offer it again when the catalog cannot be read after it', async () => {
      let used = false;
      routes({
        '/api/v1/pfblockerng/catalog': () => (used ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No catalog.' } }) : jsonResponse(200, newer)),
        'POST /api/v1/pfblockerng/catalog': () => { used = true; return jsonResponse(200, { version: newer.waiting }); },
      });
      renderFeeds(canApply);
      fireEvent.click(await screen.findByRole('button', { name: 'Use new catalog' }));
      expect(await screen.findByText('No catalog.')).toBeInTheDocument();
      expect(screen.getByText('The newer feeds catalog is in use')).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Use new catalog' })).toBeNull();
    });

    it('says why it could not, and offers it again', async () => {
      routes({
        '/api/v1/pfblockerng/catalog': newer,
        'POST /api/v1/pfblockerng/catalog': () => jsonResponse(503, { error: { code: 'PFBLOCKERNG_UNAVAILABLE', message: 'pfBlockerNG does not answer.' } }),
      });
      renderFeeds(canApply);
      fireEvent.click(await screen.findByRole('button', { name: 'Use new catalog' }));
      expect(await screen.findByRole('alert')).toHaveTextContent('pfBlockerNG does not answer.');
      expect(screen.getByRole('button', { name: 'Use new catalog' })).toBeEnabled();
    });

    it('keeps it from an account that may not apply changes', async () => {
      routes({ '/api/v1/pfblockerng/catalog': newer });
      renderFeeds();
      await category('Attackers');
      expect(screen.queryByText(title)).toBeNull();
    });
  });

  it('keeps a stored field named __proto__, and refuses a new value of blanks', async () => {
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
    await waitFor(() => expect(within(dialog).getByLabelText('Value of field 2')).toBeInvalid());
    expect(body.secrets).toBeUndefined();
    fireEvent.change(within(dialog).getByLabelText('Value of field 2'), { target: { value: ' k ' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body.secrets).toBeDefined());
    expect(Object.hasOwn(body.secrets!, '__proto__')).toBe(true);
    expect(body.secrets).toMatchObject({ pad: { set: 'k' } });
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

  describe('of domain names', () => {
    const entry = (ref: string, action = 'deny') => ({ kind: 'feed', ref, enabled: true, action });
    const ads = { id: 'dnl_1', name: 'Ads', enabled: true, entries: [entry('dns-ads')] };
    const own = { id: 'dns-own', name: 'Own', kind: 'custom', content: 'domains', text: 'ads.example' };
    const dnsRoutes = (extra: Record<string, unknown> = {}) => {
      const sent: { operations?: Array<Record<string, unknown>>; deleted?: string } = {};
      routes({
        '/api/v1/config/pfblockerng/dnsLists': { ...empty, version: '5', items: [{ value: ads, version: '2' }] },
        '/api/v1/config/pfblockerng/dnsFeeds': { ...empty, items: [{ value: { id: 'dns-ads', name: 'AdList', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://ads.example/list.txt', format: 'auto' }, version: '3' }, { value: own, version: '4' }] },
        '/api/v1/pfblockerng/catalog': {
          ...catalog, categories: { ip: [], dnsbl: [{ id: 'cat.dnsbl.ads', label: { i18n: 'cat.ads' }, description: { i18n: 'cat.ads.about' } }] },
          dnsbl: [
            { id: 'dns-big', name: 'Big List', shortName: 'Big', categories: ['cat.dnsbl.ads'], source: 'https://big.example/list.txt', every: '1h', credential: 'other' },
            { id: 'dns-small', name: 'Small List', shortName: 'Small', categories: ['cat.dnsbl.ads'], source: 'https://small.example/list.txt', every: '1h', info: [{ text: { i18n: 'info.false' }, warning: true }] },
            { id: 'dns-good', name: 'Good Names', shortName: 'Good', categories: ['cat.dnsbl.ads'], permit: true, source: 'https://good.example/list.txt', every: '1h' },
          ],
          i18n: { en: { ...catalog.i18n.en, 'cat.ads': 'Ads', 'cat.ads.about': 'Names of ads.' } },
        },
        'POST /api/v1/config/changes': (init: RequestInit) => { Object.assign(sent, JSON.parse(String(init.body))); return jsonResponse(200, { savedVersion: '9', items: [] }); },
        'DELETE /api/v1/config/pfblockerng/dnsFeeds/dns-own': (init: RequestInit) => { sent.deleted = new Headers(init.headers).get('If-Match')!; return jsonResponse(200, { savedVersion: '9' }); },
        ...extra,
      });
      return sent;
    };

    it('shows them on their tab, and opens their group and the feed that a link names', async () => {
      dnsRoutes({ '/api/v1/pfblockerng/status': { feeds: [], failures: [{ kind: 'feed', id: 'dns-ads', name: 'AdList', family: 'dns', since: null, reason: null }] } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns#feed-dns-ads');
      const table = await screen.findByRole('table', { name: 'Your feeds' });
      expect(namesIn(table)).toEqual(['AdList', 'Own']);
      expect(rowOf(table, 'AdList')).toHaveAttribute('aria-current', 'true');
      expect(rowOf(table, 'AdList')).toHaveTextContent('Failed');
      expect(rowOf(table, 'Own')).toHaveTextContent('Nothing to update');
      fireEvent.click(within(table).getByRole('button', { name: 'Open group Ads' }));
      expect(await screen.findByRole('dialog', { name: 'Edit Ads' })).toBeInTheDocument();
    });

    it('adds a feed to a new group named for the category, in one save', async () => {
      const sent = dnsRoutes();
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      fireEvent.click(within(await category('Ads')).getByRole('button', { name: 'Add Small List' }));
      fireEvent.click(await screen.findByRole('menuitem', { name: 'To a new group: Ads_2' }));
      const drawer = within(await screen.findByRole('dialog', { name: 'Add DNS group' }));
      expect(drawer.getByRole('status', { name: 'Not saved yet' })).toHaveTextContent('Small List is in this new group.May block by mistake.Review the group, then save.');
      fireEvent.click(drawer.getByRole('button', { name: 'Add group' }));
      await waitFor(() => expect(sent.operations).toHaveLength(2));
      expect(sent.operations![0]).toMatchObject({ op: 'create', collection: 'pfblockerng.dnsFeeds', value: { id: 'dns-small', name: 'Small', update: { every: '1h' } } });
      expect(sent.operations![1]).toEqual({ op: 'create', collection: 'pfblockerng.dnsLists', value: { name: 'Ads_2', description: 'Names of ads.', enabled: true, entries: [entry('dns-small')] } });
    });

    it('adds a feed of names to allow to a group that is there, where it allows', async () => {
      const sent = dnsRoutes();
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      fireEvent.click(within(await category('Ads')).getByRole('button', { name: 'Add Good Names' }));
      fireEvent.click(await screen.findByRole('menuitem', { name: 'Ads' }));
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Edit Ads' })).getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(sent.operations).toHaveLength(2));
      expect(sent.operations![1]).toMatchObject({ op: 'replace', id: 'dnl_1', value: { entries: [entry('dns-ads'), entry('dns-good', 'permit')] } });
    });

    it('adds only the group when the feed is saved already', async () => {
      const sent = dnsRoutes({ '/api/v1/config/pfblockerng/dnsFeeds': { ...empty, items: [{ value: { id: 'dns-good', name: 'Good', kind: 'download', state: 'enabled', update: { every: '1h' }, source: 'https://good.example/list.txt', format: 'auto' }, version: '3' }] } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      await screen.findByRole('table', { name: 'Your feeds' });
      fireEvent.click(within(await category('Ads')).getByRole('button', { name: 'Add Good Names' }));
      fireEvent.click(await screen.findByRole('menuitem', { name: 'Ads' }));
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Edit Ads' })).getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(sent.operations).toBeDefined());
      expect(sent.operations!.map((o) => o.collection)).toEqual(['pfblockerng.dnsLists']);
    });

    it('has a feed of names to allow that is put into a group from its editor allow there', async () => {
      const sent = dnsRoutes({ '/api/v1/config/pfblockerng/dnsFeeds': { ...empty, items: [{ value: { id: 'dns-good', name: 'Good', kind: 'download', state: 'enabled', update: { every: '1h' }, source: 'https://good.example/list.txt', format: 'auto' }, version: '3' }] } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      await screen.findByRole('table', { name: 'Your feeds' });
      fireEvent.click(await screen.findByRole('button', { name: 'Edit Good Names' }));
      const editor = within(await screen.findByRole('dialog', { name: /^Edit/ }));
      fireEvent.click(editor.getByRole('combobox', { name: 'Used by groups' }));
      fireEvent.click(await screen.findByRole('option', { name: 'Ads' }));
      fireEvent.click(editor.getByRole('button', { name: 'Save feed' }));
      await waitFor(() => expect(sent.operations).toHaveLength(2));
      expect(sent.operations![1]).toMatchObject({ collection: 'pfblockerng.dnsLists', value: { entries: [entry('dns-ads'), entry('dns-good', 'permit')] } });
    });

    it('has a feed do in one more group what it does in the one that has it', async () => {
      const lists = [{ ...ads, entries: [entry('dns-ads', 'permit')] }, { id: 'dnl_2', name: 'More', enabled: true }];
      const sent = dnsRoutes({ '/api/v1/config/pfblockerng/dnsLists': { ...empty, version: '5', items: lists.map((value) => ({ value, version: '2' })) } });
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      expect(await screen.findByText(/A Custom List holds the domain names or regular expressions/)).toBeInTheDocument();
      fireEvent.click(await screen.findByRole('button', { name: 'Edit AdList' }));
      const editor = within(await screen.findByRole('dialog', { name: /^Edit/ }));
      fireEvent.click(editor.getByRole('combobox', { name: 'Used by groups' }));
      fireEvent.click(await screen.findByRole('option', { name: 'More' }));
      fireEvent.click(editor.getByRole('button', { name: 'Save feed' }));
      await waitFor(() => expect(sent.operations).toHaveLength(2));
      expect(sent.operations![1]).toMatchObject({ id: 'dnl_2', value: { entries: [entry('dns-ads', 'permit')] } });
    });

    it('deletes one that no group has', async () => {
      const sent = dnsRoutes();
      renderFeeds(allCaps, '/pfblockerng/feeds?family=dns');
      fireEvent.click(await screen.findByRole('button', { name: 'Delete Own' }));
      fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete feed' }));
      await waitFor(() => expect(sent.deleted).toBe('"dns-own.4"'));
    });

    it('offers the providers of these feeds on Credentials', async () => {
      dnsRoutes();
      renderFeeds(allCaps, '/pfblockerng/feeds?tab=credentials');
      expect(await screen.findByRole('button', { name: 'Add a credential set for For domain names' })).toBeInTheDocument();
    });
  });
});
