import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbStatus } from '../pfblockerng';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { enterText, lineEditorIn } from '../test/lines';
import { render } from '../test/render';
import { setTimeZone } from '../timezone';
import type { Snapshot } from '../types';
import { dnsDefaults } from './dnsApi';
import { DnsScreen } from './DnsScreen';

const allCaps = ['configuration.read', 'configuration.write', 'configuration.apply', 'status.read'];
const snapshot: Snapshot = { state: 'saved', savedVersion: '8', value: { links: [], segments: [], zones: [], dns: { mode: 'forward', segments: [] } } };
const entry = (ref: string, action = 'deny', kind = 'feed') => ({ kind, ref, enabled: true, action });
// As the engine has them: without a family.
const ads = { id: 'dnl_1', name: 'Ads', enabled: true, top1m: true, response: 'nxdomain', entries: [entry('f-ads'), entry('ut1/adult', 'deny', 'category')] };
const mine = { id: 'dnl_2', name: 'Mine', enabled: false, entries: [entry('f-typed', 'noAaaa')] };
const adsFeed = { id: 'f-ads', name: 'AdList', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://example.com/ads.txt', format: 'auto' };
const typed = { id: 'f-typed', name: 'Own', kind: 'custom', content: 'domains', text: 'ads.example\n' };
const pattern = { id: 'f-regex', name: 'Patterns', kind: 'custom', content: 'regex', text: '^ads' };

const ordered = (...items: object[]) => ({ state: 'saved', savedVersion: '8', version: '5', items: items.map((value) => ({ value, version: '2' })) });
const saved = (...items: object[]) => ({ state: 'saved', savedVersion: '8', items: items.map((value) => ({ value, version: '3' })) });
const catalog = {
  categories: { ip: [], dnsbl: [] }, ipv4: [], ipv6: [], credentials: {}, i18n: { en: {} },
  dnsbl: [
    { id: 'f-good', name: 'Good Names', shortName: 'Good', categories: [], permit: true, source: 'https://good.example/list.txt', every: '24h' },
    { id: 'f-twin', name: 'Twin', shortName: 'Twin_A', categories: [], source: 'https://a.example/list.txt', every: '24h' },
    { id: 'f-twin2', name: 'Twin', shortName: 'Twin_B', categories: [], source: 'https://b.example/list.txt', every: '24h' },
    { id: 'f-bad', name: 'Bad Names', shortName: 'Bad', categories: [], source: 'https://bad.example/list.txt', every: '24h' },
  ],
};
const reason = { message: 'fallback', key: 'pfblockerng.failed.httpStatus', params: { status: 404 } };
const status: PfbStatus = {
  enabled: true, core: true, outpost: true, updating: false, update: null, waiting: false, applyPending: false, nextUpdate: null, nextScheduled: null,
  lists: [{ id: 'dnl_1' }], feeds: [{ id: 'f-ads', checkedAt: '2026-12-21T08:00:00Z' }],
  failures: [{ kind: 'feed', id: 'f-ads', name: 'AdList', family: 'dns', since: '2026-12-21T09:00:00Z', reason }],
};

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/pfblockerng/dnsLists': ordered(ads, mine),
  '/api/v1/config/pfblockerng/dnsFeeds': saved(adsFeed, typed, pattern),
  '/api/v1/config/pfblockerng/dnsSettings': () => unsetSingleton(),
  '/api/v1/config/pfblockerng/scripts': saved(),
  '/api/v1/config/pfblockerng/credentials': saved(),
  '/api/v1/pfblockerng/status': status,
  '/api/v1/pfblockerng/catalog': catalog,
  'POST /api/v1/config/changes': () => jsonResponse(200, { savedVersion: '9', items: [] }),
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

function renderDns(caps = allCaps, at = '/pfblockerng/dns') {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter initialEntries={[at]}><DnsScreen api={api} session={session(caps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
}
const rowOf = (name: string) => screen.getByText(name, { selector: 'p' }).closest('tr')!;
const cell = (row: HTMLElement, label: string) => row.querySelector<HTMLElement>(`[data-label="${label}"]`)!;
// operations are what the page wrote, each as one batch.
const operations = (mock: ReturnType<typeof routes>) => mock.mock.calls.filter(([, init]) => init?.method === 'POST').map(([, init]) => (JSON.parse(String(init!.body)) as { operations: Array<Record<string, unknown>> }).operations);
async function editorOf(button: string) {
  fireEvent.click(await screen.findByRole('button', { name: button }));
  return within(await screen.findByRole('dialog'));
}
const actions = (editor: ReturnType<typeof within>, name: string) => within(editor.getByRole('combobox', { name: `Action of ${name}` })).getAllByRole('option').map((o) => o.textContent);

describe('the DNS page of pfBlockerNG', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());

  it('opens the group named by a link', async () => {
    routes();
    renderDns(allCaps, '/pfblockerng/dns?list=dnl_2');
    const editor = within(await screen.findByRole('dialog'));
    expect(editor.getByRole('textbox', { name: 'Name' })).toHaveValue('Mine');
  });

  it('lists the groups in order with what they hold and what failed', async () => {
    routes();
    renderDns();
    await screen.findByText('Ads');
    expect(cell(rowOf('Ads'), 'Entries').textContent).toBe('1 feed · 1 category');
    await waitFor(() => expect(cell(rowOf('Ads'), 'State').textContent).toContain('The server sent no list. It answered with HTTP status 404.'));
    expect(cell(rowOf('Ads'), 'State').textContent).toContain('Feed AdList');
    expect(within(rowOf('Ads')).getByRole('link', { name: 'Feed AdList' })).toHaveAttribute('href', '/pfblockerng/feeds?family=dns#feed-f-ads');
    expect(cell(rowOf('Ads'), 'State').textContent).toContain('Last checked 2026-12-21 08:00');
    expect(cell(rowOf('Mine'), 'State').textContent).toBe('Off');
    expect(screen.queryByText('The DNS service is off')).toBeNull();
  });

  it('says for whom each group blocks: everyone, the policies that are on and name it, or nobody', async () => {
    const policy = (id: string, name: string, enabled: boolean, ...dnsLists: string[]) => ({ id, name, enabled, userGroups: ['pug_1'], dnsLists });
    const pfblockerng = { policies: [policy('pol_1', 'School', true, 'dnl_1', 'dnl_3', 'dnl_4'), policy('pol_2', 'Night', true, 'dnl_3'), policy('pol_3', 'Old', false, 'dnl_2', 'dnl_3')] };
    routes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, pfblockerng } },
      '/api/v1/config/pfblockerng/dnsLists': ordered(ads, { ...mine, enabled: true, policyOnly: true }, { ...mine, id: 'dnl_3', name: 'Games', enabled: true, policyOnly: true }, { ...mine, id: 'dnl_4', name: 'Videos', enabled: true, policyOnly: true }),
    });
    renderDns();
    await screen.findByText('Ads');
    expect(cell(rowOf('Ads'), 'For').textContent).toBe('Everyone');
    expect(cell(rowOf('Mine'), 'For').textContent).toBe('Nobody: no policy that is on uses it');
    expect(cell(rowOf('Games'), 'For').textContent).toBe('Only the policies School and Night');
    expect(cell(rowOf('Videos'), 'For').textContent).toBe('Only the policy School');
  });

  // A policy goes by its own TOP1M, so the one of a group only for policies does nothing and does not show.
  it.each([true, undefined])('has a group block only for policies, or for everyone again: %s', async (policyOnly) => {
    const mock = routes({ '/api/v1/config/pfblockerng/dnsLists': ordered({ ...ads, policyOnly: policyOnly ? undefined : true }, mine) });
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    const only = editor.getByRole('switch', { name: /^Only for policies/ });
    const top1m = () => editor.queryByRole('switch', { name: /^TOP1M/ });
    expect(Boolean(top1m())).toBe(Boolean(policyOnly));
    fireEvent.click(only);
    expect(Boolean(top1m())).toBe(!policyOnly);
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    expect(operations(mock)[0]![0]!.value).toEqual({ ...ads, id: undefined, policyOnly });
  });

  it('says that nothing is blocked while the DNS service is off, and where it is turned on', async () => {
    routes({ '/api/v1/config': { ...snapshot, value: { ...snapshot.value, dns: undefined } } });
    renderDns();
    expect(await screen.findByText('The DNS service is off')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'DNS' })).toHaveAttribute('href', '/network/dns');
  });

  it('turns a group off and keeps the rest of it', async () => {
    const mock = routes();
    renderDns();
    fireEvent.click(await screen.findByRole('switch', { name: 'group 1, Ads enabled' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    const value = { ...ads, id: undefined };
    expect(operations(mock)[0]).toEqual([{ op: 'replace', collection: 'pfblockerng.dnsLists', id: 'dnl_1', expectedVersion: '2', value: JSON.parse(JSON.stringify({ ...value, enabled: false })) }]);
  });

  it('adds a group with feeds of the catalog, which allow when the catalog says so', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Add DNS group');
    fireEvent.change(editor.getByLabelText(/^Name/), { target: { value: 'New' } });
    for (const feed of ['Good Names (Good)', 'Bad Names (Bad)']) {
      fireEvent.click(editor.getByRole('combobox', { name: 'Choose a feed' }));
      fireEvent.click(await screen.findByRole('option', { name: feed }));
    }
    const search = editor.getByRole('combobox', { name: 'Choose a feed' });
    // Enter with nothing highlighted does not save the group.
    expect(fireEvent.keyDown(search, { key: 'Enter', code: 'Enter' })).toBe(false);
    expect(editor.getByRole('combobox', { name: 'Action of Good Names' })).toHaveValue('permit');
    expect(actions(editor, 'Bad Names')).toEqual(['Deny', 'Permit']);
    fireEvent.click(editor.getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    const written = operations(mock)[0]!;
    expect(written.map((o) => [o.op, o.collection])).toEqual([['create', 'pfblockerng.dnsFeeds'], ['create', 'pfblockerng.dnsFeeds'], ['create', 'pfblockerng.dnsLists']]);
    expect(written[0]!.value).toMatchObject({ id: 'f-good', name: 'Good' });
    expect(written[0]!.value).not.toHaveProperty('family');
    expect(written[2]!.value).toEqual({ name: 'New', enabled: true, entries: [entry('f-good', 'permit'), entry('f-bad')] });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('offers No AAAA only where Core takes it: a Custom List of domains or TLDs', async () => {
    routes({ '/api/v1/config/pfblockerng/dnsLists': ordered({ ...mine, entries: [entry('f-typed', 'noAaaa'), entry('f-regex'), entry('f-ads')] }) });
    renderDns();
    const editor = await editorOf('Edit group 1, Mine');
    expect(actions(editor, 'Own')).toEqual(['Deny', 'Permit', 'No AAAA']);
    expect(actions(editor, 'Patterns')).toEqual(['Deny', 'Permit']);
    expect(actions(editor, 'AdList')).toEqual(['Deny', 'Permit']);
  });

  it('refuses an enabled group with nothing on, and a name that Core does not take', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Add DNS group');
    fireEvent.change(editor.getByLabelText(/^Name/), { target: { value: 'no spaces' } });
    fireEvent.click(editor.getByRole('button', { name: 'Add group' }));
    expect(await editor.findByText('Use 1 to 64 letters, digits and underscores.')).toBeInTheDocument();
    expect(editor.getByText('An enabled group needs at least one entry that is on.')).toBeInTheDocument();
    expect(operations(mock)).toEqual([]);
  });

  it('puts the refusal of an entry at the entry', async () => {
    routes({ 'POST /api/v1/config/changes': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/operations/0/value/entries/0/action', message: 'Not this action.' }] } }) });
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    await act(async () => { fireEvent.click(editor.getByRole('button', { name: 'Save' })); });
    expect(await editor.findByText('Not this action.')).toBeInTheDocument();
    expect(editor.getByRole('switch', { name: 'AdList enabled' })).toHaveAttribute('aria-invalid', 'true');
    expect(editor.getByRole('combobox', { name: 'Action of AdList' })).toHaveAttribute('aria-invalid', 'true');
  });

  it('opens More options of a group for a refusal there', async () => {
    routes({ 'POST /api/v1/config/changes': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/operations/0/value/response', message: 'Not this answer.' }] } }) });
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    expect(await editor.findByText('Not this answer.')).toBeInTheDocument();
    expect(editor.getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
  });

  it('saves a new Custom List with the group that it was made in', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    fireEvent.click(editor.getByRole('button', { name: 'Add Custom List' }));
    const dialog = await screen.findByRole('dialog', { name: /Custom List/ });
    const feed = within(dialog);
    const first = await lineEditorIn(dialog);
    fireEvent.change(feed.getByLabelText(/^Name/), { target: { value: 'Zones' } });
    fireEvent.change(feed.getByLabelText('Content type'), { target: { value: 'tlds' } });
    // Another content has other colours, and another editor.
    const text = await lineEditorIn(dialog);
    expect(text).not.toBe(first);
    enterText(text, 'zip');
    fireEvent.click(feed.getByRole('button', { name: 'Save feed' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    const { id, ...value } = operations(mock)[0]![0]!.value as { id: string };
    expect(operations(mock)[0]).toEqual([{ op: 'create', collection: 'pfblockerng.dnsFeeds', value: { id, ...value } }]);
    // No family, and nothing to update: the engine refuses both.
    expect(value).toEqual({ name: 'Zones', kind: 'custom', content: 'tlds', text: 'zip' });
    expect(await editor.findByRole('combobox', { name: 'Action of Zones' })).toHaveValue('deny');
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(2));
    // With all that the group had.
    expect(operations(mock)[1]).toEqual([{ op: 'replace', collection: 'pfblockerng.dnsLists', id: 'dnl_1', expectedVersion: '2', value: { name: 'Ads', enabled: true, top1m: true, response: 'nxdomain', entries: [...ads.entries, entry(id)] } }]);
  });

  it('finds a feed by its short name, which the logs have', async () => {
    routes({ '/api/v1/config/pfblockerng/dnsFeeds': saved({ ...adsFeed, id: 'f-good', name: 'Good_2' }) });
    renderDns();
    const editor = await editorOf('Add DNS group');
    const search = editor.getByRole('combobox', { name: 'Choose a feed' });
    fireEvent.click(search);
    expect(await screen.findByRole('option', { name: 'Twin (Twin_A)' })).toBeInTheDocument();
    // One that is saved already has both names too, also where its own is not the catalog's, which was taken.
    expect(screen.getByRole('option', { name: 'Good Names (Good_2)' })).toBeInTheDocument();
    // Without the focus, the field takes a change for a browser's autofill.
    search.focus();
    fireEvent.change(search, { target: { value: 'twin_b' } });
    await waitFor(() => expect(screen.queryByRole('option', { name: 'Twin (Twin_A)' })).toBeNull());
    fireEvent.click(screen.getByRole('option', { name: 'Twin (Twin_B)' }));
    // The next search starts afresh.
    expect(editor.getByRole('button', { name: 'Remove Twin_B' })).toBeInTheDocument();
    expect(search).toHaveValue('');
  });

  it('adds no feed of the catalog that was taken out of the group again', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    fireEvent.click(editor.getByRole('combobox', { name: 'Choose a feed' }));
    fireEvent.click(await screen.findByRole('option', { name: 'Bad Names (Bad)' }));
    fireEvent.click(editor.getByRole('button', { name: 'Remove Bad Names' }));
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    expect(operations(mock)[0]!.map((o) => o.collection)).toEqual(['pfblockerng.dnsLists']);
  });

  it('reads the groups again when a save meets one changed elsewhere', async () => {
    const mock = routes({ 'POST /api/v1/config/changes': () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }) });
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    const reads = () => mock.mock.calls.filter(([url, init]) => String(url).endsWith('/dnsLists') && (init?.method ?? 'GET') === 'GET').length;
    const before = reads();
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(reads()).toBe(before + 1));
    expect(editor.getByRole('textbox', { name: /^Name/ })).toHaveValue('Ads');
  });

  it('moves a group, and deletes one once asked', async () => {
    const mock = routes({
      'PUT /api/v1/config/pfblockerng/dnsLists/order': () => jsonResponse(200, { savedVersion: '9' }),
      'DELETE /api/v1/config/pfblockerng/dnsLists/dnl_2': () => jsonResponse(200, { savedVersion: '9' }),
    });
    renderDns();
    const sent = (method: string) => mock.mock.calls.filter(([, init]) => init?.method === method);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Change order' }));
    within(screen.getByRole('table', { name: 'DNS groups' })).getAllByRole('row').slice(1).forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
    screen.getByRole('button', { name: 'Move group 2, Mine' }).focus();
    await user.keyboard('[Space]');
    await user.keyboard('[ArrowUp]');
    await user.keyboard('[Space]');
    await waitFor(() => expect(sent('PUT')).toHaveLength(1));
    expect(JSON.parse(String(sent('PUT')[0]![1]!.body))).toEqual(['dnl_2', 'dnl_1']);
    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    fireEvent.click(await screen.findByRole('button', { name: /^Delete group \d, Mine$/ }));
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Delete group' })).getByRole('button', { name: 'Delete group' }));
    await waitFor(() => expect(sent('DELETE')).toHaveLength(1));
  });

  it('shows at its group which category failed', async () => {
    routes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ kind: 'category', id: '', name: '', family: 'dns', refs: ['ut1/adult', 'ut1/gone'], since: null, reason }] } });
    renderDns();
    await screen.findByText('Ads');
    await waitFor(() => expect(cell(rowOf('Ads'), 'State').textContent).toMatch(/FailedAdultThe server sent no list/));
  });

  it('shows a group to somebody who may not change it, with nothing to save', async () => {
    routes();
    renderDns(['configuration.read']);
    const editor = await editorOf('View group 1, Ads');
    expect(editor.getByText('Adult')).toBeInTheDocument();
    expect(editor.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add DNS group' })).toBeNull();
  });

  it('adds a category to a group, and its own answer and TOP1M', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Edit group 2, Mine');
    fireEvent.click(editor.getByRole('combobox', { name: 'Choose a category' }));
    expect(fireEvent.keyDown(editor.getByRole('combobox', { name: 'Choose a category' }), { key: 'Enter' })).toBe(false);
    fireEvent.click(await screen.findByRole('option', { name: 'Gambling' }));
    expect(editor.getByRole('combobox', { name: 'Action of Gambling' })).toHaveValue('deny');
    fireEvent.click(editor.getByRole('button', { name: 'More options' }));
    fireEvent.change(editor.getByLabelText('Answer to a blocked name'), { target: { value: 'nodata' } });
    fireEvent.click(await editor.findByRole('switch', { name: /^TOP1M/ }));
    expect(editor.getByText(/It works once TOP1M is on/)).toBeInTheDocument();
    fireEvent.click(editor.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(operations(mock)).toHaveLength(1));
    expect(operations(mock)[0]![0]!.value).toEqual({ name: 'Mine', enabled: false, response: 'nodata', top1m: true, entries: [entry('f-typed', 'noAaaa'), entry('ut1/gambling', 'deny', 'category')] });
  });
});

describe('the DNS settings', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());
  const path = '/api/v1/config/pfblockerng/dnsSettings';
  const token = { secret: 'pfb_cloudflare_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
  const put = (init?: RequestInit) => jsonResponse(200, { value: { ...dnsDefaults, ...JSON.parse(String(init!.body)), cloudflareToken: undefined }, version: '4' });
  const written = (mock: ReturnType<typeof routes>) => mock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([, init]) => JSON.parse(String(init!.body)) as Record<string, unknown>);
  const stored = (value: object) => ({ [path]: { value: { ...dnsDefaults, ...value }, version: '3' }, [`PUT ${path}`]: put });
  async function openSettings() {
    renderDns();
    fireEvent.click(await screen.findByRole('tab', { name: 'Settings' }));
    await screen.findByRole('switch', { name: /^SafeSearch/ });
  }
  const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save DNS settings' }));

  it('saves every setting the first time, and starts TLD Allow with the common TLDs', async () => {
    let now: object = { value: null, version: '0' };
    const mock = routes({ [path]: () => jsonResponse(200, now), [`PUT ${path}`]: (init?: RequestInit) => { now = { value: JSON.parse(String(init!.body)), version: '1' }; return jsonResponse(200, now); } });
    await openSettings();
    fireEvent.click(screen.getByRole('switch', { name: /^TLD Allow/ }));
    expect(screen.getByLabelText('Allowed TLDs')).toHaveValue('com\nnet\norg\nedu\nca\nco\nio');
    fireEvent.change(screen.getByLabelText('Allowed TLDs'), { target: { value: 'com\n.Org # ours\nco.uk\ncom\n' } });
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).toEqual({ ...dnsDefaults, wildcardExclusions: [], tldAllow: true, tlds: ['com', 'org', 'co.uk'] });
    expect(new Headers(mock.mock.calls.find(([, init]) => init?.method === 'PUT')![1]!.headers).get('If-Match')).toBe('"pfblockerng.dnsSettings.0"');
    expect(await screen.findByText('Saved')).toBeInTheDocument();
  });

  it('opens at the settings from a link to them, and asks for a token only with Cloudflare as the source', async () => {
    routes(stored({ top1m: true, top1mTlds: ['com'] }));
    renderDns(allCaps, '/pfblockerng/dns?tab=settings');
    expect(await screen.findByLabelText('Source')).toHaveValue('tranco');
    expect(screen.queryByLabelText('Cloudflare API token')).toBeNull();
  });

  it('keeps what it does not show: lists of switches that are off, and the servers', async () => {
    const mock = routes(stored({ wildcardExclusions: ['a.example'], tlds: ['zip'], top1mTlds: ['com'], dohServers: ['dns.example'], top1mSource: 'cloudflare', cloudflareToken: token }));
    await openSettings();
    fireEvent.click(screen.getByRole('switch', { name: /^SafeSearch/ }));
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).toEqual({ ...dnsDefaults, safeSearch: true, wildcardExclusions: ['a.example'], tlds: ['zip'], top1mTlds: ['com'], dohServers: ['dns.example'], top1mSource: 'cloudflare', cloudflareToken: {} });
  });

  it('takes exclusions with Wildcard Blocking off, as they narrow Adblock rules too', async () => {
    const mock = routes(stored({ wildcard: false }));
    await openSettings();
    const field = screen.getByLabelText('Wildcard Blocking Exclusions');
    fireEvent.change(field, { target: { value: 'not a name' } });
    save();
    expect(await screen.findByText(/^not a name /)).toBeInTheDocument();
    fireEvent.change(field, { target: { value: 'example.com\ncom' } });
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).toMatchObject({ wildcard: false, wildcardExclusions: ['example.com', 'com'] });
  });

  it('says why it has no list of servers', async () => {
    routes({ ...stored({ blockDoh: true }), '/api/v1/pfblockerng/doh-servers': () => jsonResponse(503, { error: { code: 'DOH_SERVERS_UNAVAILABLE', message: 'No list.' } }) });
    await openSettings();
    expect(await screen.findByText('No list.')).toBeInTheDocument();
  });

  it('keeps the saved servers when their switch goes off after a change', async () => {
    const mock = routes({ ...stored({ blockDoh: true, dohServers: ['a.example'] }), '/api/v1/pfblockerng/doh-servers': { servers: ['a.example', 'dns.google'] } });
    await openSettings();
    fireEvent.click(screen.getByRole('combobox', { name: 'Servers to block' }));
    fireEvent.click(await screen.findByRole('option', { name: 'dns.google' }));
    fireEvent.click(screen.getByRole('switch', { name: /^Block DNS over HTTPS Servers/ }));
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).toMatchObject({ blockDoh: false, dohServers: ['a.example'] });
  });

  it('drops a change that a switch hides again, and says what the engine has against a hidden setting', async () => {
    const mock = routes({ ...stored({ idn: 'confusable', tlds: ['a.example'] }), [`PUT ${path}`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/tlds/0', message: 'Bad domain.' }] } }) });
    await openSettings();
    fireEvent.click(screen.getByRole('switch', { name: /^Block suspicious names too/ }));
    fireEvent.change(screen.getByLabelText('IDN Blocking'), { target: { value: 'off' } });
    save();
    expect(await screen.findByText(/Bad domain\./)).toBeInTheDocument();
    expect(written(mock)[0]).toMatchObject({ idn: 'off', idnSuspicious: false, tlds: ['a.example'] });
  });

  it.each([['dns.google', ['a.example', 'dns.google']], ['a.example', undefined]])('blocks the DNS over HTTPS servers that are chosen, or all: %s', async (clicked, servers) => {
    const mock = routes({ ...stored({ blockDoh: true, dohServers: ['a.example'] }), '/api/v1/pfblockerng/doh-servers': { servers: ['a.example', 'dns.google'] } });
    await openSettings();
    fireEvent.click(screen.getByRole('combobox', { name: 'Servers to block' }));
    fireEvent.click(await screen.findByRole('option', { name: clicked }));
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]!.dohServers).toEqual(servers);
  });

  it('takes the source of TOP1M while it is off, as a policy may use it', async () => {
    const mock = routes(stored({}));
    renderDns(allCaps, '/pfblockerng/dns?tab=settings');
    fireEvent.change(await screen.findByRole('combobox', { name: 'Source' }), { target: { value: 'majestic' } });
    expect(screen.queryByRole('textbox', { name: 'Number of domains' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Save DNS settings' }));
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).toEqual({ ...dnsDefaults, wildcardExclusions: [], top1mSource: 'majestic' });
  });

  it('asks for the token of Cloudflare, also while TOP1M is off', async () => {
    const mock = routes(stored({}));
    await openSettings();
    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'cloudflare' } });
    save();
    expect(await screen.findByText('Enter the token.')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Cloudflare API token'), { target: { value: 'typed' } });
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]!.cloudflareToken).toMatchObject({ set: 'typed', expectedVersion: '0' });
  });

  it.each([['', {}], ['typed', { secret: 'pfb_cloudflare_1', set: 'typed', expectedVersion: '1' }]])('keeps the stored token of Cloudflare until another one is typed: %j', async (typed, sent) => {
    const mock = routes(stored({ top1m: true, top1mTlds: ['com'], top1mSource: 'cloudflare', cloudflareToken: token }));
    await openSettings();
    fireEvent.click(screen.getByRole('switch', { name: /^SafeSearch/ }));
    if (typed) fireEvent.change(screen.getByLabelText('Cloudflare API token'), { target: { value: typed } });
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]!.cloudflareToken).toEqual(sent);
  });

  it.each(['', '2000000'])('refuses a number of domains that the list cannot have: %j', async (count) => {
    const mock = routes(stored({ top1m: true, top1mTlds: ['com'] }));
    await openSettings();
    fireEvent.change(screen.getByLabelText('Number of domains'), { target: { value: count } });
    fireEvent.blur(screen.getByLabelText('Number of domains'));
    save();
    expect(await screen.findByText('Enter a number from 1 to 1,000,000.')).toBeInTheDocument();
    expect(written(mock)).toEqual([]);
  });

  it('drops the stored token when another source is chosen', async () => {
    const mock = routes(stored({ top1m: true, top1mTlds: ['com'], top1mSource: 'cloudflare', cloudflareToken: token }));
    await openSettings();
    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'majestic' } });
    save();
    await waitFor(() => expect(written(mock)).toHaveLength(1));
    expect(written(mock)[0]).not.toHaveProperty('cloudflareToken');
  });

  it('names what is no domain name, and refuses an empty list of TLDs', async () => {
    const mock = routes(stored({ wildcard: true, tldAllow: true, tlds: ['com'] }));
    await openSettings();
    fireEvent.change(screen.getByLabelText('Wildcard Blocking Exclusions'), { target: { value: 'good.example\nnot good' } });
    fireEvent.change(screen.getByLabelText('Allowed TLDs'), { target: { value: '# none' } });
    save();
    expect(await screen.findByText('not good is not a domain name.')).toBeInTheDocument();
    expect(screen.getByText('Enter at least one TLD.')).toBeInTheDocument();
    expect(written(mock)).toEqual([]);
  });

  it('opens More options for a refusal there', async () => {
    routes({ ...stored({}), [`PUT ${path}`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/parsing', message: 'Not this one.' }] } }) });
    await openSettings();
    fireEvent.click(screen.getByRole('switch', { name: /^SafeSearch/ }));
    save();
    expect(await screen.findByText('Not this one.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
  });
});
