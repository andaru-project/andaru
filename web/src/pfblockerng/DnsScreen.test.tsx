import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbStatus } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import { setTimeZone } from '../timezone';
import type { Snapshot } from '../types';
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
  '/api/v1/config/pfblockerng/scripts': saved(),
  '/api/v1/config/pfblockerng/credentials': saved(),
  '/api/v1/pfblockerng/status': status,
  '/api/v1/pfblockerng/catalog': catalog,
  'POST /api/v1/config/changes': () => jsonResponse(200, { savedVersion: '9', items: [] }),
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

function renderDns(caps = allCaps) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter><DnsScreen api={api} session={session(caps)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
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

  it('lists the groups in order with what they hold and what failed', async () => {
    routes();
    renderDns();
    await screen.findByText('Ads');
    expect(cell(rowOf('Ads'), 'Entries').textContent).toBe('1 feed · 1 category');
    await waitFor(() => expect(cell(rowOf('Ads'), 'State').textContent).toContain('The server sent no list. It answered with HTTP status 404.'));
    expect(cell(rowOf('Ads'), 'State').textContent).toContain('Feed AdList');
    expect(cell(rowOf('Ads'), 'State').textContent).toContain('Last checked 2026-12-21 08:00');
    expect(cell(rowOf('Mine'), 'State').textContent).toBe('Off');
    expect(screen.queryByText('The DNS service is off')).toBeNull();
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
    for (const feed of ['Good Names', 'Bad Names']) {
      fireEvent.click(editor.getByRole('combobox', { name: 'Choose a feed' }));
      fireEvent.click(await screen.findByRole('option', { name: feed }));
    }
    const search = editor.getByRole('combobox', { name: 'Choose a feed' });
    // Enter with nothing highlighted does not save the group.
    expect(fireEvent.keyDown(search, { key: 'Enter', code: 'Enter' })).toBe(false);
    fireEvent.click(search);
    expect(await screen.findByRole('option', { name: 'Twin (Twin_B)' })).toBeInTheDocument();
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

  it('saves a new Custom List with the group that it was made in', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    fireEvent.click(editor.getByRole('button', { name: 'Add Custom List' }));
    const feed = within(await screen.findByRole('dialog', { name: /Custom List/ }));
    fireEvent.change(feed.getByLabelText(/^Name/), { target: { value: 'Zones' } });
    fireEvent.change(feed.getByLabelText('Content type'), { target: { value: 'tlds' } });
    fireEvent.change(feed.getByLabelText(/^Content(?! type)/), { target: { value: 'zip' } });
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

  it('adds no feed of the catalog that was taken out of the group again', async () => {
    const mock = routes();
    renderDns();
    const editor = await editorOf('Edit group 1, Ads');
    fireEvent.click(editor.getByRole('combobox', { name: 'Choose a feed' }));
    fireEvent.click(await screen.findByRole('option', { name: 'Bad Names' }));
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
    await waitFor(() => expect(cell(rowOf('Ads'), 'State').textContent).toMatch(/Failedut1\/adultThe server sent no list/));
  });

  it('shows a group to somebody who may not change it, with nothing to save', async () => {
    routes();
    renderDns(['configuration.read']);
    const editor = await editorOf('View group 1, Ads');
    expect(editor.getByText('ut1/adult')).toBeInTheDocument();
    expect(editor.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add DNS group' })).toBeNull();
  });
});
