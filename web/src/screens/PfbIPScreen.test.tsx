import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { PfbEntry, PfbFeed, PfbIPList, PfbStatus } from '../pfblockerng';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import { fakePolls } from '../test/timers';
import { setTimeZone } from '../timezone';
import type { Snapshot } from '../types';
import { PfbIPScreen } from './PfbIPScreen';

const allCaps = ['configuration.read', 'configuration.write', 'configuration.apply', 'status.read'];

const snapshot: Snapshot = { state: 'saved', savedVersion: '8', value: { links: [], segments: [], zones: [{ id: 'zon_wan', name: 'wan' }] } };

const dropFeed: PfbFeed = { id: 'id-drop', name: 'drop', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://example.com/drop.txt', format: 'auto' };
const typed: PfbFeed = { id: 'id-typed', name: 'typed', family: 'ipv4', kind: 'custom', text: '192.0.2.1' };
const sixFeed: PfbFeed = { ...dropFeed, id: 'id-six', name: 'six', family: 'ipv6', source: 'https://example.com/6.txt' };
const entries = (kind: PfbEntry['kind'], ...refs: string[]): PfbEntry[] => refs.map((ref) => ({ kind, ref, enabled: true }));

const deny: PfbIPList = { id: 'ipl_1', name: 'Drop', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: entries('feed', 'id-drop') };
const fresh: PfbIPList = { id: 'ipl_2', name: 'Fresh', enabled: true, family: 'ipv4', action: 'permit', inbound: { zones: ['zon_wan'] }, entries: entries('feed', 'id-typed') };
const v6: PfbIPList = { id: 'ipl_3', name: 'Six', enabled: true, family: 'ipv6', action: 'alias', entries: entries('feed', 'id-six') };
const unsaved: PfbIPList = { id: 'ipl_4', name: 'Later', enabled: true, family: 'ipv4', action: 'match', outbound: {}, entries: entries('feed', 'id-typed') };

const ordered = (...items: PfbIPList[]) => ({ state: 'saved', savedVersion: '8', version: '5', items: items.map((value) => ({ value, version: '2' })) });
const empty = { state: 'saved', savedVersion: '8', items: [] };

const catalog = {
  categories: { ip: [], dnsbl: [] },
  ipv4: [
    { id: 'id-isc', name: 'Internet Storm Center', shortName: 'ISC_Block', categories: [], source: 'https://isc.sans.edu/block.txt', every: '1h' },
    { id: 'id-q', name: 'Q-Feeds', shortName: 'QFeeds', categories: [], source: 'https://q.example/{api_token}', credential: 'qfeeds' },
  ], ipv6: [], dnsbl: [], credentials: {}, i18n: { en: {} },
};

const status: PfbStatus = {
  enabled: true, core: true, outpost: true, updating: false, update: null, waiting: true, applyPending: false, nextUpdate: '2026-12-22T10:15:00Z', nextScheduled: null,
  lists: [{ id: 'ipl_1' }, { id: 'ipl_2' }],
  feeds: [{ id: 'id-drop', checkedAt: '2026-12-21T08:00:00Z' }, { id: 'id-typed', checkedAt: null }],
  failures: [{ kind: 'feed', id: 'id-drop', name: 'drop', family: 'ipv4', since: '2026-12-21T09:00:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.httpStatus', params: { status: 404 } } }],
};

function renderIP(caps = allCaps, onSaved = vi.fn(), at = '/pfblockerng/ip') {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter initialEntries={[at]}><PfbIPScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
}

const base = { place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, reservedFilter: true };

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/pfblockerng/ipLists': ordered(deny, v6, fresh, unsaved),
  '/api/v1/config/pfblockerng/ipFeeds': { ...empty, items: [dropFeed, typed, sixFeed].map((value) => ({ value, version: '1' })) },
  '/api/v1/config/pfblockerng/scripts': empty,
  '/api/v1/config/pfblockerng/credentials': empty,
  '/api/v1/pfblockerng/status': status,
  '/api/v1/pfblockerng/catalog': catalog,
  '/api/v1/pfblockerng/unlocks': { enabled: true, queued: false, unlocks: [] },
  '/api/v1/pfblockerng/countries': { countries: [{ code: 'BR', continent: 'southAmerica' }, { code: 'DE', continent: 'europe' }, { code: 'FR', continent: 'europe' }, { code: 'JP', continent: 'asia' }] },
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

const rowOf = (name: string) => screen.getByText(name, { selector: 'p' }).closest('tr')!;
const cell = (row: HTMLElement, label: string) => row.querySelector<HTMLElement>(`[data-label="${label}"]`)!;

// A browser takes the focus from a button that is disabled; jsdom does not.
const press = (button: HTMLElement) => { act(() => button.focus()); fireEvent.click(button); act(() => button.blur()); };

describe('PfbIPScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());

  it('colors a state and not an action, so that red means a failure', async () => {
    const exempt: PfbIPList = { ...unsaved, id: 'ipl_5', name: 'Spare', action: 'exempt', outbound: undefined };
    const alias: PfbIPList = { ...unsaved, id: 'ipl_6', name: 'Mine', action: 'alias', outbound: undefined };
    const off: PfbIPList = { ...deny, id: 'ipl_7', name: 'Resting', enabled: false };
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered(deny, fresh, unsaved, exempt, alias, off) });
    renderIP();
    await screen.findByText('Drop', { selector: 'p' });
    const actions = [['Drop', 'Deny'], ['Fresh', 'Permit'], ['Later', 'Match'], ['Spare', 'Exempt'], ['Mine', 'Alias']];
    expect(actions.map(([name, action]) => badgeColor(within(cell(rowOf(name), 'Action')).getByText(action)))).toEqual(actions.map(() => 'gray'));
    expect((await within(rowOf('Drop')).findAllByText('Failed')).map((b) => [b.closest('td')!.dataset.label, badgeColor(b)])).toEqual([['State', 'red']]);
    expect(within(rowOf('Fresh')).queryByText('Failed')).toBeNull();
    // A list that is off shares the feed that failed, and its state says only that it is off.
    expect(within(rowOf('Resting')).queryByText('Failed')).toBeNull();
  });

  it('lists a family in Core\'s order with what the status knows of each list', async () => {
    routes();
    renderIP();
    await screen.findByText('Drop');
    const rows = within(screen.getByRole('table', { name: 'IPv4 groups' })).getAllByRole('row').slice(1);
    expect(rows.map((r) => cell(r, 'Name').querySelector('p')!.textContent)).toEqual(['Drop', 'Fresh', 'Later']);
    expect(cell(rowOf('Drop'), 'State').textContent).toContain('Last checked 2026-12-21 08:00');
    expect(cell(rowOf('Drop'), 'State').textContent).not.toContain('Empty');
    expect(cell(rowOf('Drop'), 'State').textContent).toContain('The server sent no list. It answered with HTTP status 404.');
    expect(within(cell(rowOf('Drop'), 'State')).getByRole('link', { name: 'Feed drop' })).toHaveAttribute('href', '/pfblockerng/feeds?family=ipv4#feed-id-drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('Empty until its first Update');
    expect(cell(rowOf('Later'), 'State').textContent).toBe('Not in effect yet: apply the change on Review and apply');
    expect(within(cell(rowOf('Later'), 'State')).getByRole('link', { name: 'Review and apply' })).toHaveAttribute('href', '/changes');
    expect(cell(rowOf('Fresh'), 'Action').textContent).toBe('PermitInbound, narrowed');
    expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['General', 'IPv4 (3)', 'IPv6 (1)', 'GeoIP', 'Reputation', 'CrowdSec', 'HAProxy']);
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6 (1)' }));
    expect(await screen.findByText('Six')).toBeInTheDocument();
    expect(cell(rowOf('Six'), 'Action').textContent).toBe('AliasNo rule');
  });

  it('shows what the firewall holds of each list and what its rule matched, and no zero for what is unknown', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(deny, v6, fresh, unsaved, { ...fresh, id: 'ipl_6', name: 'Odd' }, { ...unsaved, id: 'ipl_7', name: 'Quiet', enabled: false }),
      '/api/v1/status/rule-counters': {
        rules: { 'list:ipl_1': { packets: 12, bytes: 3400 } }, policies: {}, totals: { blocked: { packets: 0, bytes: 0 }, allowed: { packets: 0, bytes: 0 } },
        sets: {
          pfB_Drop_v4: { list: 'ipl_1', entries: 1234567, packets: 12, bytes: 3400 },
          pfB_Fresh_v4: { list: 'ipl_2', entries: 0, packets: 0, bytes: 0 },
          pfB_Later_v4: { list: 'ipl_4', entries: 1, packets: 3, bytes: 180 },
          pfB_Odd_v4: { list: 'ipl_6', entries: null, packets: -1, bytes: 'x' },
          pfB_Combined_v4: { list: 'combined:deny', entries: 42, packets: 0, bytes: 0 },
        },
      },
    });
    renderIP();
    await screen.findByText('Drop');
    await waitFor(() => expect(cell(rowOf('Drop'), 'In the firewall').textContent).toContain('1,234,567 entries'));
    expect(cell(rowOf('Drop'), 'In the firewall').textContent).toContain('Packets 12');
    expect(cell(rowOf('Fresh'), 'In the firewall').textContent).toContain('0 entries');
    expect(cell(rowOf('Later'), 'In the firewall').textContent).toContain('1 entry');
    expect(cell(rowOf('Later'), 'In the firewall').textContent).toContain('Since the rules were last loaded');
    expect(cell(rowOf('Odd'), 'In the firewall').textContent).toContain('Entries unknown');
    expect(cell(rowOf('Odd'), 'In the firewall').textContent).toContain('Packets 0');
    expect(cell(rowOf('Quiet'), 'In the firewall').textContent).toBe('Off');
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6 (1)' }));
    expect(cell(await screen.findByText('Six', { selector: 'p' }).then((p) => p.closest('tr')!), 'In the firewall').textContent).toBe('Not in the firewall yet');
    fireEvent.click(screen.getByRole('tab', { name: 'General' }));
    expect(await screen.findByText('IPv4: 42 entries')).toBeInTheDocument();
  });

  it('opens the list that Firewall › Rules links to, on its tab', async () => {
    routes();
    renderIP(allCaps, vi.fn(), '/pfblockerng/ip?family=ipv6&list=ipl_3');
    expect(await screen.findByRole('dialog', { name: 'Edit Six' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'IPv6 (1)' })).toHaveAttribute('aria-selected', 'true');
    // Once: closed, the tab left and shown again, it stays closed.
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('tab', { name: 'IPv4 (3)' }));
    await screen.findByText('Drop');
    fireEvent.click(screen.getByRole('tab', { name: 'IPv6 (1)' }));
    await screen.findByText('Six', { selector: 'p' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('reads the unlocks again on Refresh', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }); // no poll reads them instead
    onTestFinished(() => { vi.useRealTimers(); });
    const fetch = routes();
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    await screen.findByText('No address is unlocked.');
    const reads = () => fetch.mock.calls.filter(([path]) => path === '/api/v1/pfblockerng/unlocks').length;
    expect(reads()).toBe(1);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(reads()).toBe(2));
  });

  it('opens on the unlocks when the dashboard links to them', async () => {
    routes({ '/api/v1/pfblockerng/unlocks': { enabled: true, queued: false, unlocks: [] } });
    renderIP(allCaps, vi.fn(), '/pfblockerng/ip?tab=general#pfb-unlocks');
    expect((await screen.findByRole('heading', { name: 'Temporary unlocks' })).id).toBe('pfb-unlocks');
  });

  it.each([['reputation', 'Reputation'], ['geoip', 'GeoIP'], ['crowdsec', 'CrowdSec']])('opens on the tab that a page links to: %s', async (tab, name) => {
    routes();
    renderIP(allCaps, vi.fn(), `/pfblockerng/ip?tab=${tab}`);
    expect(await screen.findByRole('tab', { name, selected: true })).toBeInTheDocument();
  });

  it('offers an unlock to whoever may apply, not to whoever may only write', async () => {
    routes();
    renderIP(['configuration.read', 'configuration.write']);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    const section = await screen.findByRole('region', { name: 'Temporary unlocks' });
    expect(await within(section).findByText('No address is unlocked.')).toBeInTheDocument();
    expect(within(section).queryByRole('button')).toBeNull();
    expect(screen.getByRole('button', { name: 'Save IP settings' })).toBeInTheDocument();
  });

  it('has the temporary unlocks on General, outside the form that is saved', async () => {
    const fetch = routes({ 'POST /api/v1/pfblockerng/unlocks': { queued: false } });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    const section = await screen.findByRole('region', { name: 'Temporary unlocks' });
    const save = screen.getByRole('button', { name: 'Save IP settings' });
    expect(save.closest('form')!.contains(section)).toBe(false);
    const field = await within(section).findByLabelText('Blocked address');
    await userEvent.type(field, '192.0.2.1{Enter}');
    await waitFor(() => expect(field).toHaveValue(''));
    expect(save).toBeDisabled();
    expect(fetch.mock.calls.filter(([, init]) => init?.method && init.method !== 'GET').map(([url, init]) => `${init!.method} ${String(url)}`)).toEqual(['POST /api/v1/pfblockerng/unlocks']);
  });

  it('reads the counters again on Refresh', async () => {
    const fetch = routes({ '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: {}, sets: {} } });
    renderIP();
    await screen.findByText('Drop');
    const reads = () => fetch.mock.calls.filter(([path]) => path === '/api/v1/status/rule-counters').length;
    await waitFor(() => expect(reads()).toBe(1));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(reads()).toBe(2));
  });

  it('says the counters shown are from the last read when a new read fails', async () => {
    let failing = false;
    const fetch = routes({ '/api/v1/status/rule-counters': () => failing ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No firewall.' } }) : jsonResponse(200, { rules: {}, policies: {}, totals: {}, sets: {} }) });
    renderIP();
    await screen.findByText('Drop');
    // The answer is chosen when the request is made, so the first read succeeds whenever it lands.
    await waitFor(() => expect(fetch.mock.calls.some(([path]) => path === '/api/v1/status/rule-counters')).toBe(true));
    expect(screen.queryByText(/could not be read again/)).toBeNull();
    failing = true;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('The counters could not be read again: the figures shown are from the last read.')).toBeInTheDocument();
  });

  it('shows no firewall column to somebody who may not read the status', async () => {
    routes({ '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: {}, sets: {} } });
    renderIP(['configuration.read']);
    await screen.findByText('Drop');
    expect(screen.queryByRole('columnheader', { name: 'In the firewall' })).toBeNull();
  });

  it('links the order text to IP › General, and the editor to no other page', async () => {
    routes();
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 2, Fresh' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Alias' }));
    expect(within(drawer).queryByRole('link')).toBeNull();
    fireEvent.click(within(drawer).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'IP › General' }));
    expect(await screen.findByRole('tab', { name: 'General', selected: true })).toBeInTheDocument();
  });

  it('infers no time: a list is in effect once an Update ended, a change waits, and one turned off works until applied', async () => {
    const update = { trigger: 'manual', startedAt: '2026-12-22T10:00:00Z', finishedAt: '2026-12-22T10:01:00Z', result: 'success' };
    const lists = [...status.lists, { id: 'ipl_4' }];
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(deny, fresh, { ...unsaved, enabled: false }, { ...v6, family: 'ipv4', id: 'ipl_5', name: 'Gone', enabled: false }),
      '/api/v1/pfblockerng/status': { ...status, waiting: false, update, lists },
    });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('In effect');
    expect(cell(rowOf('Drop'), 'State').textContent).toMatch(/^Last checked 2026-12-21 08:00/);
    expect(cell(rowOf('Later'), 'State').textContent).toBe('Off once the change is applied. Until then it still works.');
    expect(cell(rowOf('Gone'), 'State').textContent).toBe('Off');
  });

  it('says a list is in effect while an Update runs, as a running one proves nothing', async () => {
    const update = { trigger: 'manual', startedAt: '2026-12-22T10:00:00Z', finishedAt: null };
    routes({ '/api/v1/pfblockerng/status': { ...status, waiting: false, updating: true, update } });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('In effect');
  });

  it('says no In effect beside a failure without a check, and Off only when the status shows it', async () => {
    const update = { trigger: 'manual', startedAt: '2026-12-22T10:00:00Z', finishedAt: '2026-12-22T10:01:00Z', result: 'success' };
    const failure = { ...status.failures[0], kind: 'list' as const, id: 'ipl_2', name: 'Fresh' };
    routes({ '/api/v1/pfblockerng/status': { ...status, waiting: false, update, failures: [failure] } });
    const { unmount } = renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).not.toContain('In effect');
    expect(cell(rowOf('Fresh'), 'State').textContent).toContain('The server sent no list.');
    unmount();
    // Without the right to read the state, a list saved as off says nothing of whether it still works.
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, enabled: false }) });
    renderIP(['configuration.read', 'configuration.write']);
    await screen.findByText('Drop');
    expect(cell(rowOf('Drop'), 'State').textContent).toBe('');
  });

  it('says that a change waits for the next Update once an Update has ended', async () => {
    const update = { trigger: 'manual', startedAt: '2026-12-22T10:00:00Z', finishedAt: '2026-12-22T10:01:00Z', result: 'success' };
    routes({ '/api/v1/pfblockerng/status': { ...status, update } });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('A change waits for the next Update');
    expect(cell(rowOf('Drop'), 'State').textContent).toMatch(/^A change waits for the next UpdateLast checked 2026-12-21 08:00/);
  });

  it('says that an apply waits for its confirmation, before which no Update follows', async () => {
    const update = { trigger: 'manual', startedAt: '2026-12-22T10:00:00Z', finishedAt: '2026-12-22T10:01:00Z', result: 'success' };
    routes({ '/api/v1/pfblockerng/status': { ...status, applyPending: true, nextUpdate: null, update } });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('Waits for the apply to be confirmed');
  });

  it('shows odd status to somebody who may read it without breaking', async () => {
    routes({ '/api/v1/pfblockerng/status': { ...status, lists: null, feeds: null, failures: null } });
    renderIP(['configuration.read', 'status.read']);
    await waitFor(() => expect(cell(rowOf('Drop'), 'State').textContent).toBe('Not in effect yet: apply the change on Review and apply'));
  });

  it('shows no state while the status is first read', async () => {
    routes({ '/api/v1/pfblockerng/status': () => new Promise<Response>(() => {}) });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Drop'), 'State').textContent).toBe('');
    expect(screen.queryByText('State unknown')).toBeNull();
  });

  it('shows a viewer the lists without changing them, and why there is no state', async () => {
    const fetched = routes();
    renderIP(['configuration.read']);
    await screen.findByText('Drop');
    expect(screen.getByText(/You may not see the state of pfBlockerNG/)).toBeInTheDocument();
    expect(fetched.mock.calls.some(([url]) => String(url).includes('/pfblockerng/status'))).toBe(false);
    expect(screen.queryByRole('button', { name: /Add IPv4 group|Edit|Delete|Change order/ })).toBeNull();
    expect(screen.queryByRole('switch')).toBeNull();
    expect(cell(rowOf('Drop'), 'On').textContent).toBe('on');
    // The list opens to be read, its switches as words, with nothing to save.
    fireEvent.click(screen.getByRole('button', { name: 'View group 1, Drop' }));
    const drawer = await screen.findByRole('dialog', { name: 'Drop (read only)' });
    expect(within(drawer).getByText('Enabled: on')).toBeInTheDocument();
    expect(within(drawer).getByText('Inbound: on')).toBeInTheDocument();
    expect(within(drawer).queryByRole('switch')).toBeNull();
    expect(within(drawer).queryByRole('button', { name: /Save|Add feed|Remove feed/ })).toBeNull();
    expect(within(drawer).getAllByRole('button', { name: 'Close' })).toHaveLength(2);
  });

  it('shows a viewer every part of a list, its pickers fixed', async () => {
    routes();
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: 'View group 2, Fresh' }));
    const drawer = await screen.findByRole('dialog', { name: 'Fresh (read only)' });
    // Nothing is folded away, also the parts that are empty.
    expect(within(drawer).queryByRole('button', { name: /Match only some traffic|More options/ })).toBeNull();
    expect(within(drawer).getByLabelText(/^CIDR limit/)).toBeVisible();
    expect(within(drawer).getByText('typed')).toBeVisible();
    expect(within(drawer).getByText('No AS number.')).toBeVisible();
    const zones = within(drawer).getAllByRole('combobox', { name: /^Only traffic that arrives by/ })[0];
    expect(zones).toHaveAttribute('readonly');
    for (const ports of within(drawer).getAllByRole('combobox', { name: /^Only these ports/ })) expect(ports).toHaveAttribute('readonly');
    fireEvent.click(zones);
    expect(screen.queryByRole('listbox')).toBeNull();
    expect(within(drawer).queryByRole('button', { name: /remove|clear/i })).toBeNull();
  });

  it('opens a script to be read by somebody who may not change it', async () => {
    routes({ '/api/v1/config/pfblockerng/scripts': { ...empty, items: [{ value: { id: 'lsc_1', name: 'ip_pre_x.star', content: 'pass' }, version: '1' }] } });
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'View ip_pre_x.star' }));
    const modal = await screen.findByRole('dialog', { name: 'ip_pre_x.star (read only)' });
    expect(within(modal).getByRole('textbox', { name: /Content|Script/ })).toHaveAttribute('readonly');
    expect(within(modal).queryByRole('button', { name: 'Save' })).toBeNull();
  });

  it('adds a list of feeds, one of them of the catalog, and shows a refusal of that feed at its entry', async () => {
    let body: { operations?: unknown[] } = {};
    routes({
      'POST /api/v1/config/changes': (init: RequestInit) => {
        body = JSON.parse(String(init.body));
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/operations/0/value/source', message: 'Not this one.' }] } });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 group' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Empty until its first Update')).toBeInTheDocument();
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Name/ }), { target: { value: 'Local' } });
    const pick = async (name: RegExp) => { fireEvent.click(within(drawer).getByRole('combobox', { name: 'Choose a feed' })); fireEvent.click(await screen.findByRole('option', { name })); };
    await pick(/^drop/);
    // One that signs in with credentials that are not saved cannot be chosen.
    fireEvent.click(within(drawer).getByRole('combobox', { name: 'Choose a feed' }));
    expect(await screen.findByRole('option', { name: 'Q-Feeds (QFeeds) (needs a credential set: add it on pfBlockerNG › Feeds › Credentials)' })).toHaveAttribute('data-combobox-disabled', 'true');
    fireEvent.click(await screen.findByRole('option', { name: 'Internet Storm Center (ISC_Block)' }));
    fireEvent.click(within(drawer).getByRole('switch', { name: 'drop enabled' }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add group' }));
    expect(await within(drawer).findByText('Not this one.')).toBeInTheDocument();
    await waitFor(() => expect(within(drawer).getByRole('switch', { name: 'Internet Storm Center enabled' })).toHaveFocus());
    expect(body.operations).toEqual([
      { op: 'create', collection: 'pfblockerng.ipFeeds', value: { id: 'id-isc', name: 'ISC_Block', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: '1h' }, source: 'https://isc.sans.edu/block.txt', format: 'auto' } },
      { op: 'create', collection: 'pfblockerng.ipLists', value: { name: 'Local', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: [{ kind: 'feed', ref: 'id-drop', enabled: false }, { kind: 'feed', ref: 'id-isc', enabled: true }] } },
    ]);
  });

  it('adds AS numbers in one form, each once, and removes an entry', async () => {
    let body: unknown;
    routes({ 'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: deny, version: '3' }); } });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('button', { name: 'AS numbers' }));
    const number = await drawer.findByRole('textbox', { name: 'Add an AS number' });
    for (const text of ['as64496', '64496', 'example']) {
      fireEvent.change(number, { target: { value: text } });
      fireEvent.click(drawer.getByRole('button', { name: 'Add number' }));
    }
    expect(drawer.getByText('Enter an AS number, such as AS64496.')).toBeInTheDocument();
    fireEvent.change(number, { target: { value: '' } });
    fireEvent.click(drawer.getByRole('button', { name: 'Remove drop' }));
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ entries: [{ kind: 'asn', ref: 'AS64496', enabled: true }] }));
  });

  it('saves an AS number that was typed and not added, and refuses one that is none', async () => {
    let body: { entries?: PfbEntry[] } | undefined;
    routes({ 'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: deny, version: '3' }); } });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('button', { name: 'AS numbers' }));
    const typed = await drawer.findByRole('textbox', { name: 'Add an AS number' });
    fireEvent.change(typed, { target: { value: 'example' } });
    // Folded away, a number that is none still opens its part, and takes the focus.
    fireEvent.click(drawer.getByRole('button', { name: 'AS numbers' }));
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    expect(await drawer.findByText('Enter an AS number, such as AS64496.')).toBeInTheDocument();
    // The part was away, so its input is another one now.
    const shown = drawer.getByRole('textbox', { name: 'Add an AS number' });
    expect(shown).toHaveValue('example');
    await waitFor(() => expect(shown).toHaveFocus());
    expect(body).toBeUndefined();
    fireEvent.change(shown, { target: { value: '64500' } });
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body?.entries).toEqual([...entries('feed', 'id-drop'), ...entries('asn', 'AS64500')]));
  });

  it('leaves the countries one by one open or closed as the person has them', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', 'DE', 'FR') }) });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    const each = drawer.getByText('Turn countries on or off one by one').closest('details')!;
    expect(each.open).toBe(false);
    each.open = true;
    fireEvent.click(drawer.getByRole('switch', { name: 'Germany enabled' }));
    fireEvent.click(drawer.getByRole('switch', { name: 'Germany enabled' }));
    expect(each.open).toBe(true);
    each.open = false;
    fireEvent.click(drawer.getByRole('switch', { name: 'Germany enabled', hidden: true }));
    expect(each.open).toBe(false);
  });

  it('shows a feed from a list as one of the catalog to a viewer', async () => {
    const feeds = { ...empty, items: [{ value: { ...dropFeed, id: 'id-isc', name: 'isc' }, version: '1' }] };
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('feed', 'id-isc') }), '/api/v1/config/pfblockerng/ipFeeds': feeds });
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: 'View group 1, Drop' }));
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'View isc' }));
    expect(await screen.findByText('A predefined feed')).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Address' })).toHaveValue('https://isc.sans.edu/block.txt');
  });

  it('says in a list that the catalog cannot be read, and reads it again', async () => {
    let broken = true;
    routes({ '/api/v1/pfblockerng/catalog': () => (broken ? jsonResponse(503, { error: { code: 'CATALOG_UNAVAILABLE', message: 'No catalog.' } }) : jsonResponse(200, catalog)) });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(await drawer.findByText('The feeds catalog is unavailable')).toBeInTheDocument();
    broken = false;
    press(drawer.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(drawer.queryByText('The feeds catalog is unavailable')).toBeNull());
    await waitFor(() => expect(drawer.getByRole('heading', { level: 2 })).toHaveFocus());
    fireEvent.click(drawer.getByRole('combobox', { name: 'Choose a feed' }));
    expect(await screen.findByRole('option', { name: 'Internet Storm Center (ISC_Block)' })).toBeInTheDocument();
  });

  it('edits a feed from a list, and names the other groups that the change acts on', async () => {
    let body: { operations?: unknown[] } = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(deny, { ...fresh, entries: entries('feed', 'id-drop') }),
      'POST /api/v1/config/changes': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { savedVersion: '9', results: [] }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Edit Drop' })).getByRole('button', { name: 'Edit drop' }));
    const editor = await screen.findByRole('dialog', { name: 'Edit drop' });
    expect(within(editor).getByText('Changes here also act on these groups: Fresh.')).toBeInTheDocument();
    fireEvent.change(within(editor).getByRole('combobox', { name: 'Download mode' }), { target: { value: 'hold' } });
    fireEvent.click(within(editor).getByRole('button', { name: 'Save feed' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit drop' })).toBeNull());
    const { id, ...value } = dropFeed;
    expect(body.operations).toEqual([{ op: 'replace', collection: 'pfblockerng.ipFeeds', id, expectedVersion: '1', value: { ...value, state: 'hold' } }]);
    // The list stays open, with the feed in it once.
    expect(within(screen.getByRole('dialog', { name: 'Edit Drop' })).getAllByRole('switch', { name: 'drop enabled' })).toHaveLength(1);
  });

  it('edits a feed again as it was saved while the page has an older answer, and as the server has it once that is newer', async () => {
    const bodies: Array<{ operations: Array<{ expectedVersion?: string; value: PfbFeed }> }> = [];
    // After the first save the feeds are read as they were before it; after the second, as somebody else has saved them since.
    // The configuration's version is another one than the feed's.
    routes({
      '/api/v1/config/pfblockerng/ipFeeds': () => jsonResponse(200, { ...empty, items: [bodies.length < 2 ? { value: dropFeed, version: '1' } : { value: { ...dropFeed, name: 'theirs' }, version: '15' }] }),
      'POST /api/v1/config/changes': (init: RequestInit) => {
        bodies.push(JSON.parse(String(init.body)));
        return jsonResponse(200, { savedVersion: '20', items: [{ collection: 'pfblockerng.ipFeeds', id: 'id-drop', version: String(8 + bodies.length) }] });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const change = async (name: string, to: string) => {
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Edit Drop' })).getByRole('button', { name: `Edit ${name}` }));
      const editor = within(await screen.findByRole('dialog', { name: `Edit ${name}` }));
      fireEvent.change(editor.getByRole('textbox', { name: /^Name/ }), { target: { value: to } });
      fireEvent.click(editor.getByRole('button', { name: 'Save feed' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: `Edit ${name}` })).toBeNull());
    };
    await change('drop', 'renamed');
    await change('renamed', 'again');
    await change('theirs', 'last');
    expect(bodies.map((b) => [b.operations[0].expectedVersion, b.operations[0].value.name])).toEqual([['1', 'renamed'], ['9', 'again'], ['15', 'last']]);
  });

  it('reads the feeds again when somebody else has added the feed of the catalog, so that the next save takes theirs', async () => {
    let theirs = false;
    const bodies: Array<{ entries?: PfbEntry[] }> = [];
    const isc: PfbFeed = { ...dropFeed, id: 'id-isc', name: 'theirs' };
    routes({
      '/api/v1/config/pfblockerng/ipFeeds': () => jsonResponse(200, { ...empty, items: [dropFeed, typed, sixFeed, ...(theirs ? [isc] : [])].map((value) => ({ value, version: '1' })) }),
      'POST /api/v1/config/changes': () => {
        theirs = true;
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/operations/0/value/id', message: 'Object already exists.', key: 'config.changes.objectExists' }] } });
      },
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { bodies.push(JSON.parse(String(init.body))); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog', { name: 'Edit Drop' }));
    const pick = async () => { fireEvent.click(drawer.getByRole('combobox', { name: 'Choose a feed' })); fireEvent.click(await screen.findByRole('option', { name: 'Internet Storm Center (ISC_Block)' })); };
    // Taken out and chosen again, its name is still the catalog's.
    await pick();
    fireEvent.click(drawer.getByRole('button', { name: 'Remove Internet Storm Center' }));
    await pick();
    expect(drawer.getByRole('switch', { name: 'Internet Storm Center enabled' })).toBeInTheDocument();
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    expect(await drawer.findByRole('switch', { name: 'theirs enabled' })).toBeInTheDocument();
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(bodies.map((b) => b.entries)).toEqual([entries('feed', 'id-drop', 'id-isc')]));
  });

  it('closes the editor of a list it added, and shows the list', async () => {
    const local: PfbIPList = { ...fresh, id: 'ipl_5', name: 'Local' };
    let added = false;
    routes({
      '/api/v1/config/pfblockerng/ipLists': () => jsonResponse(200, added ? ordered(deny, v6, fresh, unsaved, local) : ordered(deny, v6, fresh, unsaved)),
      'POST /api/v1/config/pfblockerng/ipLists': () => { added = true; return jsonResponse(201, { value: local, version: '1' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 group' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Name/ }), { target: { value: 'Local' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'AS numbers' }));
    fireEvent.change(await within(drawer).findByRole('textbox', { name: 'Add an AS number' }), { target: { value: 'AS64496' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add number' }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByRole('button', { name: 'Edit group 4, Local' })).toBeInTheDocument();
  });

  it('reads the lists again when a save meets a list changed elsewhere, so the list opens as it is now', async () => {
    let changed = false;
    routes({
      '/api/v1/config/pfblockerng/ipLists': () => jsonResponse(200, changed ? ordered({ ...deny, name: 'Drop now' }, v6, fresh, unsaved) : ordered(deny, v6, fresh, unsaved)),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => { changed = true; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('button', { name: 'Edit group 1, Drop now', hidden: true })).toBeInTheDocument();
    // The draft stays open with the conflict until it is closed.
    expect(screen.getByRole('dialog')).toBe(drawer);
  });

  it('names the pfBlockerNG lists a rule of a list takes', async () => {
    const lists = { ipLists: [{ id: 'ipl_3', name: 'Six', enabled: true, family: 'ipv6', action: 'alias' }] };
    routes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, pfblockerng: lists } },
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, inbound: { addresses: ['ipl_3'] } }, v6),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    expect(await within(drawer).findByText('Six (pfBlockerNG IPv6 group)', { selector: 'span' })).toBeInTheDocument();
  });

  it('moves a list in its family, sends the whole order, and shows the move until the page has read it', async () => {
    const user = userEvent.setup();
    let read: (response: Response) => void = () => {};
    let moved = false;
    let order: unknown;
    routes({
      '/api/v1/config/pfblockerng/ipLists': () => (moved ? new Promise<Response>((resolve) => { read = resolve; }) : jsonResponse(200, ordered(deny, v6, fresh, unsaved))),
      'PUT /api/v1/config/pfblockerng/ipLists/order': (init: RequestInit) => { order = JSON.parse(String(init.body)); moved = true; return jsonResponse(200, { order: [], version: '6' }); },
    });
    renderIP();
    await screen.findByText('Later');
    await user.click(screen.getByRole('button', { name: 'Change order' }));
    const rows = () => within(screen.getByRole('table', { name: 'IPv4 groups' })).getAllByRole('row').slice(1);
    rows().forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
    screen.getByRole('button', { name: 'Move group 3, Later' }).focus();
    await user.keyboard('[Space]');
    await user.keyboard('[ArrowUp]');
    await user.keyboard('[Space]');
    // The IPv6 group keeps its place among them.
    await waitFor(() => expect(order).toEqual(['ipl_1', 'ipl_3', 'ipl_4', 'ipl_2']));
    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Move group/ })[1]).toHaveAttribute('data-disabled'));
    expect(rows().map((r) => within(r).getAllByRole('cell')[2].querySelector('p')!.textContent)).toEqual(['Drop', 'Later', 'Fresh']);
    read(jsonResponse(200, ordered(deny, v6, unsaved, fresh)));
    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Move group/ })[1]).not.toHaveAttribute('data-disabled'));
    expect(rows().map((r) => within(r).getAllByRole('cell')[2].querySelector('p')!.textContent)).toEqual(['Drop', 'Later', 'Fresh']);
  });

  it('turns a list off as it is saved, and deletes one once asked', async () => {
    const sent: Array<{ method: string; body?: unknown; match: string | null }> = [];
    const record = (method: string) => (init: RequestInit) => {
      sent.push({ method, ...(init.body ? { body: JSON.parse(String(init.body)) } : {}), match: new Headers(init.headers).get('If-Match') });
      return method === 'DELETE' ? new Response(null, { status: 204 }) : jsonResponse(200, { value: { ...deny, enabled: false }, version: '3' });
    };
    const onSaved = vi.fn();
    routes({
      // The page reads the list as saved: off once the PUT went out.
      '/api/v1/config/pfblockerng/ipLists': () => jsonResponse(200, ordered({ ...deny, enabled: sent.length === 0 }, v6, fresh, unsaved)),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': record('PUT'), 'DELETE /api/v1/config/pfblockerng/ipLists/ipl_2': record('DELETE'),
    });
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('switch', { name: 'group 1, Drop enabled' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: 'PUT', body: { ...deny, id: undefined, enabled: false }, match: '"ipl_1.2"' });
    await waitFor(() => expect(screen.getByRole('switch', { name: 'group 1, Drop enabled' })).toBeEnabled());
    expect(screen.getByRole('switch', { name: 'group 1, Drop enabled' })).not.toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Delete group 2, Fresh' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete group' });
    expect(sent).toHaveLength(1);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete group' }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({ method: 'DELETE', match: '"ipl_2.2"' });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(onSaved).toHaveBeenCalledTimes(2);
  });

  it('keeps scripts that a feed uses, and leads to the credentials on Feeds', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipFeeds': { ...empty, items: [{ value: { ...dropFeed, script: 'lsc_1' }, version: '1' }] },
      '/api/v1/config/pfblockerng/scripts': { ...empty, items: [{ value: { id: 'lsc_1', name: 'ip_pre_x.star', content: 'x' }, version: '1' }] },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect((await screen.findByText('drop (IPv4)')).closest('td')).toHaveClass('labelled');
    // The button answers with the reason, which a hint on a button that is off would keep from touch and keyboard.
    fireEvent.click(await screen.findByRole('button', { name: 'Delete ip_pre_x.star' }));
    const ask = await screen.findByRole('dialog');
    expect(ask).toHaveTextContent('drop (IPv4)');
    expect(within(ask).queryByRole('button', { name: /^Delete/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add credential set' })).toBeNull();
    expect(screen.getByRole('link', { name: 'pfBlockerNG › Feeds › Credentials' })).toHaveAttribute('href', '/pfblockerng/feeds?tab=credentials');
  });

  it('reads the scripts again when the save of a script meets a change made elsewhere', async () => {
    let changed = false;
    routes({
      '/api/v1/config/pfblockerng/scripts': () => jsonResponse(200, { ...empty, items: [{ value: { id: 'lsc_1', name: changed ? 'ip_pre_now.star' : 'ip_pre_x.star', content: 'x' }, version: changed ? '2' : '1' }] }),
      'PUT /api/v1/config/pfblockerng/scripts/lsc_1': () => { changed = true; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Edit ip_pre_x.star' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('button', { name: 'Edit ip_pre_now.star', hidden: true })).toBeInTheDocument();
  });

  it('holds the fields of a script while its save runs', async () => {
    routes({
      'POST /api/v1/config/pfblockerng/scripts': () => new Promise<Response>(() => {}),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Add script' }));
    const modal = await screen.findByRole('dialog', { name: 'Add script' });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^File name/ }), { target: { value: 'ip_pre_x.star' } });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^Script/ }), { target: { value: 'def transform(text, family):\n    return text' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(modal).getByRole('textbox', { name: /^File name/ })).toBeDisabled());
    expect(within(modal).getByRole('textbox', { name: /^Script/ })).toBeDisabled();
  });

  it('says what a Permit group does not open, and what an alias list is for', async () => {
    routes();
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 2, Fresh' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Only traffic through the firewall')).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Alias' }));
    expect(within(drawer).queryByText('Only traffic through the firewall')).toBeNull();
    expect(within(drawer).queryByRole('switch', { name: /Inbound/ })).toBeNull();
    expect(within(drawer).getByRole('combobox', { name: /Aggregated alias/ })).toBeInTheDocument();
  });

  it('removes the stored token, and keeps one whose value was not restored', async () => {
    const token = { secret: 'pfb_ipinfo_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '2' };
    const saved = { ...base,
      proxy: { url: 'http://proxy:3128', password: { ...token, secret: 'pfb_proxy_1', isSet: false, unresolved: true } }, ipinfoToken: token };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: saved, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'GeoIP' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).not.toHaveProperty('ipinfoToken');
    expect(body.proxy).toEqual({ url: 'http://proxy:3128', password: {} });
  });

  it('reads again after a settings save that answers once its tab is left', async () => {
    const saved = base;
    let answer: (r: Response) => void = () => {};
    const fetch = routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => new Promise<Response>((resolve) => { answer = resolve; }),
    });
    const reads = () => fetch.mock.calls.filter(([url, init]) => String(url) === '/api/v1/config/pfblockerng/ipSettings' && (init?.method ?? 'GET') === 'GET').length;
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save IP settings' })).toHaveAttribute('data-loading'));
    fireEvent.click(screen.getByRole('tab', { name: /^IPv4/ }));
    const before = reads();
    answer(jsonResponse(200, { value: { ...saved, place: 'ownFirst' }, version: '5' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    await waitFor(() => expect(reads()).toBe(before + 1));
  });

  it('keeps the edits of each tab, which a save on another tab does not hold up', async () => {
    let now = { value: { ...base, reputation: { max: false, maxLimit: 5, pMax: false, pMaxLimit: 50 } }, version: '4' };
    const saves: { match: string | null; body: Record<string, unknown> }[] = [];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, now),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body));
        saves.push({ match: new Headers(init.headers).get('If-Match'), body });
        now = { value: body, version: String(4 + saves.length) };
        return jsonResponse(200, now);
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Reputation' }));
    fireEvent.click(await screen.findByRole('switch', { name: 'Block whole /24s within one feed' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await screen.findByText('Saved');
    fireEvent.click(screen.getByRole('tab', { name: 'General' }));
    expect(screen.getByRole('radio', { name: 'Your own rules first' })).toBeChecked();
    expect(screen.queryByText('Changed elsewhere')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(saves).toMatchObject([
      { match: '"pfblockerng.ipSettings.4"', body: { place: 'listsFirst', reputation: { max: true } } },
      { match: '"pfblockerng.ipSettings.5"', body: { place: 'ownFirst', reputation: { max: true } } },
    ]));
  });

  it('keeps the newer settings when the answer of an earlier save comes last', async () => {
    const saved = { ...base, reputation: { max: false, maxLimit: 5, pMax: false, pMaxLimit: 50 } };
    let answer: (r: Response) => void = () => {};
    let reads = 0;
    const matches: (string | null)[] = [];
    routes({
      // The first save took effect before the second read; the reads after that are held open.
      '/api/v1/config/pfblockerng/ipSettings': () => (++reads === 1 ? jsonResponse(200, { value: saved, version: '4' }) : reads === 2 ? jsonResponse(200, { value: { ...saved, place: 'ownFirst' }, version: '5' }) : new Promise<Response>(() => {})),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        matches.push(new Headers(init.headers).get('If-Match'));
        if (matches.length === 1) return new Promise<Response>((resolve) => { answer = resolve; });
        return jsonResponse(200, { value: JSON.parse(String(init.body)), version: String(4 + matches.length) });
      },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(matches).toHaveLength(1));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).not.toHaveAttribute('data-loading'));
    fireEvent.click(screen.getByRole('tab', { name: 'Reputation' }));
    const block = await screen.findByRole('switch', { name: 'Block whole /24s within one feed' });
    fireEvent.click(block);
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    answer(jsonResponse(200, { value: { ...saved, place: 'ownFirst' }, version: '5' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(2));
    expect(block).toBeChecked();
    fireEvent.click(block);
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(matches).toEqual(['"pfblockerng.ipSettings.4"', '"pfblockerng.ipSettings.5"', '"pfblockerng.ipSettings.6"']));
  });

  it('takes "Saved" away once somebody else changed what was saved', async () => {
    let now = { value: base as object, version: '4' };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, now),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { now = { value: JSON.parse(String(init.body)), version: '5' }; return jsonResponse(200, now); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await screen.findByText('Saved');
    const refresh = screen.getByRole('button', { name: 'Refresh' });
    await waitFor(() => expect(refresh).not.toHaveAttribute('data-loading'));
    expect(screen.getByText('Saved')).toBeInTheDocument();
    now = { value: { ...now.value, place: 'listsFirst' }, version: '6' };
    fireEvent.click(refresh);
    await waitFor(() => expect(screen.getByRole('radio', { name: 'Your own rules first' })).not.toBeChecked());
    expect(screen.queryByText('Saved')).not.toBeInTheDocument();
  });

  it.each([
    ['License key'],
    ['IPinfo token'],
  ])('says that the secret of %s was changed elsewhere, and does not save over it', async (field) => {
    const secret = (version: string) => ({ secret: 'pfb_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version });
    const settings = (version: string) => ({ ...base, ipinfoToken: secret(version), maxmind: { account: '42', licenseKey: secret(version) } });
    let now = { value: settings('2'), version: '4' };
    let match: string | null = null;
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, now),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        match = new Headers(init.headers).get('If-Match');
        return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The settings changed.' } });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'GeoIP' }));
    fireEvent.change(await screen.findByLabelText(field), { target: { value: 'mine' } });
    now = { value: settings('3'), version: '5' };
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Changed elsewhere')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }));
    await waitFor(() => expect(match).toBe('"pfblockerng.ipSettings.4"'));
    expect(await screen.findByText(/This group of settings was changed by someone else.*Click Reset to see what is saved, then make the change again\.$/)).toBeInTheDocument();
  });

  it('says on return to a tab that its save was refused meanwhile, and reads no unlocks while it is away', async () => {
    let answer: (r: Response) => void = () => {};
    const fetch = routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: base, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => new Promise<Response>((resolve) => { answer = resolve; }),
    });
    const { polled, stopped } = fakePolls();
    const reads = () => fetch.mock.calls.filter(([url]) => String(url) === '/api/v1/pfblockerng/unlocks').length;
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    await screen.findByLabelText('Blocked address');
    await polled(10_000, () => expect(reads()).toBe(2));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save IP settings' })).toHaveAttribute('data-loading'));
    fireEvent.click(screen.getByRole('tab', { name: 'GeoIP' }));
    await stopped(10_000);
    expect(reads()).toBe(2);
    answer(jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/place', message: 'Not this place.' }] } }));
    await waitFor(() => expect(screen.getByText('Not this place.')).toBeInTheDocument());
    // The tab says so to whoever stays elsewhere, and the message comes into view once, on return.
    const marked = await screen.findByRole('tab', { name: 'General(has errors)' });
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
    const shown = () => scrolled.mock.contexts.map((element) => (element as Element).textContent);
    marked.focus();
    fireEvent.click(marked);
    expect(screen.getByText('Not this place.')).toBeVisible();
    expect(screen.getByRole('radio', { name: 'Your own rules first' })).toBeChecked();
    expect(shown()).toEqual([expect.stringContaining('The settings were not saved')]);
    expect(marked).toHaveFocus();
    await waitFor(() => expect(reads()).toBe(3));
    fireEvent.click(screen.getByRole('tab', { name: 'GeoIP' }));
    fireEvent.click(marked);
    expect(shown()).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(await screen.findByRole('tab', { name: 'General' })).toBeInTheDocument();
  });

  it.each([
    ['GeoIP', 'maxmind/account', 'Save GeoIP'],
    ['Reputation', 'reputation/max', 'Save reputation'],
  ])('marks the tab %s from a refused save to the next good one', async (tab, field, save) => {
    let answer: (r: Response) => void = () => {};
    const saved = { ...base, maxmind: { account: '42', licenseKey: { secret: 'pfb_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' } } };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => new Promise<Response>((resolve) => { answer = resolve; }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: tab }));
    if (tab === 'GeoIP') fireEvent.change(await screen.findByLabelText('Account ID'), { target: { value: '43' } });
    else fireEvent.click(await screen.findByRole('switch', { name: 'Block whole /24s within one feed' }));
    const button = screen.getByRole('button', { name: save });
    const sent = async () => { fireEvent.click(button); await waitFor(() => expect(button).toHaveAttribute('data-loading')); };
    await sent();
    answer(jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: `/pfblockerng/ipSettings/${field}`, message: 'No.' }] } }));
    await screen.findByRole('tab', { name: `${tab}(has errors)` });
    await sent();
    expect(screen.getByRole('tab', { name: `${tab}(has errors)` })).toBeInTheDocument();
    answer(jsonResponse(200, { value: saved, version: '5' }));
    expect(await screen.findByRole('tab', { name: tab })).toBeInTheDocument();
  });

  // A form shown after a save but before the read after it lands starts from what the save answered, so its own save
  // is not refused as made over an older version.
  it.each([
    ['General', 'Reputation'],
    ['Reputation', 'General'],
  ])('starts a form shown after a save on %s from what the save answered', async (first, second) => {
    const saved = { ...base, reputation: { max: false, maxLimit: 5, pMax: false, pMaxLimit: 50 } };
    let reads = 0;
    const matches: (string | null)[] = [];
    routes({
      // The read after the save is held open.
      '/api/v1/config/pfblockerng/ipSettings': () => (++reads === 1 ? jsonResponse(200, { value: saved, version: '4' }) : new Promise<Response>(() => {})),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        matches.push(new Headers(init.headers).get('If-Match'));
        return jsonResponse(200, { value: JSON.parse(String(init.body)), version: String(4 + matches.length) });
      },
    });
    const edit = async (tab: string) => {
      fireEvent.click(screen.getByRole('tab', { name: tab }));
      if (tab === 'General') {
        fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
        fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
      } else {
        fireEvent.click(await screen.findByRole('switch', { name: 'Block whole /24s within one feed' }));
        fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
      }
    };
    renderIP();
    await screen.findByText('Drop');
    await edit(first);
    await waitFor(() => expect(matches).toHaveLength(1));
    await waitFor(() => expect(reads).toBe(2));
    if (first === 'General') {
      // The list editor goes by it too.
      fireEvent.click(screen.getByRole('tab', { name: /^IPv4/ }));
      fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
      expect(within(await screen.findByRole('dialog')).getByText('Deny groups come after your own rules')).toBeInTheDocument();
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    }
    await edit(second);
    await waitFor(() => expect(matches).toEqual(['"pfblockerng.ipSettings.4"', '"pfblockerng.ipSettings.5"']));
  });

  it('says a refusal of a setting that General shows in the alert, with its text', async () => {
    const saved = { ...base, proxy: { url: 'http://proxy' } };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/proxy/url', message: 'The proxy needs a port.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The proxy needs a port.');
  });

  it('saves the settings of all lists with their secrets kept', async () => {
    const saved = { place: 'listsFirst', scheduledUpdates: false, updateAt: { weekday: 3, hour: 4, minute: 30 }, checkText: true, blockPrivateHosts: true, reservedFilter: true,
      ipinfoToken: { secret: 'pfb_ipinfo_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '2' } };
    let put: { body: unknown; match: string | null } | undefined;
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        put = { body: JSON.parse(String(init.body)), match: new Headers(init.headers).get('If-Match') };
        return jsonResponse(200, { value: saved, version: '5' });
      },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Your own rules first' }));
    expect(screen.getByText(/Deny groups then do not filter forwarded ports/)).toBeInTheDocument();
    // Other comes last, and the text says what it holds.
    expect(screen.getAllByRole('checkbox').map((c) => c.getAttribute('value'))).toEqual(['deny', 'permit', 'match', 'native']);
    expect(screen.getByText(/Alias Native holds the Alias groups that choose it as their aggregated alias/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Deny' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(put).toEqual({
      match: '"pfblockerng.ipSettings.4"',
      body: { place: 'ownFirst', combined: ['deny'], scheduledUpdates: false, updateAt: { weekday: 3, hour: 4, minute: 30 }, checkText: true, blockPrivateHosts: true, reservedFilter: true, ipinfoToken: {} },
    });
  });

  it('saves the address filter, its limits and Kill States, and keeps the reputation it does not show', async () => {
    const saved = { ...base, reputation: { max: true, maxLimit: 10, pMax: false, pMaxLimit: 50 } };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('region', { name: 'Private and reserved address filter' })).toHaveTextContent('add a group with the action Exempt');
    expect(screen.getByText(/Deny groups with a narrowed rule and Alias groups are never included/)).toHaveTextContent('an address in an Exempt group');
    fireEvent.change(screen.getByRole('combobox', { name: 'IPv4 CIDR limit' }), { target: { value: '16' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'IPv6 CIDR limit' }), { target: { value: '32' } });
    fireEvent.click(screen.getByRole('switch', { name: /^Leave out private and reserved addresses/ }));
    fireEvent.click(screen.getByRole('switch', { name: /^End the connections of blocked addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({ ...saved, reservedFilter: false, cidrLimitV4: 16, cidrLimitV6: 32, killStates: true });
  });

  it('sends no limit for No limit, and no Kill States when off', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, cidrLimitV4: 16, cidrLimitV6: 48, killStates: true }, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.change(await screen.findByRole('combobox', { name: 'IPv4 CIDR limit' }), { target: { value: '0' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'IPv6 CIDR limit' }), { target: { value: '0' } });
    fireEvent.click(screen.getByRole('switch', { name: /^End the connections of blocked addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual(base);
  });

  it('starts from the limits of a fresh install, and keeps a saved box without limits as it is', async () => {
    routes({ '/api/v1/config/pfblockerng/ipSettings': unsetSingleton });
    const { unmount } = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('combobox', { name: 'IPv4 CIDR limit' })).toHaveValue('8');
    expect(screen.getByRole('combobox', { name: 'IPv6 CIDR limit' })).toHaveValue('32');
    unmount();
    routes({ '/api/v1/config/pfblockerng/ipSettings': { value: base, version: '4' } });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('combobox', { name: 'IPv4 CIDR limit' })).toHaveValue('0');
  });

  it('saves the reputation on its tab, and keeps the settings it does not show', async () => {
    const saved = { ...base, place: 'ownFirst', reservedFilter: false, killStates: true, haproxy: true };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    expect(await screen.findByRole('heading', { name: 'Individual list reputation (Max)' })).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Block whole /24s within one feed' })).not.toBeChecked();
    // pfSense's defaults: 5 for Max, 50 for pMax.
    expect(screen.getByRole('combobox', { name: /^Max setting/ })).toHaveValue('5');
    expect(screen.getByRole('combobox', { name: /^pMax setting/ })).toHaveValue('50');
    expect(screen.getByRole('combobox', { name: /^dMax setting/ })).toHaveValue('5');
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s within one feed' }));
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s across groups' }));
    fireEvent.change(screen.getByRole('combobox', { name: /^pMax setting/ }), { target: { value: '20' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({ ...saved, reputation: { max: true, maxLimit: 5, dMax: false, dMaxLimit: 5, pMax: true, pMaxLimit: 20 } });
  });

  it('chooses countries of a list one by one, in a search and by whole continents, and stores the countries', async () => {
    let body: Record<string, unknown> = {};
    routes({ 'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, { value: { ...body, id: 'ipl_9' }, version: '1' }); } });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 group' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.change(drawer.getByRole('textbox', { name: /^Name/ }), { target: { value: 'Abroad' } });
    fireEvent.click(drawer.getByRole('button', { name: 'Countries' }));
    fireEvent.click(await drawer.findByRole('checkbox', { name: 'All countries of Europe' }));
    expect(drawer.getByRole('checkbox', { name: 'All countries of Europe' })).toBeChecked();
    expect(drawer.getByText('2 countries chosen: France and Germany.')).toBeInTheDocument();
    // No access is a hint, not a refusal.
    expect(drawer.getByText('No access to MaxMind is saved')).toBeInTheDocument();
    const europe = drawer.getByRole('button', { name: 'Europe (2 of 2)' });
    expect(europe).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(europe);
    expect(europe).toHaveAttribute('aria-expanded', 'true');
    // The name opens the continent and chooses nothing.
    expect(drawer.getByText('2 countries chosen: France and Germany.')).toBeInTheDocument();
    fireEvent.click(await drawer.findByRole('checkbox', { name: 'France' }));
    expect(drawer.getByRole('checkbox', { name: 'All countries of Europe' })).toBePartiallyChecked();
    fireEvent.change(drawer.getByRole('searchbox', { name: 'Search countries' }), { target: { value: 'braz' } });
    expect(drawer.queryByRole('checkbox', { name: 'Germany' })).toBeNull();
    // A search shows plain headings: no box takes a continent whose other countries are hidden.
    expect(await drawer.findByRole('heading', { name: 'South America' })).toBeInTheDocument();
    expect(drawer.queryByRole('checkbox', { name: /^All countries/ })).toBeNull();
    expect(drawer.queryByRole('button', { name: /South America/ })).toBeNull();
    fireEvent.click(await drawer.findByRole('checkbox', { name: 'Brazil' }));
    fireEvent.click(drawer.getByRole('button', { name: 'Add group' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'Abroad', entries: entries('country', 'DE', 'BR') }));
  });

  it('keeps the countries of a list, and lets them be left out, while the table is unavailable', async () => {
    let broken = true;
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', 'DE') }),
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, maxmind: { account: '42', licenseKey: { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '', version: '1' } } }, version: '4' },
      '/api/v1/pfblockerng/countries': () => (broken ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No table' } }) : jsonResponse(200, { countries: [{ code: 'DE', continent: 'europe' }] })),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(await drawer.findByText('The list of countries is unavailable')).toBeInTheDocument();
    expect(drawer.getByText('1 country chosen: Germany.')).toBeInTheDocument();
    expect(drawer.queryByText('No access to MaxMind is saved')).toBeNull();
    const search = drawer.getByRole('searchbox', { name: 'Search countries' });
    fireEvent.change(search, { target: { value: 'nowhere' } });
    expect(drawer.getByText('No country matches.')).toBeInTheDocument();
    fireEvent.change(search, { target: { value: '' } });
    fireEvent.click(drawer.getByRole('checkbox', { name: 'All countries of Other' }));
    expect(drawer.getByText('No country chosen.')).toBeInTheDocument();
    // Nothing to search in.
    expect(drawer.queryByRole('searchbox', { name: 'Search countries' })).toBeNull();
    press(drawer.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(drawer.getByRole('button', { name: 'Try again' })).toHaveFocus());
    broken = false;
    press(drawer.getByRole('button', { name: 'Try again' }));
    expect(await drawer.findByRole('button', { name: 'Europe (0 of 1)' })).toBeInTheDocument();
    // The button is gone with its message: the drawer's title, not that of the page behind it.
    await waitFor(() => expect(drawer.getByRole('heading', { level: 2 })).toHaveFocus());
  });

  it('completes a continent without a code twice, and neither saves on Enter nor closes on Escape in the search', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', 'FR') }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { bodies.push(JSON.parse(String(init.body))); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    const europe = await drawer.findByRole('checkbox', { name: 'All countries of Europe' });
    expect(europe).toBePartiallyChecked();
    fireEvent.click(europe);
    const search = drawer.getByRole('searchbox', { name: 'Search countries' });
    await userEvent.type(search, 'braz{Enter}{Escape}');
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    // Only the button saves: a save by Enter would have the old name.
    fireEvent.change(drawer.getAllByRole('textbox', { name: /^Name/ })[0], { target: { value: 'Renamed' } });
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).toMatchObject({ name: 'Renamed', entries: entries('country', 'FR', 'DE') });
  });

  it('shows a refused country at the chooser, whose search takes the focus', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', 'DE', 'UK') }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipLists/0/entries/1/ref', message: 'pfBlockerNG has no country with the code UK.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    const chooser = within(drawer.getByRole('group', { name: 'Countries' }));
    expect(await chooser.findByText('pfBlockerNG has no country with the code UK.')).toBeInTheDocument();
    await waitFor(() => expect(chooser.getByRole('searchbox', { name: 'Search countries' })).toHaveFocus());
    expect(chooser.getByRole('searchbox', { name: 'Search countries' })).toBeInvalid();
  });

  it('says what a list is made of, and which of its countries failed', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: [...entries('feed', 'id-drop'), ...entries('country', 'DE', 'BR'), ...entries('asn', 'AS64496')] }, { ...fresh, entries: entries('country', 'JP') }),
      '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], kind: 'country', id: '', name: '', refs: ['DE', 'BR', 'JP'] }] },
    });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Drop'), 'Name').parentElement!.textContent).toContain('1 feed · 2 countries · 1 AS number');
    expect(rowOf('Fresh').textContent).toContain('1 country');
    expect(rowOf('Fresh').textContent).not.toContain('0 feeds');
    await waitFor(() => expect(cell(rowOf('Drop'), 'State').textContent).toContain('Brazil and Germany'));
    expect(within(cell(rowOf('Drop'), 'State')).queryByRole('link')).toBeNull();
  });

  it('shows a viewer the countries of a list by name, without the table', async () => {
    const fetch = routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', 'DE', 'BR') }) });
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: /group 1, Drop/ }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getByText('2 countries chosen: Brazil and Germany.')).toBeInTheDocument();
    expect(drawer.queryByRole('searchbox', { name: 'Search countries' })).toBeNull();
    expect(fetch.mock.calls.some(([path]) => path === '/api/v1/pfblockerng/countries')).toBe(false);
  });

  it('saves the MaxMind access on its tab, both parts or neither', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    let stored: Record<string, unknown> = { value: base, version: '4' };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, stored),
      '/api/v1/pfblockerng/status': { ...status, countriesCheckedAt: '2026-12-21T07:45:00Z', failures: [{ kind: 'shared', id: '', name: '', family: '', since: '2026-12-21T09:30:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.countryKey', params: { source: 'MaxMind' } } }] },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        const saved = body.maxmind && { account: body.maxmind.account, licenseKey: { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '2026-12-21T08:00:00Z', version: '1' } };
        stored = { value: { ...body, maxmind: saved }, version: '5' };
        return jsonResponse(200, stored);
      },
    });
    renderIP();
    await screen.findByText(/Last checked 2026-12-21 08:00/); // the status is there
    fireEvent.click(await screen.findByRole('tab', { name: 'GeoIP' }));
    const account = await screen.findByRole('textbox', { name: 'Account ID' });
    // Without an access the page asks for one, and Core counts a check that asked nothing.
    expect(screen.queryByText(/2026-12-21 0[79]:/)).toBeNull();
    fireEvent.change(screen.getByLabelText('License key'), { target: { value: 'abc123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(account).toHaveAccessibleDescription('Enter the account ID, or remove the license key.'));
    fireEvent.change(screen.getByLabelText('License key'), { target: { value: '' } });
    fireEvent.change(account, { target: { value: ' 42 ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    expect(await screen.findByText('Enter the license key, or clear the account ID.')).toBeInTheDocument();
    expect(bodies).toEqual([]);
    fireEvent.change(screen.getByLabelText('License key'), { target: { value: 'abc123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({ ...base, maxmind: { account: '42', licenseKey: { secret: expect.stringMatching(/^pfb_maxmind_/), set: 'abc123', expectedVersion: '0' } } });
    await waitFor(() => expect(screen.getByLabelText('License key')).toHaveValue(''));
    // The key stays as it is when only the account changes.
    fireEvent.change(screen.getByRole('textbox', { name: 'Account ID' }), { target: { value: '43' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toMatchObject({ maxmind: { account: '43', licenseKey: {} } });
    expect(await screen.findByText(/^The last successful check for new country data was at 2026-12-21 07:45/)).toBeInTheDocument();
    expect(screen.getByText(/^Problem with the country data since 2026-12-21 09:30/)).toBeInTheDocument();
    expect(screen.getByText(/^MaxMind refused the access saved for it/)).toBeInTheDocument();
    // A removed key leaves its field disabled, so the account ID says what to do.
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Account ID' })).toHaveAccessibleDescription('Clear the account ID too, or keep the license key.'));
    fireEvent.change(screen.getByRole('textbox', { name: 'Account ID' }), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(3));
    expect(bodies[2]).not.toHaveProperty('maxmind');
  });

  it('takes the data of countries and AS numbers from the chosen sources, and shows the access of each', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const key = { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '', version: '1' };
    let stored: Record<string, unknown> = { value: { ...base, maxmind: { account: '42', licenseKey: key } }, version: '4' };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, stored),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        stored = { value: { ...body, maxmind: { account: '42', licenseKey: key }, ip2locationToken: { ...key, secret: 'pfb_ip2location_1' } }, version: '5' };
        return jsonResponse(200, stored);
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'GeoIP' }));
    const countries = within(await screen.findByRole('radiogroup', { name: 'Source of the country data' }));
    const numbers = within(screen.getByRole('radiogroup', { name: 'Source of the AS number data' }));
    const access = () => screen.getAllByRole('heading', { name: /^Access to/ }).map((h) => h.textContent);
    expect(countries.getByRole('radio', { name: 'MaxMind GeoLite2' })).toBeChecked();
    expect(numbers.getByRole('radio', { name: 'IPinfo Lite' })).toBeChecked();
    expect(access()).toEqual(['Access to MaxMind', 'Access to IPinfo']);
    expect(screen.getByText(/^To use a changed account ID, key or token at once/)).toHaveTextContent('apply the change, then choose All downloadable data under More options on pfBlockerNG › Update.');
    fireEvent.click(countries.getByRole('radio', { name: 'IP2Location LITE' }));
    fireEvent.click(numbers.getByRole('radio', { name: 'IP2Location LITE' }));
    // One token is for both, and a stored access of a source that is not chosen stays in sight.
    expect(access()).toEqual(['Access to IP2Location', 'Access to MaxMind']);
    expect(within(screen.getByRole('region', { name: 'Access to MaxMind' })).getByText(/^Not used by the sources chosen above/)).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'Create a free account' }).map((a) => a.getAttribute('href'))).toContain('https://www.ip2location.com/register');
    fireEvent.change(screen.getByLabelText('IP2Location token'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({ ...base, countrySource: 'ip2location', asnSource: 'ip2location', maxmind: { account: '42', licenseKey: {} },
      ip2locationToken: { secret: expect.stringMatching(/^pfb_ip2location_/), set: 'abc', expectedVersion: '0' } });
    // The sources without a word in the settings are the default ones.
    await waitFor(() => expect(screen.getByLabelText('IP2Location token')).toHaveValue(''));
    fireEvent.click(countries.getByRole('radio', { name: 'MaxMind GeoLite2' }));
    fireEvent.click(numbers.getByRole('radio', { name: 'IPinfo Lite' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toEqual({ ...base, maxmind: { account: '42', licenseKey: {} }, ip2locationToken: {} });
  });

  it('says that the token of a chosen source is missing, and what Core says of it', async () => {
    let failures: unknown[] = [];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, countrySource: 'ipinfo', asnSource: 'ip2location' }, version: '4' },
      '/api/v1/pfblockerng/status': () => jsonResponse(200, { ...status, failures }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'GeoIP' }));
    expect(await screen.findByText(/^No IPinfo token is saved/)).toBeInTheDocument();
    expect(screen.getByText(/^No IP2Location token is saved/)).toBeInTheDocument();
    failures = [{ kind: 'shared', id: '', name: '', family: '', since: '2026-12-21T09:30:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.countryOldToken', params: { date: '2026-12-21', source: 'IPinfo' } } }];
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/^The country data has had no successful check since 2026-12-21, because no IPinfo token/)).toBeInTheDocument();
    expect(screen.queryByText(/^No IPinfo token is saved/)).toBeNull();
  });

  it('lets HAProxy ask pfBlockerNG on its tab, and says whether pfBlockerNG listens', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    let stored: Record<string, unknown> = { value: base, version: '4' };
    let haproxy: PfbStatus['haproxy'];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, stored),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, { ...status, haproxy }),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        stored = { value: body, version: '5' };
        return jsonResponse(200, stored);
      },
    });
    let view = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'HAProxy' }));
    const on = await screen.findByRole('switch', { name: 'Let HAProxy ask pfBlockerNG' });
    expect(on).not.toBeChecked();
    // What happens to a request while pfBlockerNG does not answer, as on pfSense.
    expect(screen.getByText('HAProxy lets requests pass when pfBlockerNG does not answer, unless AppSec is set to refuse them.')).toBeInTheDocument();
    expect(screen.getByText('HAProxy refuses every client that is in a Deny group, even if the group is limited to some traffic or a Permit group has the address too. To let such a client through, add its address to an Exempt group.')).toBeInTheDocument();
    expect(screen.getByText('Also turn on “Ask pfBlockerNG about each client” for each frontend that should ask, in the settings of the HAProxy add-on.')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'State' })).toBeNull();
    fireEvent.click(on);
    fireEvent.click(screen.getByRole('button', { name: 'Save HAProxy' }));
    await waitFor(() => expect(bodies).toEqual([{ ...base, haproxy: true }]));
    // Saved, and not in what runs yet.
    expect(await screen.findByText('HAProxy cannot ask yet. It can when the change is applied.')).toBeInTheDocument();
    view.unmount();

    // Applied or not, nothing answers while no IP group and no CrowdSec is on in what runs: a DNS group does not count.
    const lists = status.lists;
    status.lists = [{ id: 'dnl_1', family: 'dns' }];
    onTestFinished(() => { status.lists = lists; });
    view = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'HAProxy' }));
    expect(await screen.findByText('HAProxy gets no answer yet: neither an IP group nor CrowdSec is on in the running configuration.')).toBeInTheDocument();
    view.unmount();
    status.lists = lists;

    haproxy = { listening: true, asked: 1204, refused: 7, errors: 2 };
    view = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'HAProxy' }));
    expect(await screen.findByText('pfBlockerNG listens for HAProxy.')).toBeInTheDocument();
    const counts = within(screen.getByRole('group', { name: 'Since pfBlockerNG last started to listen' }));
    expect(counts.getAllByRole('term').map((e) => e.textContent)).toEqual(['Checked', 'Refused', 'Connection errors']);
    expect(counts.getAllByRole('definition').map((e) => e.textContent)).toEqual(['1,204', '7', '2']);
    view.unmount();

    haproxy = { listening: false, asked: 0, refused: 0, errors: 0 };
    view = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'HAProxy' }));
    expect(await screen.findByText(/^pfBlockerNG does not listen for HAProxy\./)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'System › Logs' })).toHaveAttribute('href', '/system/logs');
    view.unmount();

    haproxy = { listening: null, asked: 0, refused: 0, errors: 0 };
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'HAProxy' }));
    expect(await screen.findByText('pfBlockerNG does not answer, so it is not known whether it listens for HAProxy.')).toBeInTheDocument();
    // Off again is no field at all, as before it was ever on.
    fireEvent.click(screen.getByRole('switch', { name: 'Let HAProxy ask pfBlockerNG' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save HAProxy' }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toEqual(base);
  });

  it('logs what CrowdSec blocks only when its switch is on', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const key = { secret: 'pfb_crowdsec_1', isSet: true, updatedAt: '2026-12-21T08:00:00Z', version: '1' };
    let stored: Record<string, unknown> = { value: { ...base, crowdsec: { enabled: true, url: 'http://192.0.2.10:8080', key } }, version: '4' };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, stored),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, status),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        stored = { value: { ...body, crowdsec: { ...body.crowdsec, key } }, version: '5' };
        return jsonResponse(200, stored);
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    // The help is part of the switch's name, as for a group's log.
    const name = /^Log what CrowdSec blocks/;
    expect(await screen.findByText("Write each packet that CrowdSec's rules block to the firewall log in System › Logs.")).toBeInTheDocument();
    const log = await screen.findByRole('switch', { name });
    expect(log).not.toBeChecked();
    fireEvent.click(log);
    fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0].crowdsec).toEqual({ enabled: true, url: 'http://192.0.2.10:8080', key: {}, log: true });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save CrowdSec' })).toBeDisabled());
    expect(screen.getByRole('switch', { name })).toBeChecked();
    // Off again is no field at all.
    fireEvent.click(screen.getByRole('switch', { name }));
    fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1].crowdsec).toEqual({ enabled: true, url: 'http://192.0.2.10:8080', key: {} });
  });

  it('asks for the server before it saves the switch for the log of CrowdSec, which is stored with the server', async () => {
    const bodies: unknown[] = [];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: base, version: '4' }),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, status),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { bodies.push(JSON.parse(String(init.body))); return jsonResponse(200, { value: base, version: '5' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    fireEvent.click(await screen.findByRole('switch', { name: /^Log what CrowdSec blocks/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    expect(await screen.findByText("Enter the server's address.")).toBeInTheDocument();
    expect(bodies).toEqual([]);
  });

  it('takes a stored CrowdSec server away with its switch for the log still on', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const key = { secret: 'pfb_crowdsec_1', isSet: true, updatedAt: '2026-12-21T08:00:00Z', version: '1' };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: { ...base, crowdsec: { enabled: false, url: 'http://192.0.2.10:8080', key, log: true } }, version: '4' }),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, status),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { const body = JSON.parse(String(init.body)); bodies.push(body); return jsonResponse(200, { value: body, version: '5' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    expect(await screen.findByRole('switch', { name: /^Log what CrowdSec blocks/ })).toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.change(screen.getByLabelText('Server address'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).not.toHaveProperty('crowdsec');
  });

  it('saves AppSec and CAPTCHA with CrowdSec and requires a fresh secret when changing providers', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const key = { secret: 'pfb_crowdsec_1', isSet: true, version: '1' };
    const previous = {
      enabled: true, url: 'http://192.0.2.10:8080', key,
      captcha: { provider: 'turnstile', siteKey: 'old-site', secret: { secret: 'old-secret', isSet: true, version: '3' } },
    };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: { ...base, haproxy: true, crowdsec: previous }, version: '4' }),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, status),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        return jsonResponse(200, { value: { ...base, haproxy: true, crowdsec: previous }, version: '5' });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    fireEvent.change(await screen.findByLabelText('AppSec address'), { target: { value: 'http://192.0.2.10:7422' } });
    fireEvent.change(screen.getByLabelText('When AppSec cannot answer'), { target: { value: 'deny' } });
    const provider = screen.getByLabelText('CAPTCHA provider');
    const captchaSecret = () => screen.getByLabelText('CAPTCHA secret');
    expect(captchaSecret()).toHaveAttribute('placeholder', 'Stored. Leave blank to keep it.');
    fireEvent.change(provider, { target: { value: 'hcaptcha' } });
    expect(captchaSecret()).not.toHaveAttribute('placeholder');
    expect(captchaSecret()).toHaveAccessibleDescription('Enter the secret for this CAPTCHA provider.');
    fireEvent.change(provider, { target: { value: 'turnstile' } });
    expect(screen.getByLabelText('CAPTCHA site key')).toHaveValue('old-site');
    fireEvent.change(provider, { target: { value: 'hcaptcha' } });
    fireEvent.change(screen.getByLabelText('CAPTCHA site key'), { target: { value: 'next-site' } });
    const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    save();
    expect(await screen.findByText('Enter the secret for this CAPTCHA provider.')).toBeInTheDocument();
    expect(bodies).toHaveLength(0);
    fireEvent.change(screen.getByLabelText('CAPTCHA secret'), { target: { value: 'new-provider-secret' } });
    save();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0].crowdsec).toEqual({
      enabled: true, url: previous.url, key: {},
      appsec: { url: 'http://192.0.2.10:7422', timeout: '500ms', failureAction: 'deny' },
      captcha: { provider: 'hcaptcha', siteKey: 'next-site', secret: { secret: expect.stringMatching(/^pfb_captcha_/), set: 'new-provider-secret', expectedVersion: '0' } },
    });
  });

  it('does not save over a CAPTCHA secret rotated before Refresh', async () => {
    const settings = (version: string) => ({
      ...base, haproxy: true, crowdsec: {
        enabled: true, url: 'http://192.0.2.10:8080', key: { secret: 'pfb_crowdsec_1', isSet: true, version: '1' },
        captcha: { provider: 'turnstile', siteKey: 'site-key', secret: { secret: 'pfb_captcha_1', isSet: true, version } },
      },
    });
    let now = { value: settings('3'), version: '4' };
    let match: string | null = null;
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, now),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, status),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        match = new Headers(init.headers).get('If-Match');
        return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The settings changed.' } });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    fireEvent.change(await screen.findByLabelText('CAPTCHA secret'), { target: { value: 'my-replacement' } });
    now = { value: settings('4'), version: '5' };
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Changed elsewhere')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    await waitFor(() => expect(match).toBe('"pfblockerng.ipSettings.4"'));
    expect(await screen.findByText(/This group of settings was changed by someone else/)).toBeInTheDocument();
  });

  it('saves the CrowdSec server and its key on its tab, and says what the connection does', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    let stored: Record<string, unknown> = { value: base, version: '4' };
    let crowdsec: PfbStatus['crowdsec'];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, stored),
      '/api/v1/pfblockerng/status': () => jsonResponse(200, { ...status, crowdsec }),
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        const body = JSON.parse(String(init.body)); bodies.push(body);
        const saved = body.crowdsec && { ...body.crowdsec, key: { secret: 'pfb_crowdsec_1', isSet: true, updatedAt: '2026-12-21T08:00:00Z', version: '1' } };
        stored = { value: { ...body, crowdsec: saved }, version: '5' };
        return jsonResponse(200, stored);
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'CrowdSec' }));
    const on = await screen.findByRole('switch', { name: 'Block the addresses that CrowdSec bans' });
    // Andaru has no server of its own, and the page says so.
    expect(screen.getByText(/^Andaru runs no CrowdSec server of its own\./)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'State' })).toBeNull();
    const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save CrowdSec' }));
    const url = () => screen.getByRole('textbox', { name: 'Server address' });
    // A key alone is not dropped without a word.
    fireEvent.change(screen.getByLabelText('Bouncer key'), { target: { value: 'hunter2' } });
    save();
    await waitFor(() => expect(url()).toHaveAccessibleDescription(expect.stringContaining('Enter the server\'s address.')));
    fireEvent.change(screen.getByLabelText('Bouncer key'), { target: { value: '' } });
    expect(screen.getByText('A Permit group wins over CrowdSec for traffic through the firewall. An Exempt group or a temporary unlock does not: the address stays blocked while CrowdSec bans it.')).toBeInTheDocument();
    fireEvent.click(on);
    save();
    await waitFor(() => expect(url()).toHaveAccessibleDescription(expect.stringContaining('Enter the server\'s address.')));
    fireEvent.change(url(), { target: { value: ' http://192.0.2.10:8080 ' } });
    save();
    expect(await screen.findByText('Enter the bouncer key, or clear the server\'s address.')).toBeInTheDocument();
    expect(bodies).toEqual([]);
    // A key has no spaces, so those that came with a paste are left out.
    fireEvent.change(screen.getByLabelText('Bouncer key'), { target: { value: ' hunter2\n' } });
    save();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({ ...base, crowdsec: { enabled: true, url: 'http://192.0.2.10:8080', key: { secret: expect.stringMatching(/^pfb_crowdsec_/), set: 'hunter2', expectedVersion: '0' } } });
    await waitFor(() => expect(screen.getByLabelText('Bouncer key')).toHaveValue(''));
    // Saved, and not in what runs yet.
    expect(await screen.findByText('CrowdSec is not in effect yet. It starts when the change is applied.')).toBeInTheDocument();
    const refresh = () => fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    crowdsec = { running: null, pulledAt: null, failedAt: null, bannedV4: 0, bannedV6: 0 };
    refresh();
    expect(await screen.findByText('pfBlockerNG does not answer, so the state of CrowdSec is not known.')).toBeInTheDocument();
    crowdsec = { running: false, pulledAt: null, failedAt: null, bannedV4: 0, bannedV6: 0 };
    refresh();
    expect(await screen.findByText(/^pfBlockerNG is not connected to the CrowdSec server\./)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'System › Logs' })).toHaveAttribute('href', '/system/logs');
    crowdsec = { running: true, pulledAt: null, failedAt: null, bannedV4: 0, bannedV6: 0 };
    refresh();
    expect(await screen.findByText('Nothing was read from the server yet.')).toBeInTheDocument();
    crowdsec = { running: true, pulledAt: '2026-12-21T09:00:00Z', failedAt: '2026-12-21T08:30:00Z', bannedV4: 1204, bannedV6: 3 };
    refresh();
    expect(await screen.findByText(/^The banned addresses were last read from the server at 2026-12-21 09:00/)).toBeInTheDocument();
    expect(screen.getByText('Entries blocked now: 1,204 IPv4, 3 IPv6.')).toBeInTheDocument();
    expect(screen.queryByText(/failed/)).toBeNull(); // a failure before the last read is over
    crowdsec = { ...crowdsec, failedAt: '2026-12-21T09:30:00Z' };
    refresh();
    expect(await screen.findByText(/^The last read from the server failed at 2026-12-21 09:30/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'System › Logs' })).toHaveAttribute('href', '/system/logs');
    // The key stays as it is when it is turned off, and goes only with the address.
    fireEvent.click(screen.getByRole('switch', { name: 'Block the addresses that CrowdSec bans' }));
    save();
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toMatchObject({ crowdsec: { enabled: false, url: 'http://192.0.2.10:8080', key: {} } });
    // Saved off, it runs on until the change is applied, and the page goes on saying so.
    await waitFor(() => expect(screen.getByLabelText('Bouncer key')).toHaveAttribute('placeholder', 'Stored. Leave blank to keep it.'));
    expect(screen.getByRole('heading', { name: 'State' })).toBeInTheDocument();
    crowdsec = undefined;
    refresh();
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'State' })).toBeNull());
    // Blanks typed over it are sent, for the engine to refuse, and not taken as no change.
    fireEvent.change(screen.getByLabelText('Bouncer key'), { target: { value: '  ' } });
    save();
    await waitFor(() => expect(bodies).toHaveLength(3));
    expect(bodies[2]).toMatchObject({ crowdsec: { key: { secret: 'pfb_crowdsec_1', set: '', expectedVersion: '1' } } });
    await waitFor(() => expect(screen.getByLabelText('Bouncer key')).toHaveValue(''));
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    save();
    await waitFor(() => expect(url()).toHaveAccessibleDescription(expect.stringContaining('Clear the server\'s address too, or keep the bouncer key.')));
    fireEvent.change(url(), { target: { value: '' } });
    save();
    await waitFor(() => expect(bodies).toHaveLength(4));
    expect(bodies[3]).not.toHaveProperty('crowdsec');
  });

  it('saves dMax and the countries that Max and dMax leave alone, and says what they lack without access', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: base, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    await screen.findByRole('heading', { name: 'Country exclusion' });
    const lacks = (heading: string) => within(screen.getByRole('region', { name: heading })).queryByText('Country data may be missing or old');
    expect(screen.queryByText('Country data may be missing or old')).toBeNull();
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s across groups, except in excluded countries' }));
    expect(lacks('Collective list reputation with country exclusion (dMax)')).toBeInTheDocument();
    expect(lacks('Country exclusion')).toBeNull();
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search countries' }), { target: { value: 'DE' } });
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Germany' }));
    expect(lacks('Country exclusion')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(body).toMatchObject({ reputation: { dMax: true, dMaxLimit: 5, excludedCountries: ['DE'] } }));
  });

  it('says on Reputation that country data may be missing when its download failed, with an access saved', async () => {
    const maxmind = { account: '42', licenseKey: { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '', version: '1' } };
    const failure = { kind: 'shared', id: '', name: '', family: '', since: '2026-12-21T09:30:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.countryStatus', params: { status: 503 } } };
    let failures: unknown[] = [];
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, maxmind, reputation: { max: true, maxLimit: 5, dMax: false, dMaxLimit: 5, pMax: false, pMaxLimit: 50, excludedCountries: ['DE'] } }, version: '4' },
      '/api/v1/pfblockerng/status': () => jsonResponse(200, { ...status, failures }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    await screen.findByText('1 country chosen: Germany.');
    expect(screen.queryByText('Country data may be missing or old')).toBeNull();
    failures = [failure];
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Country data may be missing or old')).toBeInTheDocument();
  });

  it.each(['GeoIP', 'Reputation', 'CrowdSec', 'HAProxy'])('says on %s that the status could not be read', async (tab) => {
    routes({ '/api/v1/pfblockerng/status': () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No status' } }) });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: tab }));
    expect(await screen.findByText('The state of the groups is unavailable')).toBeInTheDocument();
  });

  it('names eight of many chosen countries while editing, and all to a viewer', async () => {
    const countries = ['AT', 'BE', 'BG', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR'];
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, entries: entries('country', ...countries) }) });
    const { unmount } = renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    expect(within(await screen.findByRole('dialog')).getByText(/^10 countries chosen: Austria.* and 2 more\.$/)).toBeInTheDocument();
    unmount();
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: /group 1, Drop/ }));
    expect(within(await screen.findByRole('dialog')).getByText(/^10 countries chosen: Austria.* Germany, and Spain\.$/)).toBeInTheDocument();
  });

  it('offers a saved reputation limit that pfSense does not', async () => {
    routes({ '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, reputation: { max: true, maxLimit: 7, pMax: false, pMaxLimit: 50 } }, version: '4' } });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    const max = await screen.findByRole('combobox', { name: /^Max setting/ });
    expect(max).toHaveValue('7');
    expect([...(max as HTMLSelectElement).options].map((o) => o.value)).toEqual(['5', '7', '10', '15', '20', '25', '50']);
  });

  it('offers every IPv4 group its own limit, a Deny group Kill States, and keeps what an action hides', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, killStates: false }, v6, fresh, unsaved),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    // Kill States off opens the part that holds it.
    expect(within(drawer).getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
    expect(await within(drawer).findByRole('switch', { name: /^Kill States/ })).not.toBeChecked();
    fireEvent.change(within(drawer).getByRole('combobox', { name: /^CIDR limit/ }), { target: { value: '24' } });
    for (const action of ['Match', 'Permit', 'Alias']) {
      fireEvent.click(within(drawer).getByRole('radio', { name: action }));
      // Kill States is a Deny group's alone; the limit is every IPv4 group's.
      expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
      expect(within(drawer).getByRole('combobox', { name: /^CIDR limit/ })).toHaveValue('24');
    }
    fireEvent.change(within(drawer).getByRole('combobox', { name: /Aggregated alias/ }), { target: { value: 'deny' } });
    expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Deny' }));
    expect(within(drawer).getByRole('switch', { name: /^Kill States/ })).not.toBeChecked();
    fireEvent.click(within(drawer).getByRole('switch', { name: /^Kill States/ }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ cidrLimit: 24 }));
    // On is what a list without the setting means.
    expect(body).not.toHaveProperty('killStates');
  });

  it('has a group with a rule log what it matches unless it is turned off', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(deny, v6, fresh, unsaved),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    const log = () => within(drawer).queryByRole('switch', { name: /^Log what this group matches/ });
    expect(log()).toBeChecked();
    for (const [action, there] of [['Alias', false], ['Exempt', false], ['Match', true], ['Permit', true], ['Deny', true]] as const) {
      fireEvent.click(within(drawer).getByRole('radio', { name: action }));
      expect(Boolean(log())).toBe(there);
    }
    fireEvent.click(log()!);
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ action: 'deny', log: false }));
  });

  it('makes a list Exempt without what only a rule or a set has, and gives it a direction again with another action', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, cidrLimit: 16, killStates: false }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('radio', { name: 'Exempt' }));
    expect(drawer.getByText(/^Takes the addresses in this group out of your Deny groups/)).toHaveTextContent('typed in a Custom List of those groups stay blocked, unless the Custom List also holds a domain name.');
    expect(drawer.getByText(/^Networks wider than \/8 are skipped in feeds/)).toBeInTheDocument();
    expect(drawer.queryByRole('switch', { name: /^(Inbound|Outbound|Kill States)/ })).toBeNull();
    expect(drawer.queryByRole('combobox', { name: /^(CIDR limit|Aggregated alias)/ })).toBeNull();
    expect(drawer.queryByRole('button', { name: /options$/ })).toBeNull();
    fireEvent.click(drawer.getByRole('radio', { name: 'Deny' }));
    expect(drawer.getByRole('switch', { name: /^Inbound/ })).toBeChecked();
    expect(drawer.queryByText(/^Networks wider than/)).toBeNull();
    fireEvent.click(drawer.getByRole('radio', { name: 'Exempt' }));
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'Drop', action: 'exempt' }));
    expect(Object.keys(body).sort()).toEqual(['action', 'enabled', 'entries', 'family', 'name']);
  });

  it('says the widest network of an IPv6 Exempt group, and stacks the actions on a phone', async () => {
    const wide = window.matchMedia('');
    vi.stubGlobal('matchMedia', (query: string) => ({ ...wide, media: query, matches: query === '(max-width: 36em)' }));
    routes();
    renderIP(allCaps, vi.fn(), '/pfblockerng/ip?family=ipv6&list=ipl_3');
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('radio', { name: 'Exempt' }));
    expect(drawer.getByText(/^Networks wider than \/32 are skipped in feeds/)).toBeInTheDocument();
    expect(drawer.getByRole('radiogroup', { name: 'Action' })).toHaveAttribute('data-orientation', 'vertical');
  });

  it('turns a saved Exempt group that becomes Permit to inbound traffic', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, action: 'exempt', inbound: undefined }) });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('radio', { name: 'Permit' }));
    expect(drawer.getByRole('switch', { name: /^Inbound/ })).toBeChecked();
  });

  it('shows an Exempt group with its state, and misses no set of it', async () => {
    const exempt: PfbIPList = { ...deny, action: 'exempt', inbound: undefined };
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered(exempt, { ...exempt, id: 'ipl_9', name: 'Idle', enabled: false }, { ...exempt, id: 'ipl_2', name: 'Was' }),
      '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: { blocked: { packets: 0, bytes: 0 }, allowed: { packets: 0, bytes: 0 } }, sets: { pfB_Was_v4: { list: 'ipl_2', entries: 5, packets: 0, bytes: 0 } } },
    });
    renderIP();
    await screen.findByText('Drop');
    await waitFor(() => expect(cell(rowOf('Drop'), 'In the firewall').textContent).toBe('No entries of its own'));
    expect(cell(rowOf('Drop'), 'Action').textContent).toBe('ExemptNo rule');
    expect(cell(rowOf('Drop'), 'State').textContent).toContain('Last checked 2026-12-21 08:00');
    expect(cell(rowOf('Idle'), 'In the firewall').textContent).toBe('Off');
    // Until its Update, the firewall still has the set of what it was.
    expect(cell(rowOf('Was'), 'In the firewall').textContent).toBe('5 entries');
  });

  it('opens More options on a list with a limit of its own, and keeps it closed otherwise', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, cidrLimit: 16 }, { ...deny, id: 'ipl_9', name: 'Plain' }, { ...deny, id: 'ipl_8', name: 'Narrow', inbound: { zones: ['zon_wan'] }, killStates: false }) });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'Edit group 2, Plain' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // Kill States off is not shown on a list with a narrowed rule, so it opens nothing.
    fireEvent.click(screen.getByRole('button', { name: 'Edit group 3, Narrow' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('opens More options at a refused limit or Kill States, with the focus there', async () => {
    for (const field of ['cidrLimit', 'killStates']) {
      routes({
        '/api/v1/config/pfblockerng/ipLists': ordered(deny),
        'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: `/pfblockerng/ipLists/0/${field}`, message: 'Not so.' }] } }),
      });
      const { unmount } = renderIP();
      fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
      const drawer = await screen.findByRole('dialog');
      fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
      const control = field === 'killStates' ? () => within(drawer).getByRole('switch', { name: /^Kill States/ }) : () => within(drawer).getByRole('combobox', { name: /^CIDR limit/ });
      await waitFor(() => expect(control()).toHaveFocus());
      const shown = control();
      fireEvent.click(within(drawer).getByRole('button', { name: 'Fewer options' }));
      expect(within(drawer).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
      await waitFor(() => expect(shown).not.toBeVisible());
      unmount();
    }
  });

  it('offers an IPv6 group no limit of its own, and no More options when its action has none', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...v6, killStates: false }) });
    renderIP(allCaps, vi.fn(), '/pfblockerng/ip?family=ipv6');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Six' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).queryByRole('button', { name: /More options|Fewer options/ })).toBeNull();
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Deny' }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'More options' }));
    expect(await within(drawer).findByRole('switch', { name: /^Kill States/ })).toBeInTheDocument();
    expect(within(drawer).queryByRole('combobox', { name: /^CIDR limit/ })).toBeNull();
  });

  it('says that Kill States never ends the connections of a narrowed Deny group, whatever narrows it', async () => {
    for (const inbound of [{ zones: ['zon_wan'] }, { addresses: ['192.0.2.0/24'] }, { ports: ['tcp/22'] }]) {
      routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, inbound }) });
      const { unmount } = renderIP();
      fireEvent.click(await screen.findByRole('button', { name: 'Edit group 1, Drop' }));
      const drawer = await screen.findByRole('dialog');
      fireEvent.click(within(drawer).getByRole('button', { name: 'More options' }));
      expect(await within(drawer).findByText('Kill States never ends the connections of a group with a narrowed rule.')).toBeInTheDocument();
      expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
      unmount();
    }
  });
});
