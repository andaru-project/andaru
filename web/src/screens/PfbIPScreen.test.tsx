import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { PfbIPList, PfbStatus } from '../pfblockerng';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import { setTimeZone } from '../timezone';
import type { Snapshot } from '../types';
import { PfbIPScreen } from './PfbIPScreen';

const allCaps = ['configuration.read', 'configuration.write', 'configuration.apply', 'status.read'];

const snapshot: Snapshot = { state: 'saved', savedVersion: '8', value: { links: [], segments: [], zones: [{ id: 'zon_wan', name: 'wan' }] } };

const deny: PfbIPList = { id: 'ipl_1', name: 'Drop', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: 'daily' }, feeds: [{ name: 'drop', source: 'https://example.com/drop.txt', format: 'auto', state: 'enabled' }] };
const fresh: PfbIPList = { id: 'ipl_2', name: 'Fresh', enabled: true, family: 'ipv4', action: 'permit', inbound: { zones: ['zon_wan'] }, update: { every: 'never' }, entries: '192.0.2.1' };
const v6: PfbIPList = { id: 'ipl_3', name: 'Six', enabled: true, family: 'ipv6', action: 'alias', update: { every: 'weekly' }, feeds: [{ name: 'six', source: 'https://example.com/6.txt', format: 'auto', state: 'enabled' }] };
const unsaved: PfbIPList = { id: 'ipl_4', name: 'Later', enabled: true, family: 'ipv4', action: 'match', outbound: {}, update: { every: '1h' }, entries: '198.51.100.7' };

const ordered = (...items: PfbIPList[]) => ({ state: 'saved', savedVersion: '8', version: '5', items: items.map((value) => ({ value, version: '2' })) });
const empty = { state: 'saved', savedVersion: '8', items: [] };

const status: PfbStatus = {
  enabled: true, core: true, outpost: true, updating: false, update: null, waiting: true, applyPending: false, nextUpdate: '2026-12-22T10:15:00Z', nextScheduled: null,
  lists: [
    { id: 'ipl_1', feeds: [{ name: 'drop', checkedAt: '2026-12-21T08:00:00Z' }] },
    { id: 'ipl_2', feeds: [] },
  ],
  failures: [{ id: 'ipl_1', name: 'Drop', family: 'ipv4', feed: 'drop', since: '2026-12-21T09:00:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.httpStatus', params: { status: 404 } } }],
};

function renderIP(caps = allCaps, onSaved = vi.fn(), at = '/pfblockerng/ip') {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter initialEntries={[at]}><PfbIPScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
}

const base = { place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, suppression: true };

const routes = (extra: Record<string, unknown> = {}) => fetchRoutes({
  '/api/v1/config': snapshot,
  '/api/v1/config/pfblockerng/ipLists': ordered(deny, v6, fresh, unsaved),
  '/api/v1/config/pfblockerng/scripts': empty,
  '/api/v1/config/pfblockerng/credentials': empty,
  '/api/v1/pfblockerng/status': status,
  '/api/v1/pfblockerng/unlocks': { enabled: true, queued: false, unlocks: [] },
  '/api/v1/pfblockerng/countries': { countries: [{ code: 'BR', continent: 'southAmerica' }, { code: 'DE', continent: 'europe' }, { code: 'FR', continent: 'europe' }, { code: 'JP', continent: 'asia' }] },
  ...extra,
} as Parameters<typeof fetchRoutes>[0]);

const rowOf = (name: string) => screen.getByText(name, { selector: 'p' }).closest('tr')!;
const cell = (row: HTMLElement, label: string) => row.querySelector<HTMLElement>(`[data-label="${label}"]`)!;

describe('PfbIPScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());

  it('lists a family in Core\'s order with what the status knows of each list', async () => {
    routes();
    renderIP();
    await screen.findByText('Drop');
    const rows = within(screen.getByRole('table', { name: 'IPv4 lists' })).getAllByRole('row').slice(1);
    expect(rows.map((r) => cell(r, 'Name').textContent)).toEqual(['Drop', 'Fresh', 'Later']);
    expect(cell(rowOf('Drop'), 'State').textContent).toContain('Last checked 2026-12-21 08:00');
    expect(cell(rowOf('Drop'), 'State').textContent).not.toContain('Empty');
    expect(cell(rowOf('Drop'), 'State').textContent).toContain('The server sent no list. It answered with HTTP status 404.');
    expect(cell(rowOf('Fresh'), 'State').textContent).toBe('Empty until its first Update');
    expect(cell(rowOf('Later'), 'State').textContent).toBe('Not in effect yet: apply the change on Review and apply');
    expect(within(cell(rowOf('Later'), 'State')).getByRole('link', { name: 'Review and apply' })).toHaveAttribute('href', '/changes');
    expect(cell(rowOf('Fresh'), 'Action').textContent).toBe('PermitInbound, narrowed');
    expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['General', 'IPv4 (3)', 'IPv6 (1)', 'GeoIP', 'Reputation']);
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
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 2, Fresh' }));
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
    const lists = [...status.lists, { id: 'ipl_4', name: 'Later', family: 'ipv4' as const, feeds: [] }];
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
    const failure = { ...status.failures[0], id: 'ipl_2', name: 'Fresh', feed: '' };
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
    routes({ '/api/v1/pfblockerng/status': { ...status, lists: null, failures: null } });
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
    expect(screen.queryByRole('button', { name: /Add IPv4 list|Edit|Delete|Change order/ })).toBeNull();
    expect(screen.queryByRole('switch')).toBeNull();
    expect(cell(rowOf('Drop'), 'On').textContent).toBe('on');
    // The list opens to be read, its switches as words, with nothing to save.
    fireEvent.click(screen.getByRole('button', { name: 'View list 1, Drop' }));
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
    fireEvent.click(await screen.findByRole('button', { name: 'View list 2, Fresh' }));
    const drawer = await screen.findByRole('dialog', { name: 'Fresh (read only)' });
    // Nothing is folded away, also the parts that are empty.
    expect(within(drawer).queryByRole('button', { name: /Match only some traffic|More options/ })).toBeNull();
    expect(within(drawer).getByLabelText('Download from address')).toBeVisible();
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

  it('adds a list with a feed, and shows a refusal of Core at its field', async () => {
    let body: unknown;
    const fetch = routes({
      'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => {
        body = JSON.parse(String(init.body));
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipLists/4/feeds/0/source', message: 'The address of a local file starts with file:///var/lib/pfblockerng/feeds/.' }] } });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 list' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Empty until its first Update')).toBeInTheDocument();
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Name/ }), { target: { value: 'Local' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add feed' }));
    fireEvent.change(within(drawer).getAllByRole('textbox', { name: /^Name/ })[1], { target: { value: 'mine' } });
    fireEvent.change(within(drawer).getByRole('textbox', { name: 'Source' }), { target: { value: 'file:///etc/passwd' } });
    expect(within(drawer).getByText(/No backup holds the file of a local feed/)).toBeInTheDocument();
    // A local feed signs in nowhere.
    expect(within(drawer).queryByRole('switch', { name: /Sign in/ })).toBeNull();
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add list' }));
    expect(await within(drawer).findByText('The address of a local file starts with file:///var/lib/pfblockerng/feeds/.')).toBeInTheDocument();
    expect(within(drawer).getByRole('textbox', { name: 'Source' })).toHaveAttribute('aria-invalid', 'true');
    // The refused field takes the focus, not the alert above it.
    await waitFor(() => expect(within(drawer).getByRole('textbox', { name: 'Source' })).toHaveFocus());
    expect(body).toEqual({ name: 'Local', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: 'daily' }, feeds: [{ name: 'mine', source: 'file:///etc/passwd', format: 'auto', state: 'enabled' }] });
    expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);
  });

  it('closes the editor of a list it added, and shows the list', async () => {
    const local: PfbIPList = { ...fresh, id: 'ipl_5', name: 'Local' };
    let added = false;
    routes({
      '/api/v1/config/pfblockerng/ipLists': () => jsonResponse(200, added ? ordered(deny, v6, fresh, unsaved, local) : ordered(deny, v6, fresh, unsaved)),
      'POST /api/v1/config/pfblockerng/ipLists': () => { added = true; return jsonResponse(201, { value: local, version: '1' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 list' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Name/ }), { target: { value: 'Local' } });
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Own entries/ }), { target: { value: '192.0.2.9' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add list' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByRole('button', { name: 'Edit list 4, Local' })).toBeInTheDocument();
  });

  it('reads the lists again when a save meets a list changed elsewhere, so the list opens as it is now', async () => {
    let changed = false;
    routes({
      '/api/v1/config/pfblockerng/ipLists': () => jsonResponse(200, changed ? ordered({ ...deny, name: 'Drop now' }, v6, fresh, unsaved) : ordered(deny, v6, fresh, unsaved)),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => { changed = true; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('button', { name: 'Edit list 1, Drop now', hidden: true })).toBeInTheDocument();
    // The draft stays open with the conflict until it is closed.
    expect(screen.getByRole('dialog')).toBe(drawer);
  });

  it('refuses sign-in without credentials at its field, and keeps each refusal at its feed when one is removed', async () => {
    const fetch = routes();
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 list' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.change(within(drawer).getByRole('textbox', { name: /^Name/ }), { target: { value: 'Two' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add feed' }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add feed' }));
    const names = () => within(drawer).getAllByRole('textbox', { name: /^Name/ }).slice(1);
    fireEvent.change(names()[0], { target: { value: 'first' } });
    fireEvent.change(within(drawer).getAllByRole('textbox', { name: 'Source' })[0], { target: { value: 'https://example.com/a.txt' } });
    fireEvent.click(within(drawer).getAllByRole('switch', { name: /Sign in/ })[0]);
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add list' }));
    const credentials = await within(drawer).findByRole('combobox', { name: 'Credentials' });
    expect(credentials).toHaveAttribute('aria-invalid', 'true');
    expect(within(drawer).getByText('Choose the credentials to sign in with, or turn Sign in off.')).toBeInTheDocument();
    await waitFor(() => expect(credentials).toHaveFocus());
    expect(names()[1]).toHaveAttribute('aria-invalid', 'true');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Remove feed 1' }));
    expect(names()).toHaveLength(1);
    expect(names()[0]).toHaveAttribute('aria-invalid', 'true');
    expect(within(drawer).queryByRole('combobox', { name: 'Credentials' })).toBeNull();
    expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
  });

  it('refuses a shipped script without a file name at its field', async () => {
    const fetch = routes();
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.change((await within(drawer).findAllByRole('combobox', { name: /^Script/ }))[0], { target: { value: 'shipped' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    const file = within(drawer).getByRole('textbox', { name: /File name of the script/ });
    await waitFor(() => expect(file).toHaveFocus());
    expect(file).toHaveAttribute('aria-invalid', 'true');
    expect(fetch.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
    const choice = within(drawer).getAllByRole('combobox', { name: /^Script/ })[0];
    fireEvent.change(choice, { target: { value: '' } });
    expect(choice).toHaveValue('');
    expect(choice).not.toHaveAttribute('aria-invalid', 'true');
    fireEvent.change(choice, { target: { value: 'shipped' } });
    expect(within(drawer).getByRole('textbox', { name: /File name of the script/ })).not.toHaveAttribute('aria-invalid', 'true');
  });

  it('names the pfBlockerNG lists a rule of a list takes', async () => {
    const lists = { ipLists: [{ id: 'ipl_3', name: 'Six', enabled: true, family: 'ipv6', action: 'alias' }] };
    routes({
      '/api/v1/config': { ...snapshot, value: { ...snapshot.value, pfblockerng: lists } },
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, inbound: { addresses: ['ipl_3'] } }, v6),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    expect(await within(drawer).findByText('Six (pfBlockerNG IPv6 list)', { selector: 'span' })).toBeInTheDocument();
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
    const rows = () => within(screen.getByRole('table', { name: 'IPv4 lists' })).getAllByRole('row').slice(1);
    rows().forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
    screen.getByRole('button', { name: 'Move list 3, Later' }).focus();
    await user.keyboard('[Space]');
    await user.keyboard('[ArrowUp]');
    await user.keyboard('[Space]');
    // The IPv6 list keeps its place among them.
    await waitFor(() => expect(order).toEqual(['ipl_1', 'ipl_3', 'ipl_4', 'ipl_2']));
    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Move list/ })[1]).toHaveAttribute('data-disabled'));
    expect(rows().map((r) => within(r).getAllByRole('cell')[2].textContent)).toEqual(['Drop', 'Later', 'Fresh']);
    read(jsonResponse(200, ordered(deny, v6, unsaved, fresh)));
    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Move list/ })[1]).not.toHaveAttribute('data-disabled'));
    expect(rows().map((r) => within(r).getAllByRole('cell')[2].textContent)).toEqual(['Drop', 'Later', 'Fresh']);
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
    fireEvent.click(await screen.findByRole('switch', { name: 'list 1, Drop enabled' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: 'PUT', body: { ...deny, id: undefined, enabled: false }, match: '"ipl_1.2"' });
    await waitFor(() => expect(screen.getByRole('switch', { name: 'list 1, Drop enabled' })).toBeEnabled());
    expect(screen.getByRole('switch', { name: 'list 1, Drop enabled' })).not.toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Delete list 2, Fresh' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete list' });
    expect(sent).toHaveLength(1);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete list' }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({ method: 'DELETE', match: '"ipl_2.2"' });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(onSaved).toHaveBeenCalledTimes(2);
  });

  it('keeps scripts that a feed uses, and leads to the credentials on Feeds', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, feeds: [{ ...deny.feeds![0], script: 'lsc_1' }] }),
      '/api/v1/config/pfblockerng/scripts': { ...empty, items: [{ value: { id: 'lsc_1', name: 'ip_pre_x.star', content: 'x' }, version: '1' }] },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('button', { name: 'Delete ip_pre_x.star' })).toBeDisabled();
    expect(screen.getByText('Drop (IPv4)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add credentials' })).toBeNull();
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

  it('reads the credentials again when credentials added from a feed meet a change made elsewhere', async () => {
    let changed = false;
    routes({
      '/api/v1/config/pfblockerng/credentials': () => jsonResponse(200, changed ? { ...empty, items: [{ value: { id: 'fcr_2', name: 'Elsewhere', secrets: {} }, version: '1' }] } : empty),
      'POST /api/v1/config/pfblockerng/credentials': () => { changed = true; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('switch', { name: /Sign in/ }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add credentials' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credentials' });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^Name\s*\*?$/ }), { target: { value: 'Vendor' } });
    fireEvent.change(within(modal).getByLabelText('Value of field 1'), { target: { value: 'k' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    expect(await within(drawer).findByRole('option', { name: 'Elsewhere', hidden: true })).toBeInTheDocument();
  });

  it('marks a refused header at its own input', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
    const headers = [{ name: 'X-Key', value: 'k {key}' }];
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, feeds: [{ ...deny.feeds![0], credential: 'fcr_1', headers }] }),
      '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'Vendor', secrets: { key } }, version: '4' }] },
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipLists/0/feeds/0/headers/0/value', message: 'No field token.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    expect(await within(drawer).findByText('No field token.')).toBeInTheDocument();
    const value = within(drawer).getByRole('textbox', { name: 'Value of header 1' });
    expect(value).toHaveAttribute('aria-invalid', 'true');
    await waitFor(() => expect(value).toHaveFocus());
  });

  it('opens and focuses a refused field of a folded part', async () => {
    routes({
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipLists/0/downloadFrom', message: 'Not an address of this firewall.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: /More options/ }));
    fireEvent.change(within(drawer).getByLabelText('Download from address'), { target: { value: '203.0.113.9' } });
    fireEvent.click(within(drawer).getByRole('button', { name: /Fewer options/ }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    expect(await within(drawer).findByText('Not an address of this firewall.')).toBeInTheDocument();
    await waitFor(() => expect(within(drawer).getByLabelText('Download from address')).toHaveFocus());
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

  it('chooses credentials added from a feed on that feed', async () => {
    let list: unknown;
    routes({
      'POST /api/v1/config/pfblockerng/credentials': () => jsonResponse(201, { value: { id: 'fcr_9', name: 'Vendor', secrets: { key: { secret: 'pfb_credential_9', isSet: true, updatedAt: '2026-12-22T10:00:00Z', version: '1' } } }, version: '1' }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { list = JSON.parse(String(init.body)); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('switch', { name: /Sign in/ }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add credentials' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credentials' });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^Name\s*\*?$/ }), { target: { value: 'Vendor' } });
    // A value left empty is refused at its field, which takes the focus.
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(modal).getByLabelText('Value of field 1')).toHaveFocus());
    fireEvent.change(within(modal).getByLabelText('Value of field 1'), { target: { value: 'k' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(drawer).getByRole('combobox', { name: 'Credentials' })).toHaveValue('fcr_9'));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(list).toMatchObject({ feeds: [{ name: 'drop', credential: 'fcr_9' }] }));
  });

  it('chooses a script added from a feed on that feed alone', async () => {
    let list: { feeds?: unknown[] } = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, feeds: [deny.feeds![0], { ...deny.feeds![0], name: 'json' }] }),
      'POST /api/v1/config/pfblockerng/scripts': () => jsonResponse(201, { value: { id: 'lsc_9', name: 'ip_pre_x.star', content: 'x' }, version: '1' }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { list = JSON.parse(String(init.body)); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getAllByRole('button', { name: 'Add script' })[1]);
    const modal = await screen.findByRole('dialog', { name: 'Add script' });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^File name/ }), { target: { value: 'ip_pre_x.star' } });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^Script/ }), { target: { value: 'x' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(drawer).getAllByRole('combobox', { name: /^Script/ })[1]).toHaveValue('lsc_9'));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(list.feeds).toEqual([deny.feeds![0], { ...deny.feeds![0], name: 'json', script: 'lsc_9' }]));
  });

  it('keeps the field names that new credentials have, and clears the others', async () => {
    const key = { secret: 'pfb_credential_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
    let list: { feeds: Array<Record<string, unknown>> } | undefined;
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, feeds: [{ ...deny.feeds![0], credential: 'fcr_1', userField: 'user', passwordField: 'key' }] }),
      '/api/v1/config/pfblockerng/credentials': { ...empty, items: [{ value: { id: 'fcr_1', name: 'Old', secrets: { user: key, key } }, version: '4' }, { value: { id: 'fcr_2', name: 'Other', secrets: { key } }, version: '1' }] },
      'POST /api/v1/config/pfblockerng/credentials': () => jsonResponse(201, { value: { id: 'fcr_9', name: 'Vendor', secrets: { user: key, token: key } }, version: '1' }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { list = JSON.parse(String(init.body)); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    // Chosen credentials keep the field they have.
    fireEvent.change(within(drawer).getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_2' } });
    expect(within(drawer).getByRole('combobox', { name: 'User name field' })).toHaveValue('');
    expect(within(drawer).getByRole('combobox', { name: 'Password field' })).toHaveValue('key');
    // Back to the first, the field the feed came with is there again.
    fireEvent.change(within(drawer).getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_1' } });
    expect(within(drawer).getByRole('combobox', { name: 'User name field' })).toHaveValue('user');
    expect(within(drawer).getByRole('combobox', { name: 'Password field' })).toHaveValue('key');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Add credentials' }));
    const modal = await screen.findByRole('dialog', { name: 'Add credentials' });
    fireEvent.change(within(modal).getByRole('textbox', { name: /^Name\s*\*?$/ }), { target: { value: 'Vendor' } });
    fireEvent.change(within(modal).getByLabelText('Value of field 1'), { target: { value: 'k' } });
    fireEvent.click(within(modal).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(drawer).getByRole('combobox', { name: 'Credentials' })).toHaveValue('fcr_9'));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(list?.feeds[0]).toMatchObject({ credential: 'fcr_9', userField: 'user' }));
    expect(list?.feeds[0].passwordField).toBeUndefined();
  });

  it('says what a Permit list does not open, and what an alias list is for', async () => {
    routes();
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 2, Fresh' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Only traffic through the firewall')).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Alias' }));
    expect(within(drawer).queryByText('Only traffic through the firewall')).toBeNull();
    expect(within(drawer).queryByRole('switch', { name: /Inbound/ })).toBeNull();
    expect(within(drawer).getByRole('combobox', { name: /Combined list/ })).toBeInTheDocument();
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
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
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
      fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
      expect(within(await screen.findByRole('dialog')).getByText('Deny lists come after your own rules')).toBeInTheDocument();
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
    const saved = { place: 'listsFirst', scheduledUpdates: false, updateAt: { weekday: 3, hour: 4, minute: 30 }, checkText: true, blockPrivateHosts: true, suppression: true,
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
    expect(screen.getByText(/Deny lists then do not filter forwarded ports/)).toBeInTheDocument();
    // Other comes last, and the text says what it holds.
    expect(screen.getAllByRole('checkbox').map((c) => c.getAttribute('value'))).toEqual(['deny', 'permit', 'match', 'native']);
    expect(screen.getByText(/Other holds the Alias lists that choose Other as their combined list/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Deny' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(put).toEqual({
      match: '"pfblockerng.ipSettings.4"',
      body: { place: 'ownFirst', combined: ['deny'], scheduledUpdates: false, updateAt: { weekday: 3, hour: 4, minute: 30 }, checkText: true, blockPrivateHosts: true, suppression: true, ipinfoToken: {} },
    });
  });

  it('saves suppression and Kill States, and keeps the reputation it does not show', async () => {
    const saved = { ...base, suppressed: [{ address: '192.0.2.7', description: 'office' }, { address: '2001:db8::/48' }], reputation: { max: true, maxLimit: 10, pMax: false, pMaxLimit: 50 } };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByText(/typed in a list's own entries stays as it is/)).toBeInTheDocument();
    expect(screen.getByText(/Deny lists with a narrowed rule and Alias lists are never included/)).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Suppressed address 2' })).toHaveTextContent('Address or network');
    expect(screen.getAllByRole('textbox', { name: 'Address or network' }).map((i) => (i as HTMLInputElement).value)).toEqual(['192.0.2.7', '2001:db8::/48']);
    fireEvent.click(screen.getByRole('button', { name: 'Remove suppressed address 2001:db8::/48' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add address' }));
    fireEvent.change(screen.getAllByRole('textbox', { name: 'Address or network' })[1], { target: { value: ' 198.51.100.0/24 ' } });
    // A row left blank is not an entry.
    fireEvent.click(screen.getByRole('button', { name: 'Add address' }));
    fireEvent.change(screen.getByRole('combobox', { name: 'Widest IPv4 network from a feed' }), { target: { value: '16' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'Widest IPv6 network from a feed' }), { target: { value: '32' } });
    fireEvent.click(screen.getByRole('switch', { name: /^Suppress addresses in feeds/ }));
    fireEvent.click(screen.getByRole('switch', { name: /^End the connections of blocked addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({
      ...saved, suppression: false, suppressed: [{ address: '192.0.2.7', description: 'office' }, { address: '198.51.100.0/24' }], suppressionLimitV4: 16, suppressionLimitV6: 32, killStates: true,
    });
  });

  it('sends no suppressed address once the last is removed, and no limit for No limit', async () => {
    const saved = { ...base, suppressed: [{ address: '192.0.2.7' }], suppressionLimitV4: 16, suppressionLimitV6: 48, killStates: true };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Remove suppressed address 192.0.2.7' }));
    fireEvent.change(screen.getByRole('combobox', { name: 'Widest IPv4 network from a feed' }), { target: { value: '0' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'Widest IPv6 network from a feed' }), { target: { value: '0' } });
    fireEvent.click(screen.getByRole('switch', { name: /^End the connections of blocked addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    // Kill States off is the setting left out.
    expect(body).toEqual(base);
  });

  it('starts from the limits of a fresh install, and keeps a saved box without limits as it is', async () => {
    routes({ '/api/v1/config/pfblockerng/ipSettings': unsetSingleton });
    const { unmount } = renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('combobox', { name: 'Widest IPv4 network from a feed' })).toHaveValue('8');
    expect(screen.getByRole('combobox', { name: 'Widest IPv6 network from a feed' })).toHaveValue('32');
    unmount();
    routes({ '/api/v1/config/pfblockerng/ipSettings': { value: base, version: '4' } });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    expect(await screen.findByRole('combobox', { name: 'Widest IPv4 network from a feed' })).toHaveValue('0');
  });

  it('shows a refused suppressed address at its field, which takes the focus, and moves it up with its row', async () => {
    const saved = { ...base, suppressed: [{ address: '192.0.2.7' }, { address: '10.0.0.0/7' }] };
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/suppressed/1/address', message: 'Enter an IPv4 network of /8 to /32.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('switch', { name: /^End the connections of blocked addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    const field = () => screen.getAllByRole('textbox', { name: 'Address or network' });
    await waitFor(() => expect(field()[1]).toHaveFocus());
    expect(field()[1]).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('Enter an IPv4 network of /8 to /32.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Remove suppressed address 192.0.2.7' }));
    expect(field()[0]).toHaveValue('10.0.0.0/7');
    expect(field()[0]).toHaveAttribute('aria-invalid', 'true');
  });

  it('puts a refusal on the row that was typed, also after a blank row', async () => {
    let sent: unknown;
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, suppressed: [{ address: '192.0.2.7' }] }, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => {
        sent = JSON.parse(String(init.body)).suppressed;
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/suppressed/1/address', message: 'Enter an IPv4 network of /8 to /32.' }] } });
      },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'General' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Add address' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add address' }));
    fireEvent.change(screen.getAllByRole('textbox', { name: 'Address or network' })[2], { target: { value: '10.0.0.0/7' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save IP settings' }));
    await waitFor(() => expect(screen.getByDisplayValue('10.0.0.0/7')).toHaveFocus());
    expect(sent).toEqual([{ address: '192.0.2.7' }, { address: '10.0.0.0/7' }]);
    expect(screen.getByDisplayValue('10.0.0.0/7')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByDisplayValue('192.0.2.7')).not.toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('Enter an IPv4 network of /8 to /32.')).toBeInTheDocument();
  });

  it('saves the reputation on its tab, and keeps the settings it does not show', async () => {
    const saved = { ...base, place: 'ownFirst', suppression: false, killStates: true };
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    const onSaved = vi.fn();
    renderIP(allCaps, onSaved);
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    expect(await screen.findByRole('heading', { name: 'Within one feed (Max)' })).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Block whole /24s within one feed' })).not.toBeChecked();
    // pfSense's defaults: 5 for Max, 50 for pMax.
    expect(screen.getByRole('combobox', { name: /^Max limit/ })).toHaveValue('5');
    expect(screen.getByRole('combobox', { name: /^pMax limit/ })).toHaveValue('50');
    expect(screen.getByRole('combobox', { name: /^dMax limit/ })).toHaveValue('5');
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s within one feed' }));
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s across lists' }));
    fireEvent.change(screen.getByRole('combobox', { name: /^pMax limit/ }), { target: { value: '20' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({ ...saved, reputation: { max: true, maxLimit: 5, dMax: false, dMaxLimit: 5, pMax: true, pMaxLimit: 20 } });
  });

  it('chooses countries of a list one by one, in a search and by whole continents, and stores the countries', async () => {
    let body: Record<string, unknown> = {};
    routes({ 'POST /api/v1/config/pfblockerng/ipLists': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(201, { value: { ...body, id: 'ipl_9' }, version: '1' }); } });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Add IPv4 list' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.change(drawer.getByRole('textbox', { name: /^Name/ }), { target: { value: 'Abroad' } });
    fireEvent.click(await drawer.findByRole('checkbox', { name: 'All countries of Europe' }));
    expect(drawer.getByRole('checkbox', { name: 'All countries of Europe' })).toBeChecked();
    expect(drawer.getByText('2 countries chosen: France and Germany.')).toBeInTheDocument();
    // No access is a hint, not a refusal.
    expect(drawer.getByText('No MaxMind access is saved')).toBeInTheDocument();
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
    fireEvent.click(drawer.getByRole('button', { name: 'Add list' }));
    await waitFor(() => expect(body).toMatchObject({ name: 'Abroad', countries: ['DE', 'BR'] }));
  });

  it('keeps the countries of a list, and lets them be left out, while the table is unavailable', async () => {
    let broken = true;
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries: ['DE'] }),
      '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, maxmind: { account: '42', licenseKey: { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '', version: '1' } } }, version: '4' },
      '/api/v1/pfblockerng/countries': () => (broken ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No table' } }) : jsonResponse(200, { countries: [{ code: 'DE', continent: 'europe' }] })),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    expect(await drawer.findByText('The list of countries is unavailable')).toBeInTheDocument();
    expect(drawer.getByText('1 country chosen: Germany.')).toBeInTheDocument();
    expect(drawer.queryByText('No MaxMind access is saved')).toBeNull();
    const search = drawer.getByRole('searchbox', { name: 'Search countries' });
    fireEvent.change(search, { target: { value: 'nowhere' } });
    expect(drawer.getByText('No country matches.')).toBeInTheDocument();
    fireEvent.change(search, { target: { value: '' } });
    fireEvent.click(drawer.getByRole('checkbox', { name: 'All countries of Other' }));
    expect(drawer.getByText('No country chosen.')).toBeInTheDocument();
    // Nothing to search in.
    expect(drawer.queryByRole('searchbox', { name: 'Search countries' })).toBeNull();
    broken = false;
    fireEvent.click(drawer.getByRole('button', { name: 'Try again' }));
    expect(await drawer.findByRole('button', { name: 'Europe (0 of 1)' })).toBeInTheDocument();
  });

  it('completes a continent without a code twice, and neither saves on Enter nor closes on Escape in the search', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries: ['FR'] }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { bodies.push(JSON.parse(String(init.body))); return jsonResponse(200, { value: deny, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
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
    expect(bodies[0]).toMatchObject({ name: 'Renamed', countries: ['FR', 'DE'] });
  });

  it('shows a refused country at the chooser, whose search takes the focus', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries: ['DE', 'UK'] }),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipLists/0/countries/1', message: 'pfBlockerNG has no country with the code UK.' }] } }),
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = within(await screen.findByRole('dialog'));
    fireEvent.click(drawer.getByRole('button', { name: 'Save' }));
    const chooser = within(drawer.getAllByRole('group', { name: 'Countries' })[1]);
    expect(await chooser.findByText('pfBlockerNG has no country with the code UK.')).toBeInTheDocument();
    await waitFor(() => expect(chooser.getByRole('searchbox', { name: 'Search countries' })).toHaveFocus());
    expect(chooser.getByRole('searchbox', { name: 'Search countries' })).toBeInvalid();
  });

  it('says what a list is made of, and which of its countries failed', async () => {
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries: ['DE', 'BR'] }, { ...fresh, countries: ['JP'], entries: undefined }),
      '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], feed: '', countries: ['DE', 'BR'] }] },
    });
    renderIP();
    await screen.findByText('Drop');
    expect(cell(rowOf('Drop'), 'Name').parentElement!.textContent).toContain('1 feed · 2 countries');
    expect(rowOf('Fresh').textContent).toContain('1 country');
    expect(rowOf('Fresh').textContent).not.toContain('0 feeds');
    await waitFor(() => expect(cell(rowOf('Drop'), 'State').textContent).toContain('Brazil and Germany'));
  });

  it('shows a viewer the countries of a list by name, without the table', async () => {
    const fetch = routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries: ['DE', 'BR'] }) });
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: /list 1, Drop/ }));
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
      '/api/v1/pfblockerng/status': { ...status, countriesCheckedAt: '2026-12-21T07:45:00Z', failures: [{ id: '', name: '', family: '', feed: '', since: '2026-12-21T09:30:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.countryKey' } }] },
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
    expect(screen.getByText(/^MaxMind refused the account ID or the license key/)).toBeInTheDocument();
    // A removed key leaves its field disabled, so the account ID says what to do.
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Account ID' })).toHaveAccessibleDescription('Clear the account ID too, or keep the license key.'));
    fireEvent.change(screen.getByRole('textbox', { name: 'Account ID' }), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save GeoIP' }));
    await waitFor(() => expect(bodies).toHaveLength(3));
    expect(bodies[2]).not.toHaveProperty('maxmind');
  });

  it('saves dMax and the countries that Max and dMax leave alone, and says what they lack without access', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipSettings': { value: base, version: '4' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '5' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    await screen.findByRole('heading', { name: 'Excluded countries' });
    const lacks = (heading: string) => within(screen.getByRole('region', { name: heading })).queryByText('Country data may be missing or old');
    expect(screen.queryByText('Country data may be missing or old')).toBeNull();
    fireEvent.click(screen.getByRole('switch', { name: 'Block whole /24s across lists, except in excluded countries' }));
    expect(lacks('Across lists, except in excluded countries (dMax)')).toBeInTheDocument();
    expect(lacks('Excluded countries')).toBeNull();
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search countries' }), { target: { value: 'DE' } });
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Germany' }));
    expect(lacks('Excluded countries')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save reputation' }));
    await waitFor(() => expect(body).toMatchObject({ reputation: { dMax: true, dMaxLimit: 5, excludedCountries: ['DE'] } }));
  });

  it('says on Reputation that country data may be missing when its download failed, with an access saved', async () => {
    const maxmind = { account: '42', licenseKey: { secret: 'pfb_maxmind_1', isSet: true, updatedAt: '', version: '1' } };
    const failure = { id: '', name: '', family: '', feed: '', since: '2026-12-21T09:30:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.countryStatus', params: { status: 503 } } };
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

  it.each(['GeoIP', 'Reputation'])('says on %s that the status could not be read', async (tab) => {
    routes({ '/api/v1/pfblockerng/status': () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'No status' } }) });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: tab }));
    expect(await screen.findByText('The state of the lists is unavailable')).toBeInTheDocument();
  });

  it('names eight of many chosen countries while editing, and all to a viewer', async () => {
    const countries = ['AT', 'BE', 'BG', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR'];
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, countries }) });
    const { unmount } = renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    expect(within(await screen.findByRole('dialog')).getByText(/^10 countries chosen: Austria.* and 2 more\.$/)).toBeInTheDocument();
    unmount();
    renderIP(['configuration.read']);
    fireEvent.click(await screen.findByRole('button', { name: /list 1, Drop/ }));
    expect(within(await screen.findByRole('dialog')).getByText(/^10 countries chosen: Austria.* Germany, and Spain\.$/)).toBeInTheDocument();
  });

  it('offers a saved reputation limit that pfSense does not', async () => {
    routes({ '/api/v1/config/pfblockerng/ipSettings': { value: { ...base, reputation: { max: true, maxLimit: 7, pMax: false, pMaxLimit: 50 } }, version: '4' } });
    renderIP();
    fireEvent.click(await screen.findByRole('tab', { name: 'Reputation' }));
    const max = await screen.findByRole('combobox', { name: /^Max limit/ });
    expect(max).toHaveValue('7');
    expect([...(max as HTMLSelectElement).options].map((o) => o.value)).toEqual(['5', '7', '10', '15', '20', '25', '50']);
  });

  it('offers every IPv4 list its own limit, a Deny list Kill States, and keeps what an action hides', async () => {
    let body: Record<string, unknown> = {};
    routes({
      '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, killStates: false }, v6, fresh, unsaved),
      'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: body, version: '3' }); },
    });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    const drawer = await screen.findByRole('dialog');
    // Kill States off opens the part that holds it.
    expect(within(drawer).getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
    expect(await within(drawer).findByRole('switch', { name: /^Kill States/ })).not.toBeChecked();
    fireEvent.change(within(drawer).getByRole('combobox', { name: /Widest network from a feed/ }), { target: { value: '24' } });
    for (const action of ['Match', 'Permit', 'Alias']) {
      fireEvent.click(within(drawer).getByRole('radio', { name: action }));
      // Kill States is a Deny list's alone; the limit is every IPv4 list's.
      expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
      expect(within(drawer).getByRole('combobox', { name: /Widest network from a feed/ })).toHaveValue('24');
    }
    fireEvent.change(within(drawer).getByRole('combobox', { name: /Combined list/ }), { target: { value: 'deny' } });
    expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
    fireEvent.click(within(drawer).getByRole('radio', { name: 'Deny' }));
    expect(within(drawer).getByRole('switch', { name: /^Kill States/ })).not.toBeChecked();
    fireEvent.click(within(drawer).getByRole('switch', { name: /^Kill States/ }));
    fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toMatchObject({ suppressionLimit: 24 }));
    // On is what a list without the setting means.
    expect(body).not.toHaveProperty('killStates');
  });

  it('opens More options on a list with a limit of its own, and keeps it closed otherwise', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, suppressionLimit: 16 }, { ...deny, id: 'ipl_9', name: 'Plain' }, { ...deny, id: 'ipl_8', name: 'Narrow', inbound: { zones: ['zon_wan'] }, killStates: false }) });
    renderIP();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Fewer options' })).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'Edit list 2, Plain' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // Kill States off is not shown on a list with a narrowed rule, so it opens nothing.
    fireEvent.click(screen.getByRole('button', { name: 'Edit list 3, Narrow' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('opens More options at a refused limit or Kill States, with the focus there', async () => {
    for (const field of ['suppressionLimit', 'killStates']) {
      routes({
        '/api/v1/config/pfblockerng/ipLists': ordered(deny),
        'PUT /api/v1/config/pfblockerng/ipLists/ipl_1': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: `/pfblockerng/ipLists/0/${field}`, message: 'Not so.' }] } }),
      });
      const { unmount } = renderIP();
      fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
      const drawer = await screen.findByRole('dialog');
      fireEvent.click(within(drawer).getByRole('button', { name: 'Save' }));
      const control = field === 'killStates' ? () => within(drawer).getByRole('switch', { name: /^Kill States/ }) : () => within(drawer).getByRole('combobox', { name: /Widest network from a feed/ });
      await waitFor(() => expect(control()).toHaveFocus());
      const shown = control();
      fireEvent.click(within(drawer).getByRole('button', { name: 'Fewer options' }));
      expect(within(drawer).getByRole('button', { name: 'More options' })).toHaveAttribute('aria-expanded', 'false');
      await waitFor(() => expect(shown).not.toBeVisible());
      unmount();
    }
  });

  it('offers an IPv6 list no limit of its own, and keeps More options closed for a setting its action hides', async () => {
    routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...v6, killStates: false }) });
    renderIP(allCaps, vi.fn(), '/pfblockerng/ip?family=ipv6');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Six' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'More options' }));
    expect(await within(drawer).findByRole('textbox', { name: /Download from address/ })).toBeInTheDocument();
    expect(within(drawer).queryByRole('combobox', { name: /Widest network from a feed/ })).toBeNull();
  });

  it('says that Kill States never ends the connections of a narrowed Deny list, whatever narrows it', async () => {
    for (const inbound of [{ zones: ['zon_wan'] }, { addresses: ['192.0.2.0/24'] }, { ports: ['tcp/22'] }]) {
      routes({ '/api/v1/config/pfblockerng/ipLists': ordered({ ...deny, inbound }) });
      const { unmount } = renderIP();
      fireEvent.click(await screen.findByRole('button', { name: 'Edit list 1, Drop' }));
      const drawer = await screen.findByRole('dialog');
      fireEvent.click(within(drawer).getByRole('button', { name: 'More options' }));
      expect(await within(drawer).findByText('Kill States never ends the connections of a list with a narrowed rule.')).toBeInTheDocument();
      expect(within(drawer).queryByRole('switch', { name: /^Kill States/ })).toBeNull();
      unmount();
    }
  });
});
