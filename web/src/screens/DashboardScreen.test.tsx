import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { answered, fetchRoutes, jsonResponse } from '../test/fetch';
import { plain, session } from '../test/fixtures';
import { act, cleanup, render, screen, waitFor, within } from '../test/render';
import type { NotificationList } from '../types';
import { DashboardScreen } from './DashboardScreen';

const link = (name: string, operState: string, addresses: Array<[string, number, string]>) => ({
  ifIndex: 2, name, linkType: name === 'lo' ? 'loopback' : 'ether', mtu: 1500, operState, flags: [],
  addresses: addresses.map(([address, prefixLength, scope]) => ({ family: 'ipv4', address, prefixLength, scope })),
});

// The System widget has its own tests; here it is another widget, still loading.
const noSystem = { error: '', loading: true, reload: vi.fn(), refresh: vi.fn() };
const noNotifications = { error: '', loading: true, reload: vi.fn(), refresh: vi.fn() };

// mount returns once the layout has been read or has failed to be: no widget shows before that.
async function mount(capabilities: string[], notifications: Parameters<typeof DashboardScreen>[0]['notifications'] = noNotifications) {
  render(<MemoryRouter><DashboardScreen api={new ApiClient('csrf')} session={session(capabilities)} system={noSystem} notifications={notifications} onSessionLost={vi.fn()} /></MemoryRouter>);
  await waitFor(() => expect(screen.queryByLabelText('Loading the layout')).not.toBeInTheDocument());
}

afterEach(() => vi.useRealTimers());

it('shows each widget its own data, and a widget that fails does not blank the others', async () => {
  fetchRoutes({
    '/api/v1/status/links': { items: [link('lo', 'UNKNOWN', []), link('ens18', 'UP', [['10.30.0.100', 24, 'global'], ['fe80::1', 64, 'link']])] },
    '/api/v1/status/prefixes': () => jsonResponse(503, { error: { code: 'INVENTORY_UNAVAILABLE', message: 'The delegated prefixes are unavailable.', details: [] } }),
  });
  await mount(['configuration.read', 'status.read']);

  const interfaces = screen.getByRole('region', { name: 'Interfaces' });
  expect(await within(interfaces).findByText('ens18')).toBeInTheDocument();
  expect(within(interfaces).getByText('10.30.0.100/24')).toBeInTheDocument();
  // The loopback and link-local addresses are noise on a dashboard.
  expect(within(interfaces).queryByText('lo')).not.toBeInTheDocument();
  expect(within(interfaces).queryByText('fe80::1/64')).not.toBeInTheDocument();

  expect(await within(screen.getByRole('region', { name: 'IPv6 prefixes' })).findByRole('alert')).toHaveTextContent('The delegated prefixes are unavailable.');
  // A link beside a widget's title leads to the page with the full view.
  expect(screen.getByRole('link', { name: 'Interfaces: Manage' })).toHaveAttribute('href', '/network/interfaces');
  expect(screen.getByRole('link', { name: 'Firewall: Rules' })).toHaveAttribute('href', '/firewall/rules');
});

it('shows what the firewall blocked and allowed in total', async () => {
  fetchRoutes({
    '/api/v1/status/rule-counters': {
      rules: {}, policies: {},
      totals: { blocked: { packets: 12345, bytes: 2048, attempts: 42 }, allowed: { packets: 10, bytes: 1024, connectionPackets: 90, connectionBytes: 1024 } },
    },
  });
  await mount(['status.read']);
  const firewall = screen.getByRole('region', { name: 'Firewall' });
  expect(await within(firewall).findByRole('row', { name: /Blocked/ })).toHaveTextContent('Blocked4212,3452.0 KiB');
  expect(within(firewall).getByRole('row', { name: /Allowed by rules/ })).toHaveTextContent('Allowed by rules—1002.0 KiB');
  // The rules are a page of the configuration, which this account may not read.
  expect(screen.queryByRole('link', { name: 'Firewall: Rules' })).not.toBeInTheDocument();
});

it('says so when the account can see no widget', async () => {
  fetchRoutes({});
  // What is pending is the shell's notice to give, on every page: the dashboard has no widget for it.
  await mount(['logs.read']);
  expect(screen.getByRole('status')).toHaveTextContent('none of the dashboard');
});

it.each([
  ['its state', ['status.read'], 'No IP group is on in the running configuration, so no group blocks an address.'],
  ['the unlocks', ['configuration.read'], 'No address is unlocked.'],
])('shows of pfBlockerNG what the account may read: %s', async (_, capabilities, text) => {
  fetchRoutes({ '/api/v1/pfblockerng/status': { enabled: false, core: false, outpost: false }, '/api/v1/pfblockerng/unlocks': { enabled: true, queued: false, unlocks: [] } });
  await mount(capabilities);
  const widget = within(screen.getByRole('region', { name: 'pfBlockerNG' }));
  expect(await widget.findByText(text)).toBeInTheDocument();
  expect(widget.getByRole('link', { name: 'pfBlockerNG: Update' })).toHaveAttribute('href', '/pfblockerng/update');
});

it('lists a delegated prefix and where it went, each line the same: the interface by the name the user gave it, its zone, the prefix', async () => {
  fetchRoutes({
    '/api/v1/status/links': { items: [link('ens18', 'UP', []), link('ens19', 'UP', [])] },
    '/api/v1/status/prefixes': { wans: [{ interface: 'ens18', current: { prefix: '2001:db8:30::/56' }, segments: [{ interface: 'ens19', subnetId: '1', prefix: '2001:db8:30:1::/64' }], pools: [{ interface: 'ens19', subnetId: '1', prefix: '2001:db8:30:10::/60' }], notFitting: ['guest'] }] },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: {
      links: [{ id: 'lnk_a', name: 'uplink', kind: 'ethernet', mtu: 1500, enabled: true }, { id: 'lnk_b', name: 'office', kind: 'ethernet', mtu: 1500, enabled: true }],
      segments: [{ id: 's1', name: 'wan', link: 'lnk_a', zone: 'z1', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'slaac' } } }, { id: 's2', name: 'lan', link: 'lnk_b', zone: 'z2', addressing: { ipv4: { mode: 'static' }, ipv6: { mode: 'none' } } }],
      zones: [{ id: 'z1', name: 'wan' }, { id: 'z2', name: 'lan' }],
    } },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '1', realizable: true, resolved: [{ link: 'lnk_a', interface: 'ens18' }, { link: 'lnk_b', interface: 'ens19' }], findings: [] },
  });
  await mount(['status.read', 'configuration.read']);
  const prefixes = screen.getByRole('region', { name: 'IPv6 prefixes' });
  expect(await within(prefixes).findByText('2001:db8:30::/56')).toBeInTheDocument();
  await within(prefixes).findAllByText('zone lan');
  // Three lines of one shape, read as text: interface, zone, what it is, prefix.
  const lines = [...prefixes.querySelectorAll('li')].filter((item) => !item.querySelector('li')).map((item) => item.textContent);
  expect(lines).toEqual(['officeens19zone lanlan2001:db8:30:1::/64', 'officeens19zone lanlanpool2001:db8:30:10::/60']);
  expect(prefixes.querySelector('li')).toHaveTextContent(/^uplinkens18zone wanwandelegated2001:db8:30::\/56/);
  expect(within(prefixes).getByText('No room for: guest')).toBeInTheDocument();

  // The same zones show wherever the interfaces do.
  const interfaces = screen.getByRole('region', { name: 'Interfaces' });
  expect(within(interfaces).getByText('zone wan')).toBeInTheDocument();
  expect(within(interfaces).getByText('zone lan')).toBeInTheDocument();
  // By the names the user gave them, the devices' names beside them.
  expect([...interfaces.querySelectorAll('li')].map((item) => item.textContent)).toEqual(['uplinkens18zone wanwanup', 'officeens19zone lanlanup']);
  // An interface's state is a dot badge, a shape a zone's pill never has.
  expect(within(interfaces).getAllByText('up').map((state) => state.closest('.mantine-Badge-root')?.getAttribute('data-variant'))).toEqual(['dot', 'dot']);
});

it('shows interfaces without zones to an account that may not read the configuration, and asks for none', async () => {
  const fetchMock = fetchRoutes({ '/api/v1/status/links': { items: [link('ens18', 'UP', [])] }, '/api/v1/status/prefixes': { wans: [] } });
  await mount(['status.read']);
  expect(await within(screen.getByRole('region', { name: 'Interfaces' })).findByText('ens18')).toBeInTheDocument();
  expect(screen.queryByText(/^zone /)).not.toBeInTheDocument();
  expect(fetchMock.mock.calls.map(([url]) => url)).not.toContain('/api/v1/config');
});

it('polls a widget every 10 seconds, and waits for an answer that is still out', async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
  let answer: (response: Response) => void = () => undefined;
  const fetchMock = fetchRoutes({
    '/api/v1/status/links': () => new Promise<Response>((resolve) => { answer = resolve; }),
    '/api/v1/status/prefixes': { wans: [] },
  });
  const reads = () => fetchMock.mock.calls.filter(([url]) => url === '/api/v1/status/links').length;
  await mount(['status.read']);
  // The widgets mount once the layout is read; their first request follows in an effect.
  await waitFor(() => expect(reads()).toBe(1));

  // The first answer is slower than the poll: asking again would throw it away when it comes.
  act(() => { vi.advanceTimersByTime(30_000); });
  expect(reads()).toBe(1);
  await act(async () => { answer(jsonResponse(200, { items: [link('ens18', 'UP', [])] })); await Promise.resolve(); });
  expect(await screen.findByText('ens18')).toBeInTheDocument();

  act(() => { vi.advanceTimersByTime(9_999); });
  expect(reads()).toBe(1);
  act(() => { vi.advanceTimersByTime(1); });
  expect(reads()).toBe(2);
});

const everything = ['configuration.read', 'status.read'];
const titles = () => screen.getAllByRole('heading', { level: 3 }).map((heading) => heading.textContent);
const saves = (fetchMock: ReturnType<typeof fetchRoutes>) => fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT').map(([, init]) => JSON.parse(String(init?.body)) as unknown);

// layoutRoutes answers the dashboard's reads and stores what it is sent, as the engine does.
function layoutRoutes(preferences: object | Response, save: () => Response | undefined = () => undefined) {
  return fetchRoutes({
    '/api/v1/session/preferences': () => (preferences instanceof Response ? preferences : jsonResponse(200, preferences)),
    'PUT /api/v1/session/preferences': (init) => save() ?? jsonResponse(200, JSON.parse(String(init?.body))),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
}

async function unlock() {
  const editButton = await screen.findByRole('button', { name: 'Edit layout' });
  await waitFor(() => expect(editButton).toBeEnabled());
  await userEvent.click(editButton);
  expect(screen.getByRole('button', { name: 'Done' })).toBeInTheDocument();
}

it('applies the stored layout: its order, its hidden widgets, and a widget new since it was saved', async () => {
  // "gone" and "changes" are widgets of other versions. "interfaces" is not named, so it joins at the end.
  layoutRoutes({ dashboard: { order: ['prefixes', 'gone', 'changes'], hidden: ['changes'] } });
  await mount(everything);
  await waitFor(() => expect(titles()).toEqual(['IPv6 prefixes', 'System', 'Interfaces', 'Resources', 'Network activity', 'Firewall', 'pfBlockerNG']));
});

it('applies an arrangement made by hand at this column count over the order', async () => {
  // jsdom lays nothing out, so the dashboard has one column: an arrangement for one column applies, one for three does not.
  layoutRoutes({ dashboard: { order: ['system', 'resources', 'interfaces', 'traffic', 'prefixes'], columns: { 1: [['traffic', 'system', 'prefixes', 'interfaces', 'resources']], 3: [['system'], ['resources'], ['interfaces', 'traffic', 'prefixes']] } } });
  await mount(everything);
  await waitFor(() => expect(titles()).toEqual(['Network activity', 'System', 'IPv6 prefixes', 'Interfaces', 'Resources', 'Firewall', 'pfBlockerNG']));
});

it('stays locked until asked: nothing moves or hides by accident', async () => {
  layoutRoutes({ dashboard: { hidden: ['interfaces'] } });
  await mount(everything);
  await waitFor(() => expect(titles()).toEqual(['System', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']));
  expect(screen.queryByRole('button', { name: /^(Move|Hide|Show) / })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Reset layout' })).not.toBeInTheDocument();

  await unlock();
  for (const name of ['Move IPv6 prefixes', 'Hide IPv6 prefixes', 'Show Interfaces', 'Reset layout']) expect(screen.getByRole('button', { name })).toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Hidden widgets' })).getByText('Interfaces')).toBeInTheDocument();
});

it('hides and shows a widget, saving the whole preferences and keeping what it does not know', async () => {
  const fetchMock = layoutRoutes({ another: { version: 'keeps this' }, dashboard: {} });
  await mount(everything);
  await unlock();

  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  expect(titles()).toEqual(['System', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG', 'Hidden widgets']);
  await userEvent.click(screen.getByRole('button', { name: 'Show Interfaces' }));
  expect(titles()).toEqual(['System', 'Interfaces', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']);

  const order = ['system', 'interfaces', 'resources', 'traffic', 'prefixes', 'firewall', 'pfblockerng', 'activity'];
  expect(saves(fetchMock)).toEqual([
    { another: { version: 'keeps this' }, dashboard: { order, hidden: ['interfaces'] } },
    { another: { version: 'keeps this' }, dashboard: { order, hidden: [] } },
  ]);
});

it('resets to the default layout', async () => {
  const fetchMock = layoutRoutes({ dashboard: { order: ['prefixes', 'interfaces'], hidden: ['interfaces'] } });
  await mount(everything);
  await unlock();
  await userEvent.click(screen.getByRole('button', { name: 'Reset layout' }));
  expect(titles()).toEqual(['System', 'Interfaces', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']);
  expect(saves(fetchMock)).toEqual([{ dashboard: {} }]);
});

it('says so when every widget is hidden, and how to get them back while locked', async () => {
  layoutRoutes({ dashboard: { hidden: ['system', 'interfaces', 'resources', 'traffic', 'prefixes', 'firewall', 'pfblockerng'] } });
  await mount(everything);
  expect(screen.getByText(/Every widget is hidden/)).toHaveTextContent('Every widget is hidden. Edit the layout to show them again.');
  await unlock();
  expect(screen.getByText(/Every widget is hidden/)).toHaveTextContent(/^Every widget is hidden\.$/);
});

it('reads the layout before any widget shows, so a hidden widget never asks the box for anything', async () => {
  let answer: (response: Response) => void = () => undefined;
  const fetchMock = fetchRoutes({
    '/api/v1/session/preferences': () => new Promise<Response>((resolve) => { answer = resolve; }),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  render(<MemoryRouter><DashboardScreen api={new ApiClient('csrf')} session={session(everything)} system={noSystem} notifications={noNotifications} onSessionLost={vi.fn()} /></MemoryRouter>);
  expect(screen.getByLabelText('Loading the layout')).toBeInTheDocument();
  expect(screen.queryByRole('region')).not.toBeInTheDocument();
  await act(async () => { answer(jsonResponse(200, { dashboard: { hidden: ['interfaces'] } })); await Promise.resolve(); });
  await waitFor(() => expect(titles()).toEqual(['System', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']));
  expect(fetchMock.mock.calls.map(([url]) => url)).not.toContain('/api/v1/status/links');
});

it('moves a widget by its grip with the keyboard, and saves the new order', async () => {
  // jsdom lays nothing out, and a keyboard move goes by where the widgets are: put them in a row.
  const rect = vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const index = [...document.querySelectorAll('.widget')].indexOf(this.closest('.widget') ?? this);
    return DOMRect.fromRect(index < 0 ? {} : { x: index * 400, y: 0, width: 380, height: 200 });
  });
  const fetchMock = layoutRoutes({});
  await mount(everything);
  await unlock();
  const grip = screen.getByRole('button', { name: 'Move Resources' });
  grip.focus();
  await userEvent.keyboard('{Enter}');
  await userEvent.keyboard('{ArrowRight}');
  await userEvent.keyboard('{Enter}');
  await waitFor(() => expect(titles()).toEqual(['System', 'Interfaces', 'Network activity', 'Resources', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']));
  await waitFor(() => expect(saves(fetchMock)).toEqual([{ dashboard: { order: ['system', 'interfaces', 'traffic', 'resources', 'prefixes', 'firewall', 'pfblockerng', 'activity'], hidden: [], columns: { 1: [['system', 'interfaces', 'traffic', 'resources', 'prefixes', 'firewall', 'pfblockerng', 'activity']] } } }]));
  expect(screen.getByRole('status', { hidden: true })).toHaveTextContent('Dropped Resources at position 4 of 7.');
  rect.mockRestore();
});

it('keeps a hidden widget in its place in the arrangement when another moves', async () => {
  const rect = vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const index = [...document.querySelectorAll('.widget')].indexOf(this.closest('.widget') ?? this);
    return DOMRect.fromRect(index < 0 ? {} : { x: index * 400, y: 0, width: 380, height: 200 });
  });
  const fetchMock = layoutRoutes({ dashboard: { hidden: ['interfaces'], columns: { 1: [['system', 'interfaces', 'resources', 'traffic', 'prefixes']] } } });
  await mount(everything);
  await unlock();
  screen.getByRole('button', { name: 'Move Resources' }).focus();
  await userEvent.keyboard('{Enter}');
  await userEvent.keyboard('{ArrowRight}');
  await userEvent.keyboard('{Enter}');
  await waitFor(() => expect(titles().slice(0, 4)).toEqual(['System', 'Network activity', 'Resources', 'IPv6 prefixes']));
  await waitFor(() => expect((saves(fetchMock).at(-1) as { dashboard?: { columns?: unknown } } | undefined)?.dashboard?.columns).toEqual({ 1: [['system', 'interfaces', 'traffic', 'resources', 'prefixes', 'firewall', 'pfblockerng', 'activity']] }));
  rect.mockRestore();
});

it('keeps a hidden widget in its place in the first arrangement made at a column count', async () => {
  const rect = vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const index = [...document.querySelectorAll('.widget')].indexOf(this.closest('.widget') ?? this);
    return DOMRect.fromRect(index < 0 ? {} : { x: index * 400, y: 0, width: 380, height: 200 });
  });
  const fetchMock = layoutRoutes({ dashboard: { hidden: ['interfaces'] } });
  await mount(everything);
  await unlock();
  screen.getByRole('button', { name: 'Move Resources' }).focus();
  await userEvent.keyboard('{Enter}');
  await userEvent.keyboard('{ArrowRight}');
  await userEvent.keyboard('{Enter}');
  await waitFor(() => expect((saves(fetchMock).at(-1) as { dashboard?: { columns?: unknown } } | undefined)?.dashboard?.columns).toEqual({ 1: [['system', 'interfaces', 'traffic', 'resources', 'prefixes', 'firewall', 'pfblockerng', 'activity']] }));
  rect.mockRestore();
});

it('sends saves one at a time, each on what the box holds by then, and skips one that a newer has overtaken', async () => {
  const held: Array<(response: Response) => void> = [];
  let stored: object = { dashboard: {} };
  const fetchMock = fetchRoutes({
    '/api/v1/session/preferences': () => jsonResponse(200, stored),
    'PUT /api/v1/session/preferences': () => new Promise<Response>((resolve) => { held.push(resolve); }),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  await mount(everything);
  await unlock();
  for (const name of ['Hide Resources', 'Hide Interfaces', 'Hide IPv6 prefixes']) await userEvent.click(screen.getByRole('button', { name }));
  // The first save is out; the second and third wait, and only the last of them is worth sending.
  await waitFor(() => expect(saves(fetchMock)).toHaveLength(1));
  // Another tab writes a key meanwhile.
  stored = { other: 'kept', dashboard: { hidden: ['resources'] } };
  await act(async () => { held[0](jsonResponse(200, {})); await Promise.resolve(); });
  await waitFor(() => expect(saves(fetchMock)).toHaveLength(2));
  expect(saves(fetchMock)[1]).toEqual({ other: 'kept', dashboard: { order: ['system', 'interfaces', 'resources', 'traffic', 'prefixes', 'firewall', 'pfblockerng', 'activity'], hidden: ['interfaces', 'resources', 'prefixes'] } });
  act(() => { held[1](jsonResponse(200, {})); });
  await answered();
  expect(saves(fetchMock)).toHaveLength(2);
});

it('moves focus to the edit button when the button that was pressed goes away', async () => {
  layoutRoutes({});
  await mount(everything);
  await unlock();
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  expect(screen.getByRole('button', { name: 'Done' })).toHaveFocus();
  await userEvent.click(screen.getByRole('button', { name: 'Show Interfaces' }));
  expect(screen.getByRole('button', { name: 'Done' })).toHaveFocus();
});

it('tries again when the layout could not be read, and unlocks once it can', async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
  let up = false;
  fetchRoutes({
    '/api/v1/session/preferences': () => (up ? jsonResponse(200, { dashboard: { hidden: ['interfaces'] } }) : jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Preferences are temporarily unavailable.', details: [] } })),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  await mount(everything);
  expect(screen.getByRole('button', { name: 'Edit layout' })).toBeDisabled();
  up = true;
  act(() => { vi.advanceTimersByTime(10_000); });
  await waitFor(() => expect(screen.getByRole('button', { name: 'Edit layout' })).toBeEnabled());
  expect(titles()).toEqual(['System', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']);
  expect(screen.queryByText(/The layout cannot be changed now/)).not.toBeInTheDocument();
});

it('keeps the layout locked when the preferences cannot be read: a save would replace what it has not seen', async () => {
  const fetchMock = layoutRoutes(jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Preferences are temporarily unavailable.', details: [] } }));
  await mount(everything);
  expect(await screen.findByText(/The layout cannot be changed now: Preferences are temporarily unavailable\./)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Edit layout' })).toBeDisabled();
  expect(titles()).toEqual(['System', 'Interfaces', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']);
  expect(saves(fetchMock)).toEqual([]);
});

it('says when a change was not saved', async () => {
  layoutRoutes({}, () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Preferences are temporarily unavailable.', details: [] } }));
  await mount(everything);
  await unlock();
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  expect(await screen.findByText('Your dashboard changes were not saved')).toBeInTheDocument();
});

it('saves nothing when the answer to the read before it breaks off: the save would erase the rest', async () => {
  let broken = false;
  const fetchMock = fetchRoutes({
    '/api/v1/session/preferences': () => (broken ? new Response('{"language":', { status: 200 }) : jsonResponse(200, { language: 'pt' })),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
  });
  await mount(everything);
  await unlock();
  broken = true;
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  expect(await screen.findByText('Your dashboard changes were not saved')).toBeInTheDocument();
  expect(saves(fetchMock)).toEqual([]);
});

it('shows the system description it is handed, or why it has none', async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-11-21T12:00:00Z') });
  fetchRoutes({});
  const info = { version: '0.5.0-a.4', hostname: 'edge', kernel: '6.17', architecture: 'x86_64', time: '2026-11-21T12:00:00Z', bootedAt: null, memoryBytes: 0, guest: '', iommu: false,
    cpu: { model: 'Test CPU', cores: 2, threads: 2, microcode: '', level: '', features: { cryptography: [], security: [], virtualization: [] }, vulnerabilities: [] },
    hardware: { vendor: '', product: '', serial: '', boardVendor: '', board: '', biosVendor: '', biosVersion: '', biosDate: '' } };
  const base = { error: '', loading: false, reload: vi.fn(), refresh: vi.fn() };
  const screenWith = (system: Parameters<typeof DashboardScreen>[0]['system']) => <MemoryRouter><DashboardScreen api={new ApiClient('csrf')} session={session(['status.read'])} system={system} notifications={noNotifications} onSessionLost={vi.fn()} /></MemoryRouter>;
  const view = render(screenWith({ ...base, data: { info, loadedAt: Date.now() } }));
  const system = await screen.findByRole('region', { name: 'System' });
  expect(within(system).getByRole('rowheader', { name: 'Version' }).nextElementSibling).toHaveTextContent('0.5.0-a.4');
  // What the box is made of is on a page of its own.
  expect(screen.getByRole('link', { name: 'System: Details' })).toHaveAttribute('href', '/system/details');
  expect(within(system).queryByRole('rowheader', { name: 'Kernel' })).not.toBeInTheDocument();

  view.rerender(screenWith({ ...base, error: 'The system description is unavailable.' }));
  expect(within(screen.getByRole('region', { name: 'System' })).getByRole('alert')).toHaveTextContent('The system description is unavailable.');
});

type Notice = NotificationList['items'][number];
const notice = (id: number, severity: Notice['severity'], more: Partial<Notice> = {}): Notice => ({ id, source: 'disk', key: `disk/${id}`, severity, subject: plain(`Notice ${id}`), raised: '2026-11-23T10:00:00Z', updated: `2026-11-23T10:0${id}:00Z`, ...more });
const active = (...items: Notice[]) => ({ data: { items }, error: '', loading: false, reload: vi.fn(), refresh: vi.fn() });
const rows = () => within(screen.getByRole('region', { name: 'Needs attention' })).getAllByRole('listitem').map((row) => /Notice \d/.exec(row.textContent)?.[0]);

it('opens with what needs attention: subject, detail and link, above the widgets', async () => {
  layoutRoutes({});
  await mount([...everything, 'notifications.read'], active(notice(1, 'warning', { detail: plain('The disk is almost full.'), lines: [plain('/var: 95%')], link: '/system/details' })));
  expect(titles()[0]).toBe('Needs attention');
  const block = within(screen.getByRole('region', { name: 'Needs attention' }));
  expect(block.getByRole('listitem')).toHaveTextContent('warningNotice 1 →The disk is almost full. /var: 95%');
  expect(block.getByText(/almost full/).textContent).toBe('The disk is almost full.\n/var: 95%');
  expect(block.getByText(/almost full/)).toHaveClass('notification-detail'); // which keeps the lines apart
  expect(block.getByRole('link', { name: 'Notice 1' })).toHaveAttribute('href', '/system/details');
  expect(block.queryByRole('link', { name: /Show all/ })).not.toBeInTheDocument();
});

it.each([['none', undefined], ['one out of the application', '//evil.example/path']])('has no link where a notification has %s', async (_, link) => {
  layoutRoutes({});
  await mount(['notifications.read'], active(notice(1, 'info', { link })));
  expect(rows()).toEqual(['Notice 1']);
  expect(within(screen.getByRole('region', { name: 'Needs attention' })).queryByRole('link')).not.toBeInTheDocument();
});

it('shows five of them, the most severe first and the newest first among equals, and leads to the rest', async () => {
  layoutRoutes({});
  const five = [notice(5, 'info'), notice(4, 'warning'), notice(3, 'critical'), notice(2, 'warning'), notice(1, 'info')];
  await mount(['notifications.read'], active(...five));
  expect(rows()).toEqual(['Notice 3', 'Notice 4', 'Notice 2', 'Notice 5', 'Notice 1']);
  expect(screen.queryByRole('link', { name: /Show all/ })).not.toBeInTheDocument();
  cleanup();

  await mount(['notifications.read'], active(notice(6, 'critical'), ...five));
  expect(rows()).toEqual(['Notice 6', 'Notice 3', 'Notice 4', 'Notice 2', 'Notice 5']);
  expect(screen.getByRole('link', { name: 'Show all (1 more)' })).toHaveAttribute('href', '/system/notifications');
  cleanup();

  await mount(['notifications.read'], active(notice(7, 'info'), notice(6, 'critical'), ...five));
  expect(screen.getByRole('link', { name: 'Show all (2 more)' })).toBeInTheDocument();
});

it.each([
  ['there is no notification', ['notifications.read'], active()],
  ['the account may not read them', ['status.read'], { ...active(), data: undefined }],
])('has no such block when %s', async (_, capabilities, notifications) => {
  layoutRoutes({});
  await mount(capabilities, notifications);
  expect(screen.queryByRole('region', { name: 'Needs attention' })).not.toBeInTheDocument();
  expect(screen.queryByText('No active notifications.')).not.toBeInTheDocument();
});

it('says that the notifications could not be read: no block would look like no notification', async () => {
  layoutRoutes({});
  await mount(['notifications.read'], { ...active(), data: undefined, error: 'Notifications are temporarily unavailable.' });
  expect(screen.getByRole('alert')).toHaveTextContent('The notifications could not be readNotifications are temporarily unavailable.');
  cleanup();

  // Those read before stay beside the notice.
  await mount(['notifications.read'], { ...active(notice(1, 'info')), error: 'Notifications are temporarily unavailable.' });
  expect(screen.getByRole('alert')).toHaveTextContent('The notifications could not be read');
  expect(rows()).toEqual(['Notice 1']);
});

it.each([['shown', []], ['hidden', ['notifications']]])('is there, once, for an arrangement that holds the old widget %s, and cannot be moved or hidden', async (_, hidden) => {
  const fetchMock = layoutRoutes({ dashboard: { order: ['notifications', 'system'], hidden, columns: { 1: [['notifications', 'system']] } } });
  await mount([...everything, 'notifications.read'], active(notice(1, 'critical')));
  await unlock();
  expect(titles()).toEqual(['Needs attention', 'System', 'Interfaces', 'Resources', 'Network activity', 'IPv6 prefixes', 'Firewall', 'pfBlockerNG']);
  expect(screen.queryByRole('button', { name: /attention|Notifications/ })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Hide Interfaces' }));
  expect(saves(fetchMock)).toHaveLength(1);
  expect(JSON.stringify(saves(fetchMock))).not.toContain('notifications');
});
