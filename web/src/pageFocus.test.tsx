import userEvent from '@testing-library/user-event';
import { useEffect, type ReactElement } from 'react';
import { BrowserRouter, MemoryRouter, useNavigate, type NavigateFunction } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { ApiClient } from './api';
import { configureNetplaneApi } from './netplane/api';
import { setRoutePrefix } from './netplane/routing';
import { Shell as NetplaneShell } from './netplane/Shell';
import { Shell } from './Shell';
import { fetchRoutes, jsonResponse, unsetSingleton } from './test/fetch';
import { apply, pointers, session } from './test/fixtures';
import { emptyFleet } from './test/fleet';
import { act, fireEvent, render, screen, waitFor } from './test/render';
import { fakePolls } from './test/timers';

let navigate: NavigateFunction;
function Navigator() {
  const go = useNavigate();
  useEffect(() => { navigate = go; }, [go]);
  return null;
}

const andaru = <Shell api={new ApiClient('csrf')} session={session(['configuration.read', 'status.read'])} connected onLogout={vi.fn()} onSessionLost={vi.fn()} onFactoryReset={vi.fn()} />;
const netplane = <NetplaneShell onSessionLost={vi.fn()} />;

const routes = {
  '/api/v1/applies': { pointers, unapplied: false, items: [apply({})] },
  '/api/v1/versions?': { state: 'saved', items: [] },
  ...emptyFleet,
  ...Object.fromEntries(Object.entries(emptyFleet).map(([path, answer]) => [path.replace('/api/v1', '/api/v1/fleet'), answer])),
};

let scrollTo: ReturnType<typeof vi.spyOn>;
beforeEach(() => { scrollTo = vi.spyOn(window, 'scrollTo').mockImplementation(() => {}); });
afterEach(() => {
  configureNetplaneApi(null);
  setRoutePrefix('');
});

const heading = (name: string) => screen.findByRole('heading', { level: 2, name });
async function mount(shell: ReactElement, answers = {}) {
  fetchRoutes({ ...routes, ...answers });
  render(<MemoryRouter initialEntries={['/network/clients']}><Navigator />{shell}</MemoryRouter>);
  await heading('Clients');
}

describe.each([['Andaru', andaru], ['Netplane', netplane]])('%s', (_, shell) => {
  it('leaves the focus alone when it opens', async () => {
    await mount(shell);
    expect(document.body).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('goes to the place that the address names when it opens there', async () => {
    fetchRoutes(routes);
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
    render(<MemoryRouter initialEntries={['/network/clients#place']}>{shell}</MemoryRouter>);
    const place = document.createElement('section');
    place.id = 'place';
    (await heading('Clients')).after(place);
    await waitFor(() => expect(place).toHaveFocus());
    expect(scrolled.mock.contexts).toEqual([place]);
  });

  it('goes to the top and the heading of a page chosen in the menu', async () => {
    await mount(shell);
    await userEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
  });

  it('leaves the place and the focus to the browser when going back', async () => {
    await mount(shell);
    await userEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    scrollTo.mockClear();
    act(() => { void navigate(-1); });
    expect(await heading('Clients')).not.toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('goes to a place within a page, not to the heading, on a new page and on the same', async () => {
    await mount(shell);
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
    const focused: EventTarget[] = [];
    const note = (event: FocusEvent) => { focused.push(event.target!); };
    document.addEventListener('focusin', note);
    act(() => { void navigate('/network/devices#place'); });
    // The page shows the place after its heading.
    const place = document.createElement('section');
    place.id = 'place';
    (await heading('Devices')).after(place);
    await waitFor(() => expect(place).toHaveFocus());
    document.removeEventListener('focusin', note);
    expect(focused).toEqual([place]);
    expect(scrolled.mock.contexts).toEqual([place]);

    screen.getByRole('link', { name: 'Devices' }).focus();
    scrollTo.mockClear();
    act(() => { void navigate('/network/devices#place'); });
    expect(place).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('keeps the focus where it is when only the address of the same page changes', async () => {
    await mount(shell);
    const link = screen.getByRole('link', { name: 'Devices' });
    act(() => { void navigate('/network/devices'); });
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    scrollTo.mockClear();
    link.focus();
    act(() => { void navigate('/network/devices?filter=x'); });
    act(() => { void navigate('/network/devices?filter=y', { replace: true }); });
    expect(link).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('has a link past the menu as the first to take the focus', async () => {
    await mount(shell);
    await userEvent.tab();
    expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    expect(screen.getByRole('main')).toHaveFocus();
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
    // Another window has the focus for a while.
    fireEvent.blur(screen.getByRole('main'));
    expect(screen.getByRole('main')).toHaveAttribute('tabindex');
    // Safari would give every click on a button in the page to it.
    await userEvent.tab();
    expect(screen.getByRole('main')).not.toHaveAttribute('tabindex');
  });

  it('goes on to the page a redirect leads to, also after the first page took the focus', async () => {
    await mount(shell);
    act(() => { void navigate('/network/devices'); });
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    scrollTo.mockClear();
    act(() => { void navigate('/network/clients', { replace: true }); });
    await waitFor(async () => expect(await heading('Clients')).toHaveFocus());
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
  });
});

describe('a page that is still loading', () => {
  // A device's name is its heading: it shows once the device is read.
  it.each([['Andaru', andaru, '/api/v1/fleet'], ['Netplane', netplane, '/api/v1']])('gets the focus on its heading once it shows, unless it went elsewhere: %s', async (_, shell, api) => {
    const device = { id: 'sw1', name: 'office-switch', driver: 'snmp', target_id: 'sw1', role: 'switch', macs: [], firmware: {}, uptime_sec: 1, online: true, last_seen: '2026-01-01T00:00:00Z', capabilities: [], system_stats: {}, sensors: [] };
    const detail = { device, links: [], lag_groups: [], segments: [], zones: [], gateways: [], routes: [], vpns: [], radios: [], wireless_uplinks: [], clients: [] };
    let answer = () => {};
    await mount(shell, { [`${api}/devices/sw1`]: () => new Promise<Response>((resolve) => { answer = () => resolve(jsonResponse(200, detail)); }) });
    act(() => { void navigate('/network/devices/sw1'); });
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
    expect(document.body).toHaveFocus();
    // The page notes its state in its address meanwhile.
    act(() => { void navigate('/network/devices/sw1?port=1', { replace: true }); });
    await act(async () => answer());
    expect(await heading('office-switch')).toHaveFocus();

    act(() => { void navigate('/network/clients'); });
    await heading('Clients');
    act(() => { void navigate('/network/devices/sw1'); });
    const elsewhere = screen.getByRole('link', { name: 'Devices' });
    elsewhere.focus();
    await act(async () => answer());
    await heading('office-switch');
    expect(elsewhere).toHaveFocus();

    act(() => { void navigate('/network/clients'); });
    await heading('Clients');
    act(() => { void navigate('/network/devices/sw1'); });
    act(() => { void navigate(-1); });
    expect(await heading('Clients')).not.toHaveFocus();
  });

  // Outside act, as in a browser, a page can show some time before the effects of the one before are cleaned up.
  it('has nothing to do with the page after it', async () => {
    await mount(andaru);
    act(() => { void navigate('/firewall/zones'); });
    await waitFor(async () => expect(await heading('Zones')).toHaveFocus());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', false);
    onTestFinished(() => { vi.unstubAllGlobals(); });
    scrollTo.mockClear();
    void navigate('/firewall/aliases');
    await waitFor(async () => expect(await heading('Aliases')).toHaveFocus());
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
    void navigate(-1);
    expect(await heading('Zones')).not.toHaveFocus();
  });

  // The page then shows another heading, in place of the one that had the focus.
  it('keeps the focus on the heading when a page that could not be read is read at last, unless it went elsewhere', async () => {
    const failed = () => jsonResponse(503, { error: { code: 'X', message: 'Not now.' } });
    let interfaces = failed;
    const { polled } = fakePolls();
    await mount(andaru, { '/api/v1/status/links': () => interfaces() });
    for (const elsewhere of [false, true]) {
      interfaces = failed;
      act(() => { void navigate('/network/interfaces'); });
      const before = await heading('Interfaces');
      await waitFor(() => expect(before).toHaveFocus());
      const link = screen.getByRole('link', { name: 'Devices' });
      if (elsewhere) link.focus();
      interfaces = () => jsonResponse(200, { items: [] });
      await polled(10_000, () => expect(before).not.toBeInTheDocument());
      expect(elsewhere ? link : await heading('Interfaces')).toHaveFocus();
      act(() => { void navigate('/network/clients'); });
      await heading('Clients');
    }
  });
});

describe('Reload', () => {
  const notNow = () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Not now.' } });
  // Opens the page, whose own read of failing answers as answer() says, and hands out what the tests press and count.
  async function open(path: string, failing: string, name = 'Reload', tab?: string) {
    const page = { answer: notNow as () => Response | Error | Promise<Response> };
    const fetch = fetchRoutes({ ...routes, '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [] } }, '/api/v1/users': { items: [] }, '/api/v1/roles': { items: [] }, '/api/v1/config/roles': { items: [] }, '/api/v1/config/system': { state: 'saved', version: '1', value: { history: { keepSavedVersions: 100 } } }, [failing]: () => page.answer() });
    window.history.pushState({}, '', '/network/clients');
    window.history.pushState({}, '', path);
    onTestFinished(() => { window.history.pushState({}, '', '/'); });
    const api = new ApiClient('csrf');
    const shell = (connected: boolean) => <BrowserRouter><Navigator /><Shell api={api} session={admin} connected={connected} onLogout={async () => {}} onSessionLost={nothing} onFactoryReset={nothing} /></BrowserRouter>;
    const { rerender } = render(shell(true));
    if (tab) await userEvent.click(await screen.findByRole('tab', { name: tab }));
    const reload = await screen.findByRole('button', { name });
    // The button is there before its effects have run; nobody presses it that fast.
    await act(async () => {});
    const reads = () => fetch.mock.calls.filter(([url]) => failing.endsWith(String(url))).length;
    // A browser takes the focus from a button that is disabled; jsdom does not.
    const press = async () => { const before = reads(); act(() => reload.focus()); fireEvent.click(reload); act(() => reload.blur()); await waitFor(() => expect(reads()).toBeGreaterThan(before)); };
    return { page, reload, press, connect: (connected: boolean) => rerender(shell(connected)) };
  }
  const admin = session(['configuration.read', 'status.read', 'users.read', 'users.manage', 'roles.read', 'configuration.write']);
  const nothing = () => {};
  const held = () => { let send: (response: Response) => void = () => {}; const answer = new Promise<Response>((resolve) => { send = resolve; }); return { answer, send }; };
  const pageHeading = () => screen.getByRole('heading', { level: 2 });

  it.each([
    ['/system/metrics', '/api/v1/config/metrics', unsetSingleton],
    ['/services/upnp', '/api/v1/config/upnp', unsetSingleton],
    ['/system/users', '/api/v1/config/oidc', unsetSingleton, 'Reload', 'SSO'],
    ['/system/upgrade', 'POST /api/v1/config/upgrade/preview', () => jsonResponse(200, { savedVersion: '1', questions: [] }), 'Try again'],
    ['/changes', '/api/v1/versions?limit=100', () => jsonResponse(200, { state: 'saved', items: [] })],
  ])('gets the focus again while %s cannot be read, and the heading gets it once it can', async (path, failing, read, name?, tab?) => {
    const { page, reload, press } = await open(path, failing, name, tab);
    await press();
    await waitFor(() => expect(reload).toHaveFocus());
    page.answer = read;
    await press();
    await waitFor(() => expect(reload).not.toBeInTheDocument());
    await waitFor(() => expect(pageHeading()).toHaveFocus());
  });

  it('leaves the focus where the person took it meanwhile', async () => {
    const { page, reload, press } = await open('/system/metrics', '/api/v1/config/metrics');
    const link = screen.getByRole('link', { name: 'Metrics' });
    for (const answer of [notNow, unsetSingleton]) {
      const { answer: pending, send } = held();
      page.answer = () => pending;
      await press();
      link.focus();
      await act(async () => { send(answer()); });
      await waitFor(() => (answer === notNow ? expect(reload).toBeEnabled() : expect(reload).not.toBeInTheDocument()));
      expect(link).toHaveFocus();
    }
  });

  it('stays until the answer when that brings the connection back', async () => {
    const { page, reload, press, connect } = await open('/system/metrics', '/api/v1/config/metrics');
    page.answer = () => new TypeError('connection refused');
    await press();
    await screen.findByText(/^Cannot reach the Andaru service/);
    connect(false);
    const { answer, send } = held();
    page.answer = () => answer;
    await press();
    connect(true);
    expect(reload).toBeInTheDocument();
    await act(async () => { send(unsetSingleton()); });
    await waitFor(() => expect(reload).not.toBeInTheDocument());
    expect(pageHeading()).toHaveFocus();
  });

  it('leaves the focus to the browser when the person goes back meanwhile', async () => {
    const { page, press } = await open('/system/metrics', '/api/v1/config/metrics');
    page.answer = () => held().answer;
    await press();
    act(() => { void navigate(-1); });
    expect(await heading('Clients')).not.toHaveFocus();
  });
});
