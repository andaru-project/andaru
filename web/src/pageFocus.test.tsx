import userEvent from '@testing-library/user-event';
import { useEffect, type ReactElement } from 'react';
import { MemoryRouter, useNavigate, type NavigateFunction } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from './api';
import { configureNetplaneApi } from './netplane/api';
import { setRoutePrefix } from './netplane/routing';
import { Shell as NetplaneShell } from './netplane/Shell';
import { Shell } from './Shell';
import { fetchRoutes, jsonResponse } from './test/fetch';
import { apply, pointers, session } from './test/fixtures';
import { emptyFleet } from './test/fleet';
import { act, render, screen, waitFor } from './test/render';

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

function mount(shell: ReactElement, at = '/network/clients') {
  render(<MemoryRouter initialEntries={[at]}><Navigator />{shell}</MemoryRouter>);
}
const heading = (name: string) => screen.findByRole('heading', { level: 2, name });

describe.each([['Andaru', andaru], ['Netplane', netplane]])('%s', (_, shell) => {
  it('leaves the focus alone when it opens', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    expect(document.body).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('goes to the top and the heading of a page chosen in the menu', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    await userEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
  });

  it('leaves the place and the focus to the browser when going back', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    await userEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(async () => expect(await heading('Devices')).toHaveFocus());
    scrollTo.mockClear();
    act(() => { void navigate(-1); });
    expect(await heading('Clients')).not.toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('goes to a place within a page, not to the heading, on a new page and on the same', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    // Something of the page that has an id: its heading's neighbour, which the test names.
    const mark = (name: string) => { screen.getByRole('heading', { level: 2, name }).parentElement!.id = 'place'; };
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
    act(() => { void navigate('/network/devices#place'); });
    await heading('Devices');
    act(() => mark('Devices'));
    // The place shows up later, with the next change to the page.
    act(() => { document.getElementById('main')!.append(document.createElement('i')); });
    await waitFor(() => expect(document.getElementById('place')).toHaveFocus());
    expect(scrolled.mock.contexts).toEqual([document.getElementById('place')]);

    screen.getByRole('link', { name: 'Devices' }).focus();
    scrollTo.mockClear();
    act(() => { void navigate('/network/devices#place'); });
    expect(document.getElementById('place')).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('keeps the focus where it is when only the address of the same page changes', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    const link = screen.getByRole('link', { name: 'Devices' });
    link.focus();
    act(() => { void navigate('/network/clients?filter=x'); });
    act(() => { void navigate('/network/clients?filter=y', { replace: true }); });
    expect(link).toHaveFocus();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('has a link past the menu as the first to take the focus', async () => {
    fetchRoutes(routes);
    mount(shell);
    await heading('Clients');
    await userEvent.tab();
    expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    expect(screen.getByRole('main')).toHaveFocus();
  });
});

describe('a page that is still loading', () => {
  // A device's name is its heading: it shows once the device is read.
  it.each([['Andaru', andaru, '/api/v1/fleet'], ['Netplane', netplane, '/api/v1']])('gets the focus on its heading once it shows, unless it went elsewhere: %s', async (_, shell, api) => {
    const device = { id: 'sw1', name: 'office-switch', driver: 'snmp', target_id: 'sw1', role: 'switch', macs: [], firmware: {}, uptime_sec: 1, online: true, last_seen: '2026-01-01T00:00:00Z', capabilities: [], system_stats: {}, sensors: [] };
    const detail = { device, links: [], lag_groups: [], segments: [], zones: [], gateways: [], routes: [], vpns: [], radios: [], wireless_uplinks: [], clients: [] };
    let answer = () => {};
    fetchRoutes({ ...routes, [`${api}/devices/sw1`]: () => new Promise<Response>((resolve) => { answer = () => resolve(jsonResponse(200, detail)); }) });
    mount(shell);
    await heading('Clients');
    act(() => { void navigate('/network/devices/sw1'); });
    expect(scrollTo).toHaveBeenCalledExactlyOnceWith(0, 0);
    expect(document.body).toHaveFocus();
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
  });
});
