// SPDX-License-Identifier: AGPL-3.0-or-later
import { MantineProvider } from '@mantine/core';
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { ApiError } from '../api';
import { emptyFlow, emptyState, emptyTopology } from '../test/fleet';
import { api, type Device, type NetworkState, type TargetConfig, type VLANFlow } from './api';
import { FleetWorkspace } from './FleetWorkspace';
import { emptyText, numberNote, unreadParts, vlanReadingText } from './reading';
import { useFleetData } from './useFleetData';

const router: Device = { id: 'router', name: 'Router', driver: 'openwrt', target_id: 't', role: 'switch', macs: [], firmware: {}, uptime_sec: 1, online: true, last_seen: '2026-01-01T00:00:00Z', capabilities: [], system_stats: {}, sensors: [] };
const state: NetworkState = { ...emptyState, devices: [router] };
const flow: VLANFlow = { ...emptyFlow, vlans: [{ id: 10, name: 'net10', devices: ['router'], reached: ['router'], gateways: [], access_ports: [], ssids: [], hops: [], clients: 0 }] };
const topology = { ...emptyTopology, nodes: [{ id: 'router', label: 'Router', kind: 'device', online: true }] } as typeof emptyTopology;
const attic: TargetConfig = { id: 't', name: 'Attic', driver: 'openwrt', endpoint: 'x', enabled: true, poll_interval: 60e9, version: '1' };

const calls = { state: 'getState', topology: 'getTopology', flow: 'getVLANFlow', targets: 'listTargets' } as const;
type Name = keyof typeof calls;
const all = Object.keys(calls) as Name[];
const values = { state, topology, flow, targets: [attic] };
const answer = (failing: Name[]) => {
  for (const name of all) {
    const call = vi.spyOn(api, calls[name]) as unknown as { mockImplementation(f: () => Promise<unknown>): void };
    call.mockImplementation(async () => { if (failing.includes(name)) throw new Error(`no ${name}`); return values[name]; });
  }
};
const mount = (path: string, props: Partial<Parameters<typeof FleetWorkspace>[0]> = {}) => {
  cleanup();
  vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response('{"items":[]}', { status: 200 })));
  render(<MantineProvider><MemoryRouter initialEntries={[path]}><main><FleetWorkspace csrfToken="" canReadTargets canWrite onSessionLost={() => {}} overview {...props} /></main></MemoryRouter></MantineProvider>);
};
const open = async (path: string, failing: Name[], props = {}) => {
  answer(failing);
  mount(path, props);
  await waitFor(() => expect(screen.queryByLabelText('Loading the network')).not.toBeInTheDocument());
  await screen.findByRole('heading', { level: 2 });
};
const refresh = async (failing: Name[]) => {
  answer(failing);
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Poll all' })); });
};
const said = () => screen.queryAllByText(/could not be read( again\.|\.?$)/).map((e) => e.textContent);
const words = { state: 'The devices could not be read.', topology: 'The topology could not be read.', flow: 'The VLAN flow could not be read.', targets: 'The device connections could not be read.' };
const again = (name: Name) => screen.queryByRole('status', { name: new RegExp(`^${words[name].slice(0, -1)} again\\. What shows is from .*20\\d\\d.*\\.$`) });

// Which parts each page shows, in the order in which it says them.
const pages: [path: string, uses: Name[]][] = [
  ['/', ['topology', 'flow', 'state']],
  ['/network/topology', ['topology', 'state', 'flow']],
  ['/network/vlans', ['flow', 'state']],
  ['/network/vlans/flow', ['flow', 'state', 'topology']],
  ['/network/devices', ['state', 'flow', 'targets']],
  ['/network/clients', ['state', 'flow']],
];

describe('a page of which one read failed', () => {
  it('says on the VLANs page beside the numbers of the ports that they are old', async () => {
    await open('/network/vlans', []);
    await refresh(['state']);
    const table = screen.getByRole('columnheader', { name: 'Gateway & subnets' });
    expect(again('state')!.compareDocumentPosition(table)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  });

  it.each(pages)('says so once on %s, where the data shows, and nothing for the reads it does not use', async (path, uses) => {
    for (const name of all) {
      await open(path, [name]);
      const notices = uses.includes(name) ? [words[name]] : [];
      expect(said()).toEqual(notices);
      expect(screen.queryAllByText(`no ${name}`)).toHaveLength(notices.length);
      expect(screen.queryAllByRole('button', { name: 'Try again' })).toHaveLength(notices.length);
      expect(screen.queryByText('The network could not be read')).not.toBeInTheDocument();
    }
  });

  it.each(pages)('calls nothing on %s clean, or empty, that depends on it', async (path, uses) => {
    const good = {
      flow: /✓|^(Clean|All VLANs clean|All clear|Healthy|None)$/,
      state: /✓|^(Clean|All VLANs clean|All clear|All online|Healthy|None)$|^No .*(detected|observed|polled|discovered|reported)|^0 (devices|links)$/,
    };
    for (const name of ['flow', 'state'] as const) {
      if (!uses.includes(name)) continue;
      await open(path, [name]);
      expect(screen.queryAllByText(good[name]).map((e) => e.textContent)).toEqual([]);
    }
  });

  it.each(pages)('keeps on %s what was read before, and says since when', async (path, uses) => {
    for (const name of uses) {
      await open(path, []);
      expect(said()).toEqual([]);
      const shown = screen.getAllByRole('heading').map((e) => e.textContent);
      await refresh([name]);
      expect(again(name)).toHaveTextContent(`no ${name}`);
      expect(said()).toHaveLength(1);
      expect(screen.getAllByRole('heading').map((e) => e.textContent)).toEqual(shown);
      if (name === 'state') expect(screen.queryByText('All online')).not.toBeInTheDocument();
      if (name === 'state' || name === 'flow') expect(screen.queryByText(/✓|^(All VLANs clean|All clear|Healthy)$/)).not.toBeInTheDocument();
      await refresh([]);
      expect(said()).toEqual([]);
    }
  });

  it('reads again on request', async () => {
    await open('/network/clients', ['state']);
    answer([]);
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('textbox', { name: 'Search clients' })).toBeInTheDocument();
    expect(said()).toEqual([]);
  });

  it.each(['on request', 'by the next poll'])('keeps the focus: on the button when the read fails again, else, read %s, on the heading of the page', async (how) => {
    answer(['topology']);
    mount('/');
    const again = await screen.findByRole('button', { name: 'Try again' });
    act(() => again.focus());
    await act(async () => { fireEvent.click(again); again.blur(); }); // jsdom leaves the focus on a disabled button
    await waitFor(() => expect(again).toBeEnabled());
    expect(again).toHaveFocus();
    answer([]);
    await act(async () => { if (how === 'on request') fireEvent.click(again); else document.dispatchEvent(new Event('visibilitychange')); });
    await waitFor(() => expect(again).not.toBeInTheDocument());
    expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
  });

  it('shows no number on the Overview for what was not read', async () => {
    const value = (title: string) => within(screen.getByText(title).closest('button')!);
    await open('/', ['topology']);
    expect(value('Topology links').getByText('—')).toBeInTheDocument();
    expect(value('Topology links').getByText('Could not be read')).toBeInTheDocument();
    expect(value('Devices online').getByText('1 / 1')).toBeInTheDocument();
    expect(value('VLAN health').getByText('Clean')).toBeInTheDocument();
    await open('/', ['state']);
    expect(screen.queryByText('No VLAN flow report yet')).not.toBeInTheDocument(); // it was read
    for (const title of ['Devices online', 'Active clients']) expect(value(title).getByText('—')).toBeInTheDocument();
    await open('/', ['flow']);
    expect(value('VLAN health').getByText('Not fully checked')).toBeInTheDocument();
    expect(screen.queryByText('No VLAN flow report yet')).not.toBeInTheDocument();
    expect(value('Active clients').getByText('0')).toBeInTheDocument();
  });

  it('says on the page of a device that its far ends or VLANs could not be read', async () => {
    vi.spyOn(api, 'getDevice').mockResolvedValue({ device: router, links: [], lag_groups: [], segments: [], zones: [], gateways: [], routes: [], vpns: [], radios: [], wireless_uplinks: [], clients: [] } as never);
    for (const name of ['topology', 'flow', 'state'] as const) {
      await open('/network/devices/router', [name]);
      await waitFor(() => expect(said()).toEqual([words[name]]));
    }
  });
});

describe('a page with nothing to show', () => {
  // The number of VLAN issues still stands above it.
  it('says that the VLAN flow of before is old', async () => {
    vi.spyOn(api, 'getDevice').mockRejectedValue(new Error('no device'));
    for (const [path, never, notices] of [['/network/clients', ['state'], [words.state]], ['/network/devices/gone', [], []]] as [string, Name[], string[]][]) {
      await open(path, never);
      expect(said()).toEqual(notices);
      await refresh([...never, 'flow']);
      expect(again('flow')).toBeInTheDocument();
      expect(said()).toHaveLength(notices.length + 1);
    }
  });
});

describe('the page of a device that could not be read', () => {
  const detail = { device: router, links: [], lag_groups: [], segments: [], zones: [], gateways: [], routes: [], vpns: [], radios: [], wireless_uplinks: [], clients: [] } as never;

  it('says why, reads it again on request, and says since when what shows is', async () => {
    const read = vi.spyOn(api, 'getDevice').mockRejectedValue(new Error('no device'));
    await open('/network/devices/router', []);
    const first = await screen.findByRole('alert', { name: 'Could not load device' });
    expect(first).toHaveTextContent('no device');
    read.mockResolvedValue(detail);
    fireEvent.click(within(first).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('heading', { level: 2, name: 'Router' })).toBeInTheDocument();
    expect(screen.queryByText('no device')).not.toBeInTheDocument();

    read.mockRejectedValue(new Error('no device'));
    await refresh([]);
    const later = await screen.findByRole('status', { name: /^This device could not be read again\. What shows is from .*20\d\d.*\.$/ });
    expect(later).toHaveTextContent('no device');
    expect(screen.getByRole('heading', { level: 2, name: 'Router' })).toBeInTheDocument();
    read.mockResolvedValue(detail);
    fireEvent.click(within(later).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(said()).toEqual([]));
  });

  const own = () => screen.queryByText(/^This device could not be read again/)?.textContent;

  it('gives the time of its last reading, also when the rest of the network is newer', async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-01-01T06:00:00Z') });
    onTestFinished(() => { vi.useRealTimers(); });
    const read = vi.spyOn(api, 'getDevice').mockResolvedValue(detail);
    await open('/network/devices/router', []);
    await screen.findByRole('heading', { level: 2, name: 'Router' });
    const at = async (day: number, device: 'read' | 'not read', failing: Name[] = []) => {
      vi.setSystemTime(new Date(`2026-01-0${day}T06:00:00Z`));
      if (device === 'read') read.mockResolvedValue(detail); else read.mockRejectedValue(new TypeError('Failed to fetch'));
      await refresh(failing);
    };
    await at(2, 'read');
    await at(3, 'not read');
    await waitFor(() => expect(own()).toContain('2026-01-02'));
    expect(screen.queryByText('Failed to fetch')).not.toBeInTheDocument();
    await at(4, 'not read', all);
    expect(own()).toContain('2026-01-02');
    expect(screen.getByText(/^The network could not be read again/).textContent).toContain('2026-01-03');
    await at(5, 'read');
    await waitFor(() => expect(own()).toBeUndefined());
    await at(6, 'not read', all);
    expect(said()).toHaveLength(1);
    expect(own()).toBeUndefined();
  });

  it('says that it is old, also when nothing else was ever read', async () => {
    const network: Name[] = ['state', 'topology', 'flow'];
    const read = vi.spyOn(api, 'getDevice').mockResolvedValue(detail);
    await open('/network/devices/router', network);
    await screen.findByRole('heading', { level: 2, name: 'Router' });
    read.mockRejectedValue(new Error('no device'));
    await refresh(network);
    await waitFor(() => expect(own()).toBeDefined());
    expect(screen.getByText('The network could not be read')).toBeInTheDocument();
  });

  it('shows nothing of the one that was open before', async () => {
    const other = { ...router, id: 'other', name: 'Other' };
    vi.spyOn(api, 'getDevice').mockImplementation(async (id) => { if (id === 'other') throw new Error('no device'); return detail; });
    answer([]);
    vi.mocked(api.getState).mockResolvedValue({ ...state, devices: [router, other] });
    mount('/network/devices/router');
    await screen.findByRole('heading', { level: 2, name: 'Router' });
    fireEvent.click(screen.getByRole('combobox', { name: 'Switch device' }));
    fireEvent.click(await screen.findByText(/^Other \(/));
    expect(await screen.findByRole('alert', { name: 'Could not load device' })).toBeInTheDocument();
    expect(own()).toBeUndefined();
    expect(screen.queryByRole('heading', { name: 'Router' })).not.toBeInTheDocument();
  });
});

describe('the pages when every read failed', () => {
  it.each(pages)('say it once at the top of %s, with the reason and another try', async (path) => {
    for (const canReadTargets of [true, false]) {
      await open(path, all, { canReadTargets });
      expect(said()).toEqual(['The network could not be read']);
      const notice = screen.getByRole('alert', { name: 'The network could not be read' });
      expect(notice).toHaveTextContent('no state');
      answer([]);
      fireEvent.click(within(notice).getByRole('button', { name: 'Try again' }));
      await waitFor(() => expect(said()).toEqual([]));
    }
  });

  it('hands the focus on after the page was changed under the notice', async () => {
    await open('/', []);
    await refresh(all);
    const again = screen.getByRole('button', { name: 'Try again' });
    fireEvent.click(screen.getByRole('link', { name: 'Open topology' }));
    await screen.findByRole('heading', { level: 2, name: 'Topology' });
    act(() => again.focus());
    answer([]);
    await act(async () => { fireEvent.click(again); });
    await waitFor(() => expect(again).not.toBeInTheDocument());
    expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
  });

  it('keep what was read before', async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-01-01T12:00:00Z') });
    onTestFinished(() => { vi.useRealTimers(); });
    await open('/network/vlans', []);
    vi.setSystemTime('2026-01-02T12:00:00Z');
    await refresh(['state']);
    expect(again('state')).toHaveAccessibleName(expect.stringContaining('2026-01-01'));
    vi.setSystemTime('2026-01-03T12:00:00Z');
    await refresh(all);
    // Of what shows, the devices are the oldest.
    expect(said()).toEqual([expect.stringMatching(/^The network could not be read again\. What shows is from 2026-01-01 .+\.$/)]);
    expect(screen.getAllByText('net10').length).toBeGreaterThan(0);
  });

  it('leave no line of the findings empty for a network without devices', async () => {
    answer([]);
    vi.mocked(api.getState).mockResolvedValue({ ...state, devices: [] });
    mount('/network/vlans/flow');
    await screen.findByText(/^No VLAN leaks/);
    await refresh(['state']);
    expect(again('state')).toBeInTheDocument();
    expect(screen.getByText(/^No VLAN leaks/)).toBeInTheDocument();
  });

  it('do not claim to show something for a list of the devices that was read before', async () => {
    await open('/network/topology', ['state', 'topology', 'flow']);
    await refresh(all);
    expect(said()).toEqual(['The network could not be read']);
  });

  it('say it once on the page of a device too', async () => {
    vi.spyOn(api, 'getDevice').mockRejectedValue(new Error('no device'));
    await open('/network/devices/router', all);
    expect(await screen.findByRole('link', { name: /Back/ })).toBeInTheDocument();
    expect(screen.queryByText('no device')).not.toBeInTheDocument();
    expect(said()).toEqual(['The network could not be read']);
  });
});

describe('the list of the device connections', () => {
  const add = () => screen.queryByRole('button', { name: 'Add device' });
  it('waits for nothing else, and shows without the state', async () => {
    answer([]);
    vi.mocked(api.getState).mockReturnValue(new Promise(() => {}));
    mount('/devices', { overview: false });
    expect(await screen.findByText('Attic')).toBeInTheDocument();
    expect(add()).toBeInTheDocument();
    expect(screen.getByLabelText('Loading the network')).toBeInTheDocument();
    await open('/devices', ['state', 'topology', 'flow'], { overview: false });
    expect(screen.getByText('Attic')).toBeInTheDocument();
    expect(add()).toBeInTheDocument();
    expect(said()).toEqual(['The network could not be read']);
  });

  it('says that it failed, and shows again, while the state is still being read', async () => {
    answer(['targets']);
    vi.mocked(api.getState).mockReturnValue(new Promise(() => {}));
    mount('/devices', { overview: false });
    await waitFor(() => expect(said()).toEqual([words.targets]));
    expect(screen.getByLabelText('Loading the network')).toBeInTheDocument();
    answer([]);
    vi.mocked(api.getState).mockReturnValue(new Promise(() => {}));
    act(() => screen.getByRole('button', { name: 'Try again' }).focus());
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Attic')).toBeInTheDocument();
    expect(said()).toEqual([]);
    expect(screen.getByRole('heading', { name: 'Device connections' })).toHaveFocus();
  });

  it('keeps nobody waiting for the rest', async () => {
    answer([]);
    vi.mocked(api.listTargets).mockReturnValue(new Promise(() => {}));
    mount('/');
    expect(await screen.findByRole('heading', { level: 2 })).toBeInTheDocument();
  });

  it('is part of a refresh: whoever asked for one is told only once the list is read, too', async () => {
    answer([]);
    let listed = () => {};
    vi.mocked(api.listTargets).mockReturnValue(new Promise((resolve) => { listed = () => resolve([attic]); }));
    const { result } = renderHook(() => useFleetData());
    await waitFor(() => expect(result.current.refreshed).toBe(true));
    const ended = vi.fn();
    act(() => { void result.current.refresh().then(ended); });
    await waitFor(() => expect(result.current.refreshNonce).toBe(2));
    expect(ended).not.toHaveBeenCalled();
    await act(async () => { listed(); });
    expect(ended).toHaveBeenCalled();
  });

  it('says for itself that it could not be read again, also when all failed', async () => {
    await open('/devices', [], { overview: false });
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });
    answer(all);
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });
    await waitFor(() => expect(said()).toEqual([expect.stringMatching(/^The network .* again\./), expect.stringMatching(/^The device connections .* again\./)]));
    expect(screen.getByText('Attic')).toBeInTheDocument();
    await open('/network/devices', []);
    await refresh(all);
    expect(said()).toEqual([expect.stringMatching(/^The network .* again\./)]);
  });

  it.each(['listTargets', 'getTopology', 'getVLANFlow'] as const)('says nothing when %s is refused for the sign-in: the page goes away, or the next poll reads', async (call) => {
    answer([]);
    vi.mocked(api[call]).mockRejectedValue(new ApiError(401, 'UNAUTHORIZED', 'Sign in.'));
    const { result } = renderHook(() => useFleetData());
    await act(() => result.current.refresh());
    expect(api[call]).toHaveBeenCalledTimes(2);
    expect(result.current.failed).toEqual({});
    if (call !== 'listTargets') expect(result.current.refreshNonce).toBe(0);
  });

  it('is not asked for by whoever may not see it', async () => {
    await open('/network/devices', [], { canReadTargets: false });
    expect(api.listTargets).not.toHaveBeenCalled();
  });

  it('says for itself that it could not be read, and calls no list empty', async () => {
    await open('/devices', ['targets'], { overview: false });
    expect(said()).toEqual([words.targets]);
    expect(screen.queryByText(/No other devices yet/)).not.toBeInTheDocument();
    expect(add()).not.toBeInTheDocument();
    expect(screen.getByText('None')).toBeInTheDocument(); // the state tells which devices were read
    await open('/devices', all, { overview: false });
    expect(said()).toEqual(['The network could not be read']);
    expect(add()).not.toBeInTheDocument();
  });
});

describe('Device ping', () => {
  const ping = async () => {
    fireEvent.click(screen.getByRole('combobox', { name: 'Type' }));
    fireEvent.click(await screen.findByText('Device ping', { selector: '[role=option] span' }));
    return screen.getByRole('combobox', { name: 'Device' }).getAttribute('placeholder');
  };
  it('says that no device supports it only once they were read', async () => {
    answer([]);
    vi.mocked(api.getState).mockReturnValue(new Promise(() => {}));
    mount('/network/diagnostics');
    expect(await ping()).toBe('The devices are not read yet.');
    vi.mocked(api.getState).mockResolvedValue({ ...state, unread: [{ target_id: 'x', device_ids: [], failed: false }] });
    mount('/network/diagnostics');
    await waitFor(() => expect(screen.getByText(/^Still reading/)).toBeInTheDocument());
    expect(await ping()).toBe('The devices are not read yet.');
    await open('/network/diagnostics', []);
    await waitFor(() => expect(screen.queryByText(/^Still reading/)).not.toBeInTheDocument());
    await waitFor(async () => expect(await ping()).toBe('No devices support ping'));
  });

  it('says that they could not be read, with another try', async () => {
    await open('/network/diagnostics', ['state']);
    expect(said()).toEqual([]);
    expect(await ping()).toBe('Could not be read');
    expect(said()).toContain(words.state);
    answer([]);
    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Device' })).toHaveAttribute('placeholder', 'No devices support ping'));
  });

  // Above it stand the number of VLAN issues and what is said of the devices.
  it('says of what was read before since when it is, whatever the kind', async () => {
    for (const name of ['state', 'flow'] as const) {
      await open('/network/diagnostics', []);
      await refresh([name]);
      expect(again(name)).toBeInTheDocument();
      expect(said()).toHaveLength(1);
      await ping();
      expect(said()).toHaveLength(1);
      await refresh([]);
      expect(said()).toEqual([]);
    }
    await open('/network/diagnostics', ['flow']);
    expect(said()).toEqual([]);
  });
});

describe('a refresh', () => {
  // Each read is answered by hand: its answers in the order in which they were asked for.
  const byHand = () => {
    const asked: Record<Name, { answer(value: unknown): void; fail(): void }[]> = { state: [], topology: [], flow: [], targets: [] };
    for (const name of all) {
      const call = vi.spyOn(api, calls[name]) as unknown as { mockImplementation(f: () => Promise<unknown>): void };
      call.mockImplementation(() => new Promise((resolve, reject) => { asked[name].push({ answer: resolve, fail: () => reject(new Error(`no ${name}`)) }); }));
    }
    const settle = (n: number, how: Partial<Record<Name, unknown>> = {}) => act(async () => {
      // The topology and the flow are asked for once the state is answered.
      const at = { targets: n, state: n, topology: asked.topology.length, flow: asked.flow.length };
      for (const name of ['targets', 'state', 'topology', 'flow'] as const) {
        await vi.waitFor(() => expect(asked[name].length).toBeGreaterThan(at[name]));
        const read = asked[name][at[name]];
        if (how[name] === 'fail') read.fail(); else read.answer(how[name] ?? values[name]);
      }
    });
    return { asked, settle };
  };

  it('that a newer one overtook changes nothing, whether it was read or not', async () => {
    const { asked, settle } = byHand();
    const { result } = renderHook(() => useFleetData());
    act(() => { void result.current.refresh(); });
    await settle(1);
    expect(result.current.targets).toEqual([attic]);
    expect(result.current.failed).toEqual({});
    const shown = result.current;
    await settle(0, { targets: 'fail', state: { ...state, devices: [] }, topology: 'fail', flow: 'fail' });
    expect(asked.state).toHaveLength(2);
    expect(result.current.failed).toEqual({});
    expect(result.current.state).toBe(shown.state);
    expect(result.current.refreshNonce).toBe(shown.refreshNonce);
    act(() => { void result.current.refresh(); void result.current.refresh(); });
    await settle(3);
    await settle(2, { targets: [] });
    expect(result.current.targets).toEqual([attic]);
  });

  it('ends for whoever asked for it before the next one that is due', async () => {
    const { asked, settle } = byHand();
    const { result } = renderHook(() => useFleetData());
    await settle(0);
    const ended = vi.fn();
    act(() => { void result.current.refresh().then(ended); });
    act(() => { document.dispatchEvent(new Event('visibilitychange')); });
    expect(asked.state).toHaveLength(2);
    await settle(1);
    expect(ended).toHaveBeenCalled();
    expect(asked.state).toHaveLength(3);
  });

  it('of which a part failed still makes the page of a device read again', async () => {
    answer([]);
    const { result } = renderHook(() => useFleetData());
    await waitFor(() => expect(result.current.refreshed).toBe(true));
    const before = result.current.refreshNonce;
    answer(['flow']);
    await act(() => result.current.refresh());
    expect(result.current.failed).toEqual({ flow: { error: 'no flow', from: expect.any(String) } });
    expect(result.current.refreshNonce).toBe(before + 1);
  });

  it('that never reached the server says so in the language of the page', async () => {
    answer([]);
    vi.mocked(api.getTopology).mockRejectedValue(new TypeError('Failed to fetch'));
    const { result } = renderHook(() => useFleetData());
    await waitFor(() => expect(result.current.failed.topology).toBeDefined());
    expect(result.current.failed.topology?.error).not.toContain('Failed to fetch');
  });
});

describe('what a failed read means for a verdict', () => {
  const error = 'x';
  it('nothing, when it is the list of the devices: the state tells which of them were read', () => {
    expect(unreadParts({ targets: { error } })).toEqual([]);
    expect(unreadParts({ state: { error }, targets: { error } })).toHaveLength(1);
  });

  it('that a list is as empty as it was, when it was read before', () => {
    expect(emptyText(unreadParts({ state: { error } }), [router], 'None')).toBe('Could not be read');
    expect(emptyText(unreadParts({ state: { error, from: '2026-01-01T00:00:00Z' } }), [router], 'None')).toBe('None');
    expect(numberNote(unreadParts({ state: { error, from: '2026-01-01T00:00:00Z' } }), [router])).toBe('');
  });

  it('that a VLAN is not fully checked, and it counts as no device', () => {
    const parts = unreadParts({ flow: { error } });
    expect(vlanReadingText(10, parts)).toBe('Not fully checked');
    const device = { id: 'x', name: 'Attic', deviceIds: [], failed: true, gone: false };
    expect(vlanReadingText(10, [...parts, device])).toBe(vlanReadingText(10, [device]));
  });
});
