import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { MemoryRouter } from 'react-router';
import { answered, fetchQueue, fetchRoutes, jsonResponse } from '../test/fetch';
import { fireEvent, render, screen, waitFor } from '../test/render';
import { OpenTrafficSimulation } from '../trafficPrefill';
import { ConnectionsScreen } from './ConnectionsScreen';

it('lists the tracked connections and asks the engine for those the filter matches', async () => {
  fetchQueue(
    jsonResponse(200, { matched: 1500, items: [
      { family: 'ipv4', protocol: 'tcp', state: 'ESTABLISHED', source: '192.168.1.100', sourcePort: 46592, destination: '192.0.2.7', destinationPort: 443, sentBytes: 2048, receivedBytes: 1048576 },
      { family: 'ipv6', protocol: 'ICMPv6', state: '', source: 'fd00::1', destination: '2001:db8::2', sentBytes: null, receivedBytes: null },
      { family: 'ipv6', protocol: 'udp', state: '', source: 'fd00::1', sourcePort: 5353, destination: '2001:db8::3', destinationPort: 53, sentBytes: 0, receivedBytes: 0 },
      // Odd counts, as an engine should never send, show as uncounted.
      { family: 'ipv4', protocol: 'gre', state: '', source: '192.168.1.2', destination: '192.0.2.9', sentBytes: 'many', receivedBytes: Number.NaN },
    ] }),
    jsonResponse(200, { matched: 0, items: [] }),
  );
  const fetchMock = globalThis.fetch;
  render(<ConnectionsScreen api={new ApiClient()} canReadConfig={false} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('192.168.1.100:46592')).toBeInTheDocument();
  expect(screen.getByText('192.0.2.7:443')).toBeInTheDocument();
  expect(screen.getByText('ESTABLISHED')).toBeInTheDocument();
  expect(screen.getByText('2.0 KiB')).toBeInTheDocument();
  expect(screen.getByText('1.0 MiB')).toBeInTheDocument();
  expect(screen.getByText('fd00::1')).toBeInTheDocument();
  expect(screen.getByText('[fd00::1]:5353')).toBeInTheDocument();
  // No state, and bytes uncounted while the kernel's accounting is off.
  expect(screen.getAllByText('—')).toHaveLength(7);
  expect(screen.getByText('Shown: 4 / 1,500')).toBeInTheDocument();
  expect(screen.getByText('TCP')).toBeInTheDocument();
  expect(screen.getByText('ICMPv6')).toBeInTheDocument();
  expect(screen.getByText('GRE')).toBeInTheDocument();
  expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/status/connections?filter=', expect.anything());

  await userEvent.type(screen.getByLabelText('Filter'), ':443 tcp');
  expect(await screen.findByText('No connection matches the filter.')).toBeInTheDocument();
  await waitFor(() => expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/status/connections?filter=%3A443+tcp', expect.anything()));
});

it('says when the kernel tracks no connections at all', async () => {
  fetchQueue(jsonResponse(200, { matched: 0, items: [] }));
  render(<ConnectionsScreen api={new ApiClient()} canReadConfig={false} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('No connections are tracked.')).toBeInTheDocument();
});

const one = { matched: 1, items: [{ family: 'ipv6', protocol: 'tcp', state: 'ESTABLISHED', source: 'fd00::1', sourcePort: 5353, destination: '2001:db8::3', destinationPort: 443, sentBytes: 1, receivedBytes: 1 }] };

it('asks about an address at a press, and only then', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/status/connections': one,
    '/api/v1/pfblockerng/status': { enabled: true, lists: [{ id: 'ipl_1' }] },
    '/api/v1/pfblockerng/addresses/fd00%3A%3A1': { enabled: true, known: true, country: 'BE', asn: '', asName: '', groups: [] },
    '/api/v1/pfblockerng/addresses/2001%3Adb8%3A%3A3': { enabled: true, known: true, country: 'NL', asn: '', asName: '', groups: [] },
  });
  render(<MemoryRouter><ConnectionsScreen api={new ApiClient()} canReadConfig onSessionLost={vi.fn()} /></MemoryRouter>);
  const button = await screen.findByRole('button', { name: '[2001:db8::3]:443' });
  const asked = () => fetchMock.mock.calls.filter(([url]) => String(url).includes('/addresses/')).length;
  expect(asked()).toBe(0);
  await userEvent.click(button);
  expect(await screen.findByRole('dialog', { name: 'Address 2001:db8::3' })).toHaveTextContent('Netherlands');
  expect(asked()).toBe(1);
  await userEvent.click(screen.getByRole('button', { name: 'Close' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await waitFor(() => expect(button).toHaveFocus());
  await userEvent.click(screen.getByRole('button', { name: '[fd00::1]:5353' }));
  expect(await screen.findByRole('dialog', { name: 'Address fd00::1' })).toHaveTextContent('Belgium');
});

it.each([
  ['no group is on', { enabled: false, lists: [] }, true],
  ['only a DNS group is on', { enabled: true, lists: [] }, true],
  ['the account may not read the configuration', { enabled: true, lists: [{ id: 'ipl_1' }] }, false],
])('offers no question while %s', async (_, status, canReadConfig) => {
  fetchRoutes({ '/api/v1/status/connections': one, '/api/v1/pfblockerng/status': status });
  render(<MemoryRouter><ConnectionsScreen api={new ApiClient()} canReadConfig={canReadConfig} onSessionLost={vi.fn()} /></MemoryRouter>);
  expect(await screen.findByText('[2001:db8::3]:443')).toBeInTheDocument();
  await answered();
  expect(screen.queryByRole('button', { name: /2001/ })).not.toBeInTheDocument();
});

it('links a connection to the simulator, for who may read the configuration, if it is one the simulator takes', async () => {
  const items = [...one.items, { ...one.items[0], protocol: 'gre', sourcePort: undefined, destinationPort: undefined }, { ...one.items[0], source: '127.0.0.1', destination: '127.0.0.1' }, { ...one.items[0], source: '::1', destination: '::1' }];
  const openTraffic = vi.fn();
  const show = (canReadConfig: boolean) => {
    fetchRoutes({ '/api/v1/status/connections': { matched: 4, items }, '/api/v1/pfblockerng/status': { enabled: false, lists: [] } });
    return render(<MemoryRouter><OpenTrafficSimulation value={openTraffic}><ConnectionsScreen api={new ApiClient()} canReadConfig={canReadConfig} onSessionLost={vi.fn()} /></OpenTrafficSimulation></MemoryRouter>);
  };
  const { unmount } = show(true);
  const links = await screen.findAllByRole('button', { name: /^Simulate/ });
  expect(links).toHaveLength(1);
  expect(links[0]).toHaveAccessibleName('Simulate TCP [fd00::1]:5353 to [2001:db8::3]:443');
  await userEvent.click(links[0]);
  expect(openTraffic).toHaveBeenCalledWith({ source: 'fd00::1', sourcePort: 5353, destination: '2001:db8::3', protocol: 'tcp', port: 443 });
  unmount();
  show(false);
  expect(await screen.findByText('GRE')).toBeInTheDocument();
  await answered();
  expect(screen.queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
});

it('cannot simulate a connection whose source port was omitted by conntrack', async () => {
  const incomplete = { ...one.items[0], sourcePort: undefined };
  fetchRoutes({
    '/api/v1/status/connections': { matched: 1, items: [incomplete] },
    '/api/v1/pfblockerng/status': { enabled: false, lists: [] },
  });
  const openTraffic = vi.fn();
  render(<MemoryRouter><OpenTrafficSimulation value={openTraffic}><ConnectionsScreen api={new ApiClient()} canReadConfig onSessionLost={vi.fn()} /></OpenTrafficSimulation></MemoryRouter>);
  expect(await screen.findByText('[2001:db8::3]:443')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
});

it('keeps the focused Simulate button on its connection when refreshed', async () => {
  const connection = one.items[0];
  const expired = { ...connection, destination: '2001:db8::2' };
  const other = { ...connection, destination: '2001:db8::4' };
  let items = [expired, connection, other];
  fetchRoutes({
    '/api/v1/status/connections': () => jsonResponse(200, { matched: items.length, items }),
    '/api/v1/pfblockerng/status': { enabled: false, lists: [] },
  });
  const openTraffic = vi.fn();
  render(<MemoryRouter><OpenTrafficSimulation value={openTraffic}><ConnectionsScreen api={new ApiClient()} canReadConfig onSessionLost={vi.fn()} /></OpenTrafficSimulation></MemoryRouter>);
  const button = await screen.findByRole('button', { name: 'Simulate TCP [fd00::1]:5353 to [2001:db8::3]:443' });
  button.focus();
  items = [connection, other];
  fireEvent(document, new Event('visibilitychange'));
  await waitFor(() => expect(screen.queryByText('[2001:db8::2]:443')).not.toBeInTheDocument());
  await userEvent.keyboard('{Enter}');
  expect(openTraffic).toHaveBeenCalledWith(expect.objectContaining({ destination: connection.destination }));
});
