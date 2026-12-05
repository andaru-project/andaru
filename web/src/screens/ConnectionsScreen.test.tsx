import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchQueue, jsonResponse } from '../test/fetch';
import { render, screen, waitFor } from '../test/render';
import { ConnectionsScreen } from './ConnectionsScreen';

it('lists the tracked connections and asks the engine for those the filter matches', async () => {
  fetchQueue(
    jsonResponse(200, { matched: 1500, items: [
      { family: 'ipv4', protocol: 'tcp', state: 'ESTABLISHED', source: '192.168.1.100', sourcePort: 46592, destination: '192.0.2.7', destinationPort: 443, sentBytes: 2048, receivedBytes: 1048576 },
      { family: 'ipv6', protocol: 'icmpv6', state: '', source: 'fd00::1', destination: '2001:db8::2', sentBytes: null, receivedBytes: null },
      { family: 'ipv6', protocol: 'udp', state: '', source: 'fd00::1', sourcePort: 5353, destination: '2001:db8::3', destinationPort: 53, sentBytes: 0, receivedBytes: 0 },
      // Odd counts, as an engine should never send, show as uncounted.
      { family: 'ipv4', protocol: 'gre', state: '', source: '192.168.1.2', destination: '192.0.2.9', sentBytes: 'many', receivedBytes: Number.NaN },
    ] }),
    jsonResponse(200, { matched: 0, items: [] }),
  );
  const fetchMock = globalThis.fetch;
  render(<ConnectionsScreen api={new ApiClient()} onSessionLost={vi.fn()} />);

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
  render(<ConnectionsScreen api={new ApiClient()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('No connections are tracked.')).toBeInTheDocument();
});
