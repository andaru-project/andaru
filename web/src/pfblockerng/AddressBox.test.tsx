import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { answered, fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, within } from '../test/render';
import { setTimeZone } from '../timezone';
import { AddressBox } from './AddressBox';

const held = { id: 'ipl_1', name: 'Abuse', action: 'deny', state: 'held', pending: false, feeds: [{ feed: 'ET_Block_v4', entry: '192.0.2.0/25' }, { feed: 'country_NL_v4', entry: '192.0.2.0/24' }] };
const answer = { enabled: true, known: true, country: 'NL', asn: 'AS64496', asName: 'Example Net', groups: [held] };
const configuration = { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [], pfblockerng: { ipFeeds: [{ id: 'id-et', name: 'ET_Block', family: 'ipv4' }] } } };
const catalog = { ipv4: [{ id: 'id-et', name: 'Emerging Threats', shortName: 'ET_Block' }], ipv6: [], credentials: {} };

beforeEach(() => setTimeZone('UTC'));

async function box(says: object | (() => Response), address = '192.0.2.1') {
  const fetchMock = fetchRoutes({ [`/api/v1/pfblockerng/addresses/${encodeURIComponent(address)}`]: says, '/api/v1/config': configuration, '/api/v1/pfblockerng/catalog': catalog });
  const onClose = vi.fn();
  render(<MemoryRouter><AddressBox opened api={new ApiClient()} address={address} onClose={onClose} onSessionLost={vi.fn()} /></MemoryRouter>);
  const dialog = await screen.findByRole('dialog', { name: `Address ${address}` });
  await answered();
  return { dialog, fetchMock, onClose };
}

it('says where an address is and which groups and feeds have it now', async () => {
  const { dialog, onClose } = await box(answer);
  expect(dialog).toHaveTextContent('Netherlands · AS64496 Example Net');
  expect(dialog).toHaveTextContent('Duplicates are removed between Deny groups');
  const group = within(dialog).getByRole('listitem');
  expect(group).toHaveTextContent('Abuse');
  expect(group).toHaveTextContent('Deny');
  expect(group).toHaveTextContent('Feed Emerging Threats (192.0.2.0/25)');
  expect(group).toHaveTextContent('Country Netherlands (192.0.2.0/24)');
  expect(group).not.toHaveTextContent(/newer version|Reputation/);
  expect(within(group).getByRole('link', { name: 'Abuse' })).toHaveAttribute('href', '/pfblockerng/ip?family=ipv4&list=ipl_1');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
  expect(onClose).toHaveBeenCalled();
});

it('links a group of IPv6 to its tab', async () => {
  const { dialog } = await box({ ...answer, groups: [{ ...held, feeds: [] }] }, '2001:db8::1');
  expect(within(dialog).getByRole('link', { name: 'Abuse' })).toHaveAttribute('href', '/pfblockerng/ip?family=ipv6&list=ipl_1');
});

it.each([
  ['an unlocked address', { state: 'unlocked', unlockedUntil: '2026-12-20T10:10:00Z' }, /Unlocked until 2026-12-20 10:10:00/],
  ['an address that an Exempt group takes out', { state: 'exempt' }, /An Exempt group takes the address out of this group/],
  ['a group that Core cannot tell of', { state: 'unknown' }, /cannot tell whether this group has the address/],
  ['a /24 that Reputation blocks', { reputation: '192.0.2.0/24' }, /Reputation blocks the whole 192\.0\.2\.0\/24, because many addresses in it are listed/],
  ['a newer version of the group that waits', { pending: true }, /A newer version of this group waits to take effect/],
])('says what really holds for %s', async (_, state, text) => {
  const { dialog } = await box({ ...answer, groups: [{ ...held, ...state }] });
  expect(within(dialog).getByRole('listitem')).toHaveTextContent(text);
});

it('does not take no answer for no group', async () => {
  const { dialog } = await box({ ...answer, country: '', asn: '', asName: '', known: false, groups: [] });
  expect(dialog).toHaveTextContent('pfBlockerNG cannot tell now which groups have this address.');
  expect(dialog).not.toHaveTextContent(/No group has this address|the state now/);
});

it('says so when pfBlockerNG does not answer', async () => {
  const { dialog } = await box(() => jsonResponse(503, { error: { code: 'PFBLOCKERNG_UNAVAILABLE', message: 'pfBlockerNG did not answer.' } }));
  expect(within(dialog).getByRole('alert')).toHaveTextContent('pfBlockerNG did not answer.');
  expect(dialog).not.toHaveTextContent('No group has this address');
});

it('shows nothing of the last address while it asks about the next', async () => {
  fetchRoutes({
    '/api/v1/pfblockerng/addresses/192.0.2.1': answer,
    '/api/v1/pfblockerng/addresses/192.0.2.2': () => new Promise<Response>(() => undefined),
    '/api/v1/config': configuration, '/api/v1/pfblockerng/catalog': catalog,
  });
  const api = new ApiClient();
  const shown = (address: string) => <MemoryRouter><AddressBox opened api={api} address={address} onClose={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>;
  const { rerender } = render(shown('192.0.2.1'));
  expect(await screen.findByText('Abuse')).toBeInTheDocument();
  rerender(shown('192.0.2.2'));
  expect(await screen.findByRole('dialog', { name: 'Address 192.0.2.2' })).not.toHaveTextContent('Abuse');
});

it('speaks of the duplicates of Deny groups only for such a group', async () => {
  const { dialog } = await box({ ...answer, groups: [{ ...held, action: 'permit' }] });
  expect(dialog).toHaveTextContent('This is the state now');
  expect(dialog).not.toHaveTextContent('Duplicates');
});

it('says that no group has an address', async () => {
  const { dialog } = await box({ ...answer, groups: [] });
  expect(dialog).toHaveTextContent('No group has this address.');
});

it('says that CrowdSec blocks an address', async () => {
  const { dialog } = await box({ enabled: true, known: true, country: '', asn: '', asName: '', crowdSec: '192.0.2.0/25', groups: [] });
  expect(dialog).toHaveTextContent('CrowdSec blocks this address (192.0.2.0/25).');
});

it('says that no group is on', async () => {
  const { dialog } = await box({ enabled: false, known: false, country: '', asn: '', asName: '', groups: [] });
  expect(dialog).toHaveTextContent('No IP group is on in the running configuration');
  expect(dialog).not.toHaveTextContent('cannot tell');
});
