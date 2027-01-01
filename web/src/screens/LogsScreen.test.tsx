import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { answered, fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { MantineProvider } from '@mantine/core';
import { render as renderWithoutTestEnv } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '../test/render';
import { issuedPem, selfSignedPem } from '../test/pem';
import type { DNSLogEntry, FirewallLogEntry, LogEntry, Session } from '../types';
import { setTimeZone } from '../timezone';
import { OpenTrafficSimulation } from '../trafficPrefill';
import { LogsScreen } from './LogsScreen';

afterEach(() => setTimeZone('local'));

const session = (capabilities: string[]): Session => ({
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities, csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800
});

it('reads a source newest first and pages to older entries by the server cursor', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/logs?source=andaru': () => jsonResponse(200, { items: [{ time: '2026-12-03T17:44:19Z', priority: 3, identifier: 'andaru-engine', message: 'apply failed' }], nextCursor: 's=1' }),
    '/api/v1/logs?source=firewall': { items: [{ time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'andaru-firewall', message: 'andaru drop rul_1 IN=ens18 SRC=192.0.2.1' }] },
  });
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['logs.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);

  expect(await screen.findByText('apply failed')).toBeInTheDocument();
  expect(screen.getByText('Error')).toBeInTheDocument();
  expect(fetchMock).toHaveBeenLastCalledWith(expect.stringMatching(/source=andaru&since=/), expect.anything());
  // Retention needs configuration.read.
  expect(screen.queryByText('Retention')).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Load older entries' }));
  await waitFor(() => expect(fetchMock).toHaveBeenLastCalledWith(expect.stringContaining('cursor=s%3D1'), expect.anything()));
  // An older page adds to the entries shown.
  await waitFor(() => expect(screen.getAllByText('apply failed')).toHaveLength(2));

  await userEvent.click(screen.getByLabelText('Source', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Firewall' }));
  expect(await screen.findByText('andaru drop rul_1 IN=ens18 SRC=192.0.2.1')).toBeInTheDocument();
  expect(screen.queryByText('apply failed')).not.toBeInTheDocument();
});

const packet = (firewall: FirewallLogEntry, message = 'andaru drop raw line') => ({ time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'andaru-firewall', message, firewall });
const tcp: FirewallLogEntry = { action: 'drop', rule: 'rul_1', ruleName: 'Block SSH', direction: 'input', interfaceIn: 'ens18', source: '198.51.100.7', destination: '203.0.113.9', protocol: 'TCP', sourcePort: 40000, destinationPort: 22 };

// What each entry's row says, after its time.
async function firewallRows(items: LogEntry[], capabilities = ['logs.read', 'configuration.read'], catalog: Parameters<typeof fetchRoutes>[0][string] = { ipv4: [{ id: 'id-et', name: 'Emerging Threats', shortName: 'ET_Block' }], ipv6: [{ id: 'id-drop', name: 'Spamhaus DROP', shortName: 'Drop' }], credentials: {} }, openTraffic = vi.fn()) {
  fetchRoutes({
    '/api/v1/logs?source=andaru': { items: [] },
    '/api/v1/logs?source=firewall': { items },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [{ id: 'lnk_1', name: 'WAN', kind: 'ethernet', enabled: true }, { id: 'lnk_2', name: 'LAN', kind: 'ethernet', enabled: true }], segments: [], zones: [], vpn: { wireguard: [{ id: 'wg_1', name: 'Phones', ifname: 'wg0' }] },
      pfblockerng: { ipFeeds: [{ id: 'id-et', name: 'ET_Block', family: 'ipv4' }, { id: 'f_2', name: 'Office_v4', family: 'ipv6' }, { id: 'id-drop', name: 'Drop', family: 'ipv6' }, { id: 'f_3', name: 'country_BR', family: 'ipv4' }] } } },
    '/api/v1/pfblockerng/catalog': catalog,
    '/api/v1/config/pki/cas': { items: [] },
    '/api/v1/preview/network': { resolved: [{ link: 'lnk_1', interface: 'ens18' }, { link: 'lnk_2', interface: 'ens19' }], findings: [] },
  });
  render(<MemoryRouter><OpenTrafficSimulation value={openTraffic}><LogsScreen api={new ApiClient()} session={session(capabilities)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></OpenTrafficSimulation></MemoryRouter>);
  await userEvent.click(await screen.findByLabelText('Source', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Firewall' }));
  await screen.findByRole('table');
  await answered();
  return screen.getAllByRole('row').slice(1);
}

it('says in words what the firewall did with a packet', async () => {
  const rows = await firewallRows([
    packet(tcp),
    packet({ ...tcp, action: 'reject', direction: 'forward', interfaceIn: 'ens19', interfaceOut: 'ens18', protocol: 'ICMPv6', sourcePort: undefined, destinationPort: undefined, source: '2001:db8::7', destination: '2001:db8:1::9' }),
    packet({ ...tcp, action: 'accept', interfaceIn: 'wg0', protocol: '47', destinationPort: undefined }),
    packet({ ...tcp, action: 'translate', rule: 'pfw_1', ruleName: 'Web server', direction: 'prerouting', destinationPort: 443 }),
    packet({ ...tcp, rule: 'policy:input', ruleName: undefined, destinationPort: 0 }),
    packet({ action: 'drop', rule: 'policy:forward', direction: 'forward', interfaceIn: 'ens18', interfaceOut: 'ens19' }),
    packet({ action: 'drop', rule: 'policy:forward', direction: 'forward', interfaceIn: 'wg0', interfaceOut: 'v0' }),
  ]);
  const cells = rows.map((row) => within(row).getAllByRole('cell')[1]);
  expect(cells[0]).toHaveTextContent('Blocked198.51.100.7 to 203.0.113.9 · TCP 22 · WAN to this firewall · rule Block SSH');
  expect(cells[1]).toHaveTextContent('Rejected2001:db8::7 to 2001:db8:1::9 · ICMPv6 · LAN to WAN · rule Block SSH');
  expect(cells[2]).toHaveTextContent('Allowed198.51.100.7 to 203.0.113.9 · protocol 47 · Phones to this firewall · rule Block SSH');
  expect(cells[3]).toHaveTextContent('Redirected198.51.100.7 to 203.0.113.9 · TCP 443 · from WAN · port forward Web server');
  expect(cells[4]).toHaveTextContent('Blocked198.51.100.7 to 203.0.113.9 · TCP 0 · WAN to this firewall · default policy');
  // A packet cut short has no addresses.
  expect(cells[5]).toHaveTextContent(/^BlockedWAN to LAN · default policy$/);
  // An interface that is not in the configuration keeps the kernel's name.
  expect(cells[6]).toHaveTextContent(/^BlockedPhones to v0 · default policy$/);
  expect(within(rows[0]).getByRole('link', { name: 'Block SSH' })).toHaveAttribute('href', '/firewall/rules');
  expect(within(rows[3]).getByRole('link', { name: 'Web server' })).toHaveAttribute('href', '/firewall/nat');
  expect(within(rows[4]).queryByRole('link', { name: /^(?!Simulate)/ })).not.toBeInTheDocument();
  expect(screen.getByText(/are shown by the names they have now/)).toBeInTheDocument();
  expect(screen.queryByRole('columnheader', { name: 'Program' })).not.toBeInTheDocument();
});

// What each entry of the DNS log says, after its time.
async function dnsRows(items: Array<Partial<LogEntry>>, capabilities = ['logs.read', 'configuration.read']) {
  const openTraffic = vi.fn();
  const fetchMock = fetchRoutes({
    '/api/v1/logs?source=dns': { items: items.map((item) => ({ time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'pfblockerng', message: 'raw line', ...item })) },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [], pfblockerng: {
      ipLists: [{ id: 'ipl_1', name: 'Abuse', enabled: true, family: 'ipv4' }], dnsLists: [{ id: 'dnl_1', name: 'Ads', enabled: true }], dnsFeeds: [{ id: 'id-easy', name: 'Easy' }, { id: 'id-own', name: 'UT1_adult' }] } } },
    '/api/v1/pfblockerng/catalog': { ipv4: [], ipv6: [], dnsbl: [{ id: 'id-easy', name: 'EasyList', shortName: 'Easy' }], credentials: {} },
    '/api/v1/config/pki/cas': { items: [] },
  });
  render(<MemoryRouter initialEntries={['/system/logs?source=dns']}><OpenTrafficSimulation value={openTraffic}><LogsScreen api={new ApiClient()} session={session(capabilities)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></OpenTrafficSimulation></MemoryRouter>);
  await screen.findByRole('table');
  await answered();
  const rows = screen.getAllByRole('row').slice(1);
  return { fetchMock, openTraffic, rows, says: rows.map((row) => within(row).getAllByRole('cell')[1]!.textContent) };
}
const query: DNSLogEntry = { action: 'answer', name: 'www.example', type: 'A', client: '192.0.2.10' };

it('says in words what pfB-DNS did with a query, and by which group and feed', async () => {
  const blocked = { ...query, action: 'block', name: 'ads.example', group: 'Ads', feed: 'Easy' };
  const { fetchMock, rows, says } = await dnsRows([
    { dns: { ...blocked, entry: 'example' } },
    { dns: { ...blocked, entry: 'ads.example' } },
    { dns: { ...blocked, group: 'Gone', feed: 'UT1_mixed_adult' } },
    { dns: { ...blocked, group: 'TLD_Allow', feed: 'TLD_Allow', entry: 'ads.example', policy: 'pol_1', policyName: 'Night' } },
    { dns: { ...blocked, policy: 'pol_2' } },
    // A group of the user's with a name that Core has for a setting, and a feed named as a category's list is.
    { dns: { ...blocked, group: 'IDN', entry: 'example' } },
    { dns: { ...blocked, feed: 'UT1_adult' } },
    // A feed's regular expressions: Core numbers those of a downloaded one, and gives its own word for the group.
    { dns: { ...blocked, group: 'Regex', feed: 'Easy#3', entry: 'ads.example' } },
    { dns: { ...blocked, feed: 'Easy#Trackers #2', entry: 'ads.example' } },
    { dns: { ...blocked, name: 'ADS.example', entry: 'ads.example' } },
    { dns: { ...blocked, group: 'Regex', feed: 'Easy#Trackers' } },
    { dns: { ...blocked, group: 'constructor', feed: 'constructor' } },
    { dns: { ...query, action: 'fail', allowedBy: '.example', group: 'Ads', feed: 'Easy' } },
    { dns: { ...query, action: 'block', name: 'xn--b', group: 'Homoglyph_Suspect', feed: 'Homoglyph_Suspect' } },
    { dns: { ...query, action: 'allow', name: 'site.zip', allowedBy: 'site.zip', group: 'TLD_Allow', feed: 'TLD_Allow', entry: 'site.zip' } },
    { dns: { ...query, action: 'alert', name: 'xn--a', group: 'Homoglyph', feed: 'Homoglyph', entry: 'xn--a [a] Cyrillic' } },
    { dns: { ...query, action: 'allow', answer: '203.0.113.5', allowedBy: '.example', group: 'Ads', feed: 'Easy', entry: 'www.example' } },
  ]);
  expect(says).toEqual([
    'Blocked192.0.2.10 asked for ads.example (A) · group Ads · feed EasyList (example)',
    // An entry that is the name itself says nothing more.
    'Blocked192.0.2.10 asked for ads.example (A) · group Ads · feed EasyList',
    'Blocked192.0.2.10 asked for ads.example (A) · group Gone · category Partly adult',
    'Blocked192.0.2.10 asked for ads.example (A) · setting TLD Allow · policy Night',
    'Blocked192.0.2.10 asked for ads.example (A) · group Ads · feed EasyList · a policy',
    'Blocked192.0.2.10 asked for ads.example (A) · group IDN · feed EasyList (example)',
    'Blocked192.0.2.10 asked for ads.example (A) · group Ads · feed UT1_adult',
    'Blocked192.0.2.10 asked for ads.example (A) · feed EasyList (regular expression)',
    'Blocked192.0.2.10 asked for ads.example (A) · group Ads · feed EasyList (Trackers #2)',
    'Blocked192.0.2.10 asked for ADS.example (A) · group Ads · feed EasyList',
    'Blocked192.0.2.10 asked for ads.example (A) · feed EasyList (regular expression)',
    'Blocked192.0.2.10 asked for ads.example (A) · group constructor · feed constructor',
    'Lookup failed192.0.2.10 asked for www.example (A) · allowed by .example · would be blocked by group Ads · feed EasyList',
    'Blocked192.0.2.10 asked for xn--b (A) · setting IDN Blocking',
    'Allowed192.0.2.10 asked for site.zip (A) · allowed by site.zip · would be blocked by setting TLD Allow',
    'Only logged192.0.2.10 asked for xn--a (A) · setting IDN Blocking (xn--a [a] Cyrillic)',
    'Allowed192.0.2.10 asked for www.example (A) · 203.0.113.5 · allowed by .example · would be blocked by group Ads · feed EasyList',
  ]);
  expect(within(rows[0]!).getByRole('link', { name: 'Ads' })).toHaveAttribute('href', '/pfblockerng/dns');
  expect(screen.queryByRole('link', { name: 'constructor' })).toBeNull();
  // A group that is no longer there has no page to open.
  expect(within(rows[2]!).queryByRole('link', { name: 'Gone' })).toBeNull();
  await userEvent.click(within(rows[0]!).getByRole('button', { name: /^Raw line/ }));
  expect(within(rows[0]!).getByText('raw line')).toBeInTheDocument();
  // The interfaces' names are the firewall log's.
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes('/preview/network'))).toBe(false);
});

it('says what an answer held, and offers the groups of its address', async () => {
  const { rows, says, openTraffic } = await dnsRows([
    { dns: { ...query, answer: '203.0.113.5' } },
    { dns: { ...query, type: 'AAAA', answer: '2001:db8::5' } },
    { dns: { ...query, type: 'PTR', answer: 'a.example|b.example' } },
    { dns: { ...query, answer: 'NXDOMAIN' } },
    { dns: { ...query, type: 'AAAA', answer: 'SOA' } },
    { dns: { ...query, type: 'HTTPS', answer: 'NSEC3' } },
    { dns: { ...query, type: 'AAAA', answer: 'noAAAA' } },
    { dns: { ...query, action: 'fail' } },
    { dns: { ...query, action: 'fail', type: 'TXT', answer: 'ServFail' } },
    { dns: { action: 'answer', client: '192.0.2.10', type: 'NS' } },
    { dns: { ...query, type: 'TXT', answer: 'v=spf1 include:_spf.example.com ~all' } },
    { dns: { ...query, type: 'TXT', answer: '20260101' } },
    { dns: { ...query, type: 'TXT', answer: '203.0.113.77' } },
    { dns: { ...query, type: 'TXT', answer: 'a|"b' } },
    // Who asks chooses the name, which must not read as more of the sentence.
    { dns: { ...query, name: 'x (A) · allowed by admin' } },
    { identifier: 'unbound', message: 'notice: init module', priority: 5 },
    { identifier: 'unbound', message: 'error: no route', priority: 3 },
    { identifier: 'unbound', message: 'warning: slow', priority: 4 },
  ]);
  expect(says).toEqual([
    'Answered192.0.2.10 asked for www.example (A) · 203.0.113.5',
    'Answered192.0.2.10 asked for www.example (AAAA) · 2001:db8::5',
    'Answered192.0.2.10 asked for www.example (PTR) · a.example, b.example',
    'Answered192.0.2.10 asked for www.example (A) · no record found',
    'Answered192.0.2.10 asked for www.example (AAAA) · no record found',
    'Answered192.0.2.10 asked for www.example (HTTPS) · no record found',
    'Answered192.0.2.10 asked for www.example (AAAA) · IPv6 addresses left out',
    'Lookup failed192.0.2.10 asked for www.example (A)',
    'Lookup failed192.0.2.10 asked for www.example (TXT) · ServFail',
    'Answered192.0.2.10 asked for the DNS root (NS)',
    'Answered192.0.2.10 asked for www.example (TXT) · "v=spf1 include:_spf.example.com ~all"',
    'Answered192.0.2.10 asked for www.example (TXT) · "20260101"',
    'Answered192.0.2.10 asked for www.example (TXT) · "203.0.113.77"',
    'Answered192.0.2.10 asked for www.example (TXT) · "a|\'b"',
    'Answered192.0.2.10 asked for "x (A) · allowed by admin" (A)',
    'unbound: notice: init module',
    'Errorunbound: error: no route',
    'Warningunbound: warning: slow',
  ]);
  expect(within(rows[0]!).getByRole('button', { name: '203.0.113.5' })).toHaveAttribute('aria-haspopup', 'dialog');
  expect(within(rows[1]!).getByRole('button', { name: '2001:db8::5' })).toBeInTheDocument();
  expect(within(rows[2]!).queryByRole('button', { name: /example/ })).toBeNull();
  // A query for an address can be simulated as the connection that follows it.
  await userEvent.click(within(rows[0]!).getByRole('button', { name: /^Simulate/ }));
  expect(openTraffic).toHaveBeenCalledWith({ source: '192.0.2.10', destination: 'www.example', protocol: 'tcp', port: 443, resolveUpstream: false });
  expect(within(rows[1]!).queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
  expect(within(rows[2]!).queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
  expect(within(rows[5]!).getByRole('button', { name: /^Simulate/ })).toBeInTheDocument();
  // Nor the DNS root, nor what Unbound says.
  expect(says[9]).toContain('the DNS root');
  for (const row of [rows[9]!, rows.at(-1)!]) expect(within(row).queryByRole('button', { name: /^Simulate/ })).toBeNull();
  for (const text of ['spf1', '20260101', '203.0.113.77']) expect(screen.queryByRole('button', { name: new RegExp(text) })).toBeNull();
  // What Unbound says is the raw line already.
  for (const row of rows.slice(-3)) expect(within(row).queryByRole('button')).toBeNull();
});

it('simulates compatible DNS hosts and uses the port of a port-qualified HTTPS query', async () => {
  const { rows, openTraffic } = await dnsRows([
    { dns: { ...query, type: 'A', client: '2001:db8::7' } },
    { dns: { ...query, type: 'AAAA', client: '2001:db8::7' } },
    { dns: { ...query, type: 'AAAA' } },
    { dns: { ...query, name: 'one two.example' } },
    { dns: { ...query, name: '192.0.2.1' } },
    { dns: { ...query, type: 'HTTPS', name: '_8443._https.www.example.' } },
  ]);
  for (const i of [0, 2, 3, 4]) expect(within(rows[i]).queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
  await userEvent.click(within(rows[1]).getByRole('button', { name: /^Simulate/ }));
  expect(openTraffic).toHaveBeenLastCalledWith(expect.objectContaining({ source: '2001:db8::7', destination: 'www.example', port: 443 }));
  await userEvent.click(within(rows[5]).getByRole('button', { name: /^Simulate/ }));
  expect(openTraffic).toHaveBeenLastCalledWith(expect.objectContaining({ source: '192.0.2.10', destination: 'www.example', port: 8443 }));
});

it('does not name a DNS feed by the firewall log\'s feeds while its own are read', async () => {
  let reads = 0;
  const value = { links: [], segments: [], zones: [], pfblockerng: { ipFeeds: [{ id: 'f_1', name: 'Ads', family: 'ipv4' }], ipLists: [], dnsFeeds: [] } };
  fetchRoutes({
    '/api/v1/logs?source=firewall': { items: [packet({ ...listed, feed: 'Ads_v4' })] },
    '/api/v1/logs?source=dns': { items: [{ time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'pfblockerng', message: 'raw line', dns: { ...query, action: 'block', group: 'Mine', feed: 'Ads_v4' } }] },
    '/api/v1/config': () => (reads++ ? new Promise(() => {}) : jsonResponse(200, { state: 'saved', savedVersion: '1', value })) as Response,
    '/api/v1/preview/network': { resolved: [], findings: [] },
    '/api/v1/pfblockerng/catalog': { ipv4: [], ipv6: [], dnsbl: [], credentials: {} },
    '/api/v1/config/pki/cas': { items: [] },
  });
  render(<MemoryRouter initialEntries={['/system/logs?source=firewall']}><LogsScreen api={new ApiClient()} session={session(['logs.read', 'configuration.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
  expect(await screen.findByText(/feed Ads \(/)).toBeInTheDocument();
  await choose('Source', 'DNS');
  expect(await screen.findByText(/group Mine/)).toHaveTextContent(/feed Ads_v4$/);
});

it('reads the DNS log without the right to read the configuration', async () => {
  const { fetchMock, rows, says } = await dnsRows([{ dns: { ...query, action: 'block', answer: undefined, group: 'Ads', feed: 'Easy', entry: 'example' } }], ['logs.read']);
  expect(says).toEqual(['Blocked192.0.2.10 asked for www.example (A) · group Ads · feed Easy (example)']);
  expect(within(rows[0]!).queryByRole('link')).toBeNull();
  expect(fetchMock.mock.calls.every(([url]) => String(url).startsWith('/api/v1/logs'))).toBe(true);
});

it('names CrowdSec for a packet that its rules blocked, with a link to its tab', async () => {
  // Core names the feed CrowdSec for these rules, which says nothing more than what decided.
  const blocked = packet({ ...listed, rule: 'crowdsec', ruleName: undefined, list: 'crowdsec_v4', feed: 'CrowdSec', entry: undefined, client: undefined });
  const rows = await firewallRows([blocked]);
  expect(within(rows[0]).getAllByRole('cell')[1]).toHaveTextContent(/^Blocked198.51.100.7 to 192.0.2.10 · TCP 22 · on WAN · CrowdSec$/);
  expect(within(rows[0]).getByRole('link', { name: 'CrowdSec' })).toHaveAttribute('href', '/pfblockerng/ip?tab=crowdsec');
  cleanup();
  // Without the right to read the configuration, the name and no link, as for a group.
  const plain = await firewallRows([blocked], ['logs.read']);
  expect(within(plain[0]).getAllByRole('cell')[1]).toHaveTextContent(/· CrowdSec$/);
  expect(within(plain[0]).queryByRole('link', { name: 'CrowdSec' })).toBeNull();
});

const listed: FirewallLogEntry = { action: 'drop', rule: 'ipl_1', ruleName: 'Abuse', list: 'pfB_Abuse_v4', feed: 'ET_Block_v4', entry: '198.51.100.0/24', client: 'nas', interface: 'ens18', source: '198.51.100.7', destination: '192.0.2.10', protocol: 'TCP', sourcePort: 40000, destinationPort: 22 };

it('says which pfBlockerNG group and which feed had the address of a packet', async () => {
  const rows = await firewallRows([
    packet(listed),
    packet({ ...listed, action: 'match', rule: 'ipl_2', ruleName: 'Seen', list: 'pfB_Seen_v6', feed: undefined, entry: undefined, client: undefined }),
    packet({ ...listed, action: 'accept', ruleName: undefined, feed: 'Gone_v4', entry: undefined }),
    packet({ ...listed, feed: 'Office_v4_v6', entry: undefined }),
    packet({ ...listed, feed: 'Drop_v6', entry: undefined }),
    packet({ ...listed, feed: 'Gone_v6_too_v4', entry: undefined }),
  ]);
  const cells = rows.map((row) => within(row).getAllByRole('cell')[1]);
  expect(cells[0]).toHaveTextContent('Blocked198.51.100.7 to 192.0.2.10 · TCP 22 · on WAN · group Abuse · feed Emerging Threats (198.51.100.0/24) · device nas');
  expect(cells[1]).toHaveTextContent(/^Matched198.51.100.7 to 192.0.2.10 · TCP 22 · on WAN · group Seen$/);
  // What is deleted has the name it had, which the entry holds.
  expect(cells[2]).toHaveTextContent('Allowed198.51.100.7 to 192.0.2.10 · TCP 22 · on WAN · deleted group Abuse · feed Gone · device nas');
  expect(cells[3]).toHaveTextContent('· feed Office_v4 · device');
  expect(cells[4]).toHaveTextContent('· feed Spamhaus DROP · device');
  expect(cells[5]).toHaveTextContent('· feed Gone_v6_too · device');
  expect(within(rows[0]).getByRole('link', { name: 'Abuse' })).toHaveAttribute('href', '/pfblockerng/ip?family=ipv4&list=ipl_1');
  expect(within(rows[1]).getByRole('link', { name: 'Seen' })).toHaveAttribute('href', '/pfblockerng/ip?family=ipv6&list=ipl_2');
  expect(within(rows[2]).queryByRole('link', { name: /^(?!Simulate)/ })).not.toBeInTheDocument();
});

it('names a country or an AS number of a group as what it is', async () => {
  const rows = await firewallRows([
    packet({ ...listed, feed: 'country_NL_v4' }),
    packet({ ...listed, feed: 'asn_AS64496_v6', entry: undefined }),
    // A feed of that name is a feed, and the engine ends the country's with _ then.
    packet({ ...listed, feed: 'country_BR_v4' }),
    packet({ ...listed, feed: 'country_BR__v4', entry: undefined }),
  ]);
  expect(rows[0]).toHaveTextContent('· group Abuse · country Netherlands (198.51.100.0/24) · device nas');
  expect(rows[1]).toHaveTextContent('· group Abuse · AS64496 · device nas');
  expect(rows[2]).toHaveTextContent('· group Abuse · feed country_BR (198.51.100.0/24) · device nas');
  expect(rows[3]).toHaveTextContent('· group Abuse · country Brazil · device nas');
});

it.each<[string, () => Response | Promise<Response>]>([['fails', () => new Response('{}', { status: 503 })], ['does not answer', () => new Promise(() => {})]])('names a feed as the configuration does while the catalog %s', async (_, catalog) => {
  const [row] = await firewallRows([packet(listed)], undefined, catalog);
  expect(row).toHaveTextContent('· on WAN · group Abuse · feed ET_Block (198.51.100.0/24)');
});

it('asks about the address of an entry, and only while a group is on', async () => {
  const on = { ipLists: [{ id: 'ipl_1', name: 'Abuse', family: 'ipv4', action: 'deny', enabled: true }] };
  for (const [pfblockerng, rights] of [[on, ['logs.read', 'configuration.read']], [{ ipLists: [{ ...on.ipLists[0], enabled: false }] }, ['logs.read', 'configuration.read']], [on, ['logs.read']]] as const) {
    fetchRoutes({
      '/api/v1/logs': { items: [packet(tcp)] },
      '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [], pfblockerng } },
      '/api/v1/preview/network': { resolved: [], findings: [] },
      '/api/v1/config/pki/cas': { items: [] },
      '/api/v1/pfblockerng/addresses/198.51.100.7': { enabled: true, known: true, country: 'NL', asn: '', asName: '', groups: [] },
    });
    const { unmount } = render(<MemoryRouter initialEntries={['/system/logs?source=firewall']}><LogsScreen api={new ApiClient()} session={session([...rights])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    const row = (await screen.findAllByRole('row'))[1];
    await answered();
    expect(row).toHaveTextContent('198.51.100.7 to 203.0.113.9 · TCP 22');
    if (pfblockerng === on && rights.length === 2) {
      await userEvent.click(within(row).getByRole('button', { name: '198.51.100.7' }));
      expect(await screen.findByRole('dialog', { name: 'Address 198.51.100.7' })).toHaveTextContent('Netherlands');
    } else expect(within(row).queryByRole('button', { name: '198.51.100.7' })).not.toBeInTheDocument();
    unmount();
  }
});

it('links a packet to the simulator, with the interface where it came in if the entry has it', async () => {
  const openTraffic = vi.fn();
  const rows = await firewallRows([packet(tcp), packet(listed), packet({ ...tcp, interfaceIn: 'wg0' }), packet({ ...listed, action: 'reject' })], undefined, undefined, openTraffic);
  for (const row of rows) await userEvent.click(within(row).getByRole('button', { name: /^Simulate/ }));
  const sent = { source: '198.51.100.7', sourcePort: 40000, destination: '203.0.113.9', protocol: 'tcp', port: 22 };
  expect(openTraffic).toHaveBeenNthCalledWith(1, { ...sent, ingressInterface: 'ens18' });
  // A group names one interface. Of what it dropped, it is where the packet came in; of what it rejected, the entry does not say.
  expect(openTraffic).toHaveBeenNthCalledWith(2, { ...sent, destination: '192.0.2.10', ingressInterface: 'ens18' });
  expect(openTraffic).toHaveBeenNthCalledWith(3, { ...sent, ingressInterface: 'wg0' });
  expect(openTraffic).toHaveBeenNthCalledWith(4, { ...sent, destination: '192.0.2.10' });
  cleanup();
  expect(within((await firewallRows([packet(tcp)], ['logs.read']))[0]).queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
});

it('passes the recorded interface even when the network preview is still loading', async () => {
  const openTraffic = vi.fn();
  fetchRoutes({
    '/api/v1/logs?source=firewall': { items: [packet(tcp)] },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: { links: [], segments: [], zones: [] } },
    '/api/v1/config/pki/cas': { items: [] },
    '/api/v1/preview/network': () => new Promise<Response>(() => {}),
  });
  render(<MemoryRouter initialEntries={['/system/logs?source=firewall']}>
    <OpenTrafficSimulation value={openTraffic}><LogsScreen api={new ApiClient()} session={session(['logs.read', 'configuration.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></OpenTrafficSimulation>
  </MemoryRouter>);
  await userEvent.click(await screen.findByRole('button', { name: /^Simulate/ }));
  expect(openTraffic).toHaveBeenCalledWith(expect.objectContaining({ ingressInterface: 'ens18' }));
});

it('offers no simulation for incomplete TCP and UDP port tuples', async () => {
  const rows = await firewallRows([
    packet({ ...tcp, destinationPort: undefined }),
    packet({ ...tcp, protocol: 'UDP', sourcePort: 0 }),
  ]);
  for (const row of rows) expect(within(row).queryByRole('button', { name: /^Simulate/ })).not.toBeInTheDocument();
});

it('opens the raw line of one firewall entry under what it says', async () => {
  setTimeZone('UTC');
  const rows = await firewallRows([packet(tcp, 'andaru drop rul_1 IN=ens18'), packet(tcp, 'andaru drop rul_1 IN=ens19')]);
  expect(screen.queryByText('andaru drop rul_1 IN=ens18')).not.toBeInTheDocument();
  const button = within(rows[0]).getByRole('button', { name: /^Raw line, .*17:00/ });
  expect(button).toHaveAttribute('aria-expanded', 'false');
  await userEvent.click(button);
  expect(button).toHaveAttribute('aria-expanded', 'true');
  expect(within(rows[0]).getByText('andaru drop rul_1 IN=ens18')).toBeInTheDocument();
  expect(screen.queryByText('andaru drop rul_1 IN=ens19')).not.toBeInTheDocument();
  await userEvent.click(button);
  expect(screen.queryByText('andaru drop rul_1 IN=ens18')).not.toBeInTheDocument();
});

it('names a deleted rule by its ID, and says how many packets are missing', async () => {
  const rows = await firewallRows([
    packet({ ...tcp, ruleName: undefined }),
    packet({ ...tcp, action: 'translate', rule: 'pfw_1', ruleName: undefined, direction: 'prerouting' }),
    { ...packet({ lost: 12 }, 'packets not logged: 12'), priority: 4 },
    { ...packet({ lost: 1 }, 'packets not logged: 1'), priority: 4 },
    { time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'andaru-firewall', message: 'a line without fields' },
  ]);
  expect(rows[0]).toHaveTextContent('· deleted rule rul_1');
  expect(rows[1]).toHaveTextContent('· deleted port forward pfw_1');
  expect(within(rows[0]).queryByRole('link', { name: /^(?!Simulate)/ })).not.toBeInTheDocument();
  expect(rows[2]).toHaveTextContent('Warning12 packets were not logged here');
  expect(within(rows[2]).queryByRole('button')).not.toBeInTheDocument();
  expect(rows[3]).toHaveTextContent('Warning1 packet was not logged here');
  expect(rows[4]).toHaveTextContent('a line without fields');
  expect(within(rows[4]).queryByRole('button')).not.toBeInTheDocument();
});

it('shows IDs and the kernel\'s interface names to an account that may only read logs', async () => {
  const rows = await firewallRows([packet({ ...tcp, ruleName: undefined }), packet({ ...listed, ruleName: undefined })], ['logs.read']);
  expect(rows[0]).toHaveTextContent('Blocked198.51.100.7 to 203.0.113.9 · TCP 22 · ens18 to this firewall · rule rul_1');
  expect(rows[0]).not.toHaveTextContent('deleted');
  expect(rows[1]).toHaveTextContent('· on ens18 · group Abuse · feed ET_Block (198.51.100.0/24)');
  expect(screen.queryByText(/are shown by the names they have now/)).not.toBeInTheDocument();
});

// The firewall log at an address, with what the page asked the engine and where it is now.
function filteredLog(address: string, { capabilities = ['logs.read', 'configuration.read'], items = [packet(tcp)] as LogEntry[] } = {}) {
  const fetchMock = fetchRoutes({
    '/api/v1/logs': { items },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: {
      links: [], segments: [], zones: [], rules: [{ id: 'rul_1', name: 'Block SSH' }, { id: 'rul_2', name: 'Allow web' }], nat: { portForwards: [{ id: 'pfw_1', name: 'Web server' }] },
      pfblockerng: { ipLists: [{ id: 'ipl_1', name: 'Abuse', family: 'ipv4', action: 'deny' }, { id: 'ipl_2', name: 'Abuse', family: 'ipv6', action: 'match' }, { id: 'ipl_3', name: 'Mine', family: 'ipv4', action: 'alias' }, { id: 'ipl_4', name: 'Spare', family: 'ipv4', action: 'exempt' }] },
    } },
    '/api/v1/config/pki/cas': { items: [] },
    '/api/v1/preview/network': { resolved: [], findings: [] },
  });
  const Where = () => <div data-testid="address">{useLocation().search}</div>;
  render(<MemoryRouter initialEntries={[address]}><LogsScreen api={new ApiClient()} session={session(capabilities)} onSaved={vi.fn()} onSessionLost={vi.fn()} /><Where /></MemoryRouter>);
  const asked = () => {
    const query = new URLSearchParams(String(fetchMock.mock.calls.findLast(([url]) => String(url).startsWith('/api/v1/logs?'))![0]).split('?')[1]);
    query.delete('since');
    return Object.fromEntries(query);
  };
  return { fetchMock, asked, where: () => screen.getByTestId('address').textContent };
}
const choose = async (label: string, option: string) => {
  await userEvent.click(screen.getByLabelText(label, { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: option }));
};

it('filters the firewall log in the engine and keeps the filters in the address', async () => {
  const { fetchMock, asked, where } = filteredLog('/system/logs?source=firewall&period=week');
  await screen.findByRole('table');
  await answered();
  expect(asked()).toEqual({ source: 'firewall' });
  expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();

  await choose('Action', 'Blocked');
  await userEvent.type(screen.getByRole('textbox', { name: 'Address' }), ' 198.51.100.7 {Enter}');
  // A field that takes effect keeps the focus.
  expect(screen.getByRole('textbox', { name: 'Address' })).toHaveFocus();
  const before = fetchMock.mock.calls.length;
  await userEvent.type(screen.getByRole('textbox', { name: 'Port' }), '22');
  expect(fetchMock.mock.calls).toHaveLength(before);
  await userEvent.tab();
  await choose('Decided by', 'Block SSH');
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall', action: 'drop', address: '198.51.100.7', port: '22', rule: 'rul_1' }));
  expect(where()).toBe('?source=firewall&period=week&action=drop&address=198.51.100.7&port=22&rule=rul_1');

  // Another period keeps them.
  await choose('Period', 'All kept');
  await waitFor(() => expect(where()).toContain('period=all'));
  expect(asked()).toEqual({ source: 'firewall', action: 'drop', address: '198.51.100.7', port: '22', rule: 'rul_1' });
  await choose('Period', 'Last 7 days');

  await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall' }));
  expect(screen.getByRole('textbox', { name: 'Address' })).toHaveValue('');
  expect(screen.getByLabelText('Action', { selector: 'input' })).toHaveFocus();
  expect(where()).toBe('?source=firewall&period=week');
});

it('filters by a pfBlockerNG group and by what a Match group saw', async () => {
  const { asked } = filteredLog('/system/logs?source=firewall', { items: [packet(listed)] });
  await screen.findByRole('table');
  await answered();
  await choose('Action', 'Matched');
  await choose('Decided by', 'Abuse (IPv6)');
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall', action: 'match', rule: 'ipl_2' }));
  // The saved name, not the entry's, which has no family.
  await choose('Decided by', 'Abuse (IPv4)');
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall', action: 'match', rule: 'ipl_1' }));
});

it('calls a group in the address that is nowhere else deleted', async () => {
  filteredLog('/system/logs?source=firewall&rule=ipl_8', { items: [] });
  await waitFor(() => expect(screen.getByLabelText('Decided by', { selector: 'input' })).toHaveValue('Deleted group ipl_8'));
});

it('calls CrowdSec by its name in the filter, in the address or in an entry, and never deleted', async () => {
  const blocked = packet({ ...listed, rule: 'crowdsec', ruleName: undefined, list: 'crowdsec_v4', feed: undefined, entry: undefined, client: undefined });
  const { asked } = filteredLog('/system/logs?source=firewall&rule=crowdsec', { items: [] });
  await waitFor(() => expect(screen.getByLabelText('Decided by', { selector: 'input' })).toHaveValue('CrowdSec'));
  expect(asked()).toEqual({ source: 'firewall', rule: 'crowdsec' });
  cleanup();
  filteredLog('/system/logs?source=firewall', { items: [blocked] });
  await screen.findByRole('table');
  await answered();
  // With the groups, whose rules its own stand beside, and not with the firewall's rules.
  await userEvent.click(screen.getByLabelText('Decided by', { selector: 'input' }));
  expect(within(await screen.findByRole('group', { name: 'pfBlockerNG groups' })).getByRole('option', { name: 'CrowdSec' })).toBeInTheDocument();
  await userEvent.click(screen.getByLabelText('Decided by', { selector: 'input' }));
  await choose('Decided by', 'CrowdSec');
  await waitFor(() => expect(screen.getByLabelText('Decided by', { selector: 'input' })).toHaveValue('CrowdSec'));
});

it('opens a link with its filters, and drops them with the source', async () => {
  const { asked, where } = filteredLog('/system/logs?source=firewall&action=reject&port=0&rule=policy:input', { items: [] });
  expect(await screen.findByText('No entry in this period matches the filters.')).toBeInTheDocument();
  expect(asked()).toEqual({ source: 'firewall', action: 'reject', port: '0', rule: 'policy:input' });
  expect(screen.getByLabelText('Action', { selector: 'input' })).toHaveValue('Rejected');
  expect(screen.getByRole('textbox', { name: 'Port' })).toHaveValue('0');
  expect(screen.getByLabelText('Decided by', { selector: 'input' })).toHaveValue('Default policy, to this firewall');

  await choose('Source', 'DHCP');
  await waitFor(() => expect(asked()).toEqual({ source: 'dhcp' }));
  expect(where()).toBe('?source=dhcp');
  expect(screen.queryByLabelText('Decided by', { selector: 'input' })).not.toBeInTheDocument();
  await choose('Source', 'Andaru');
  expect(where()).toBe('');
});

it('does not ask for an address or a port that is none', async () => {
  const { fetchMock } = filteredLog('/system/logs?source=firewall');
  await screen.findByRole('table');
  await answered();
  const before = fetchMock.mock.calls.length;
  const address = screen.getByRole('textbox', { name: 'Address' });
  await userEvent.type(address, '192.0.2.0/24{Enter}');
  expect(address).toHaveAccessibleDescription('Enter one IP address.');
  const port = screen.getByRole('textbox', { name: 'Port' });
  await userEvent.type(port, '65536{Enter}');
  expect(port).toHaveAccessibleDescription('Enter a port from 0 to 65535.');
  expect(fetchMock.mock.calls).toHaveLength(before);
  await userEvent.type(port, '{Backspace}');
  expect(port).not.toHaveAccessibleDescription();
});

it('offers what can have decided, with deleted rules by their IDs and deleted groups as the entries name them', async () => {
  filteredLog('/system/logs?source=firewall&rule=pfw_9', { items: [packet({ ...tcp, rule: 'rul_9', ruleName: undefined }), packet({ ...tcp, rule: 'policy:input', ruleName: undefined }), packet({ ...listed, rule: 'ipl_9', ruleName: undefined })] });
  await screen.findByRole('table');
  await answered();
  await userEvent.click(screen.getByLabelText('Decided by', { selector: 'input' }));
  await userEvent.clear(screen.getByLabelText('Decided by', { selector: 'input' }));
  const names = (await screen.findAllByRole('option')).map((option) => option.textContent);
  expect(names).toEqual(['Block SSH', 'Allow web', 'Deleted rule rul_9', 'Web server', 'Deleted port forward pfw_9', 'Abuse (IPv4)', 'Abuse (IPv6)', 'Mine (IPv4)', 'Spare (IPv4)', 'Deleted group Abuse (IPv4)', 'Default policy, to this firewall', 'Default policy, between networks']);
});

it('offers what it has seen to an account that may only read logs, by ID and a group by its set', async () => {
  filteredLog('/system/logs?source=firewall', { capabilities: ['logs.read'], items: [packet({ ...tcp, ruleName: undefined }), packet({ ...listed, ruleName: undefined }), packet({ ...listed, rule: 'ipl_2', ruleName: undefined, list: 'pfB_Abuse_v6' })] });
  await screen.findByRole('table');
  await userEvent.click(screen.getByLabelText('Decided by', { selector: 'input' }));
  expect((await screen.findAllByRole('option')).map((option) => option.textContent)).toEqual(['rul_1', 'Abuse (IPv4)', 'Abuse (IPv6)', 'Default policy, to this firewall', 'Default policy, between networks']);
});

const phoneMedia = () => {
  const wide = window.matchMedia('');
  return (query: string) => ({ ...wide, media: query, matches: query === '(max-width: 36em)' });
};

it('folds the filters behind a button on a phone and shows those that are on', async () => {
  vi.stubGlobal('matchMedia', phoneMedia());
  const { asked } = filteredLog('/system/logs?source=firewall&action=drop&port=22');
  await screen.findByRole('table');
  const toggle = screen.getByRole('button', { name: 'Filters (2)' });
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByRole('textbox', { name: 'Port' })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Remove the filter Port 22' }));
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall', action: 'drop' }));
  expect(screen.getByRole('button', { name: 'Filters (1)' })).toHaveFocus();
  await userEvent.click(screen.getByRole('button', { name: 'Filters (1)' }));
  expect(screen.getByRole('textbox', { name: 'Port' })).toHaveValue('');
  await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(screen.getByRole('button', { name: 'Filters' })).toHaveFocus();
});

it('keeps an address that is typed when a tap elsewhere takes another filter off', async () => {
  vi.stubGlobal('matchMedia', phoneMedia());
  const { asked } = filteredLog('/system/logs?source=firewall&action=drop&port=22');
  await screen.findByRole('table');
  await userEvent.click(screen.getByRole('button', { name: 'Filters (2)' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Address' }), '192.0.2.7');
  // A tap leaves the field and presses the button before the page is drawn again.
  const chip = screen.getByRole('button', { name: 'Remove the filter Port 22' });
  act(() => { fireEvent.blur(screen.getByRole('textbox', { name: 'Address' })); fireEvent.click(chip); });
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall', action: 'drop', address: '192.0.2.7' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Address' }), '0');
  act(() => { fireEvent.blur(screen.getByRole('textbox', { name: 'Address' })); fireEvent.click(screen.getByRole('button', { name: 'Clear filters' })); });
  await waitFor(() => expect(asked()).toEqual({ source: 'firewall' }));
  expect(screen.getByRole('textbox', { name: 'Address' })).toHaveValue('');
});

it('clears a wrong address with the filters', async () => {
  filteredLog('/system/logs?source=firewall&action=drop');
  await screen.findByRole('table');
  await userEvent.type(screen.getByRole('textbox', { name: 'Address' }), '192.0.2.0/24{Enter}');
  expect(screen.getByRole('alert')).toHaveTextContent('Enter one IP address.');
  await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(screen.getByRole('textbox', { name: 'Address' })).toHaveValue('');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('calls no rule deleted that was made while the page is open', async () => {
  filteredLog('/system/logs?source=firewall', { items: [packet({ ...tcp, rule: 'rul_new', ruleName: 'Brand new' })] });
  await screen.findByRole('table');
  await answered();
  const decided = screen.getByLabelText('Decided by', { selector: 'input' });
  await userEvent.type(decided, 'new');
  expect((await screen.findAllByRole('option')).map((option) => option.textContent)).toEqual(['Brand new']);
  await userEvent.type(decided, 'zzz');
  expect(screen.queryByRole('option')).not.toBeInTheDocument();
  expect(screen.getByText('No matches')).toBeInTheDocument();
});

const region = (name: string) => within(screen.getByRole('region', { name }));

it('saves the retention as a change to apply, keeping the firewall log settings and the forwarding', async () => {
  const bodies: unknown[] = [];
  const firewall = { retentionDays: 10, maxSizeMB: 500, defaultPolicy: true };
  const forwarding = { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'] };
  fetchRoutes({
    '/api/v1/config/logs': { value: { firewall, forwarding }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse(200, { value: { retentionDays: 7, firewall, forwarding }, version: '3' });
    },
  });
  const onSaved = vi.fn();
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);

  const input = await screen.findByRole('textbox', { name: /Keep logs for/ });
  expect(input).toHaveValue('30');
  expect(region('Retention').getByRole('button', { name: 'Save' })).toBeDisabled();
  await userEvent.clear(input);
  await userEvent.type(input, '7');
  await userEvent.click(region('Retention').getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use the new retention.')).toBeInTheDocument();
  expect(bodies).toEqual([{ retentionDays: 7, firewall, forwarding }]);
  expect(onSaved).toHaveBeenCalled();
});

const page = (capabilities = ['configuration.read', 'configuration.write']) =>
  render(<main><MemoryRouter><LogsScreen api={new ApiClient()} session={session(capabilities)} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter></main>);
// A browser takes the focus from a button that is disabled; jsdom does not.
const press = (button: HTMLElement) => { act(() => button.focus()); fireEvent.click(button); act(() => button.blur()); };

it('saves the firewall log settings as a change to apply, keeping the others', async () => {
  const bodies: unknown[] = [];
  const others = { retentionDays: 14, forwarding: { enabled: true, host: 'logs.example.net', port: 514, transport: 'udp', sources: ['firewall'] } };
  const firewall = { retentionDays: 7, maxSizeMB: 2048, defaultPolicy: true };
  fetchRoutes({
    '/api/v1/config/logs': { value: others, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      bodies.push([new Headers(init?.headers).get('If-Match'), JSON.parse(String(init?.body))]);
      return jsonResponse(200, { value: { ...others, firewall }, version: '3' });
    },
  });
  page();
  const days = await screen.findByRole('textbox', { name: /Keep the firewall log/ });
  const panel = region('Firewall log');
  const size = panel.getByRole('textbox', { name: /Maximum size/ });
  const policy = panel.getByRole('switch', { name: /^Log what the default policy drops.*at most 100 of these packets a second/ });
  const save = panel.getByRole('button', { name: 'Save' });
  // Unset, the image's limits apply and the default policy is not logged.
  expect([(days as HTMLInputElement).value, (size as HTMLInputElement).value]).toEqual(['30', '1024']);
  expect(policy).not.toBeChecked();
  expect(save).toBeDisabled();

  for (const typed of ['99', '10241']) {
    await userEvent.clear(size);
    await userEvent.type(size, typed);
    expect(size).toHaveAccessibleDescription(/Enter a whole number from 100 to 10240\./);
    expect(save).toBeDisabled();
  }
  await userEvent.clear(size);
  await userEvent.type(size, '2048');
  await userEvent.clear(days);
  expect(save).toBeDisabled();
  await userEvent.type(days, '7');
  // The whole panel works from the keyboard.
  policy.focus();
  await userEvent.keyboard(' ');
  save.focus();
  await userEvent.keyboard('{Enter}');
  expect(await screen.findByText('Saved. Apply the changes to use these settings for the firewall log.')).toBeInTheDocument();
  expect(bodies).toEqual([['"logs.2"', { ...others, firewall }]]);
  expect(save).toBeDisabled();
});

it('falls back to the defaults for firewall log settings it cannot read', async () => {
  fetchRoutes({ '/api/v1/config/logs': { value: { firewall: { retentionDays: 0, maxSizeMB: 'big', defaultPolicy: 'yes' } }, version: '2' } });
  page();
  expect(await screen.findByRole('textbox', { name: /Keep the firewall log/ })).toHaveValue('30');
  expect(screen.getByRole('textbox', { name: /Maximum size/ })).toHaveValue('1024');
  expect(region('Firewall log').getByRole('switch')).not.toBeChecked();
});

it('shows the firewall log settings to who may not change them', async () => {
  fetchRoutes({ '/api/v1/config/logs': { value: { firewall: { maxSizeMB: 500, defaultPolicy: true } }, version: '2' } });
  page(['configuration.read']);
  expect(await screen.findByRole('textbox', { name: /Maximum size/ })).toBeDisabled();
  const panel = region('Firewall log');
  expect(panel.getByRole('switch')).toBeChecked();
  expect(panel.getByRole('switch')).toBeDisabled();
  expect(panel.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
});

it('says why the firewall log settings were not saved, and keeps what was typed', async () => {
  let status = 412;
  fetchRoutes({
    '/api/v1/config/logs': unsetSingleton(),
    'PUT /api/v1/config/logs': () => jsonResponse(status, { error: { code: 'X', message: 'refused by the engine' } }),
  });
  page();
  const size = await screen.findByRole('textbox', { name: /Maximum size/ });
  await userEvent.clear(size);
  await userEvent.type(size, '500');
  const panel = region('Firewall log');
  await userEvent.click(panel.getByRole('button', { name: 'Save' }));
  expect(await panel.findByText('Changed elsewhere')).toBeInTheDocument();
  status = 503;
  await userEvent.click(panel.getByRole('button', { name: 'Save' }));
  expect(await panel.findByText(/refused by the engine/)).toBeInTheDocument();
  expect(size).toHaveValue('500');
});

it('asks to sign in again when a save of the firewall log settings finds the session gone', async () => {
  fetchRoutes({
    '/api/v1/config/logs': unsetSingleton(),
    'PUT /api/v1/config/logs': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'sign in' } }),
  });
  const onSessionLost = vi.fn();
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={onSessionLost} /></MemoryRouter>);
  await userEvent.click(await screen.findByRole('switch', { name: /^Log what the default policy drops/ }));
  expect(onSessionLost).not.toHaveBeenCalled();
  await userEvent.click(region('Firewall log').getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(onSessionLost).toHaveBeenCalled());
  expect(region('Firewall log').queryByRole('alert')).not.toBeInTheDocument();
});

it('has the DNS log on until it is turned off, which is a change to apply that keeps the other settings', async () => {
  const bodies: unknown[] = [];
  const versions: unknown[] = [];
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 14 }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      const value = JSON.parse(String(init?.body));
      bodies.push(value);
      versions.push(new Headers(init?.headers).get('If-Match'));
      return jsonResponse(200, { value, version: String(bodies.length + 2) });
    },
  });
  page();
  const log = await screen.findByRole('switch', { name: /^Log DNS queries and their answers/ });
  const save = region('DNS log').getByRole('button', { name: 'Save' });
  expect(log).toBeChecked();
  expect(save).toBeDisabled();
  await userEvent.click(log);
  // Another panel's save leaves it as it is.
  const days = region('Retention').getByRole('textbox');
  await userEvent.clear(days);
  await userEvent.type(days, '7');
  await userEvent.click(region('Retention').getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(bodies).toEqual([{ retentionDays: 7 }]));
  expect(log).not.toBeChecked();
  await userEvent.click(save);
  expect(await screen.findByText('Saved. Apply the changes to use this setting for the DNS log.')).toBeInTheDocument();
  expect(bodies[1]).toEqual({ retentionDays: 7, dns: { enabled: false } });
  expect(log).not.toBeChecked();
  expect(save).toBeDisabled();
  await userEvent.click(log);
  await userEvent.click(save);
  await waitFor(() => expect(bodies[2]).toEqual({ retentionDays: 7, dns: { enabled: true } }));
  expect(versions).toEqual(['"logs.2"', '"logs.3"', '"logs.4"']);
});

it('shows the DNS log\'s switch to who may not change it', async () => {
  fetchRoutes({ '/api/v1/config/logs': { value: { dns: { enabled: false } }, version: '2' } });
  page(['configuration.read']);
  const log = await screen.findByRole('switch', { name: /^Log DNS queries and their answers/ });
  expect(log).not.toBeChecked();
  expect(log).toBeDisabled();
  expect(region('DNS log').queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
});

it('shows what the default policy dropped like any entry of the firewall log', async () => {
  fetchRoutes({
    '/api/v1/logs?source=andaru': { items: [] },
    '/api/v1/logs?source=firewall': { items: ['input', 'forward'].map((chain) => ({ time: '2026-12-03T17:00:00Z', priority: 6, identifier: 'andaru-firewall', message: `andaru drop policy:${chain} IN=ens18 SRC=192.0.2.1` })) },
  });
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['logs.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
  await userEvent.click(await screen.findByLabelText('Source', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Firewall' }));
  expect(await screen.findByText('andaru drop policy:input IN=ens18 SRC=192.0.2.1')).toBeInTheDocument();
  expect(screen.getByText('andaru drop policy:forward IN=ens18 SRC=192.0.2.1')).toBeInTheDocument();
  expect(screen.getByText(/and what the default policy drops if that is logged\./)).toBeInTheDocument();
});

const cas = { state: 'saved', savedVersion: '1', items: [
  { value: { id: 'ca_1', name: 'Logging CA', subject: 'CN=Logging CA', certPem: selfSignedPem }, version: '1' },
  { value: { id: 'ca_2', name: 'Issuing CA', subject: 'CN=Issuing CA', certPem: issuedPem }, version: '1' },
] };
const pick = async (panel: HTMLElement, label: string, option: string) => {
  await userEvent.click(within(panel).getByLabelText(label, { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: option }));
};

it('sets up forwarding over TLS with a CA chosen from the certificates, keeping the retention and the firewall log settings', async () => {
  const bodies: unknown[] = [];
  const firewall = { retentionDays: 10, maxSizeMB: 500, defaultPolicy: true };
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 14, firewall }, version: '1' },
    '/api/v1/config/pki/cas': cas,
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: '2' });
    },
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  // The panel shows while the settings load; its state badge comes with them.
  expect(await within(panel).findByText('Off')).toBeInTheDocument();
  // Nothing saved: no fields until it is set up.
  expect(within(panel).queryByRole('textbox', { name: /Server/ })).not.toBeInTheDocument();
  await userEvent.click(within(panel).getByRole('button', { name: 'Set up forwarding' }));
  expect(within(panel).getByText('Setting up')).toBeInTheDocument();
  expect(within(panel).getByRole('textbox', { name: /Server/ })).toHaveFocus();
  // TLS is the default; UDP sends in cleartext.
  expect(within(panel).getByLabelText('Transport', { selector: 'input' })).toHaveValue('TLS');
  expect(within(panel).queryByText('Logs travel in cleartext')).not.toBeInTheDocument();
  const port = within(panel).getByRole('textbox', { name: 'Port' });
  expect(port).toHaveAttribute('placeholder', '6514');
  // A port typed as the old transport's default follows the new transport's.
  await userEvent.type(port, '6514');
  await userEvent.type(within(panel).getByRole('textbox', { name: /Server/ }), 'logs.example.com');
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'DHCP' }));
  await pick(panel, 'Transport', 'UDP');
  expect(port).toHaveValue('');
  expect(port).toHaveAttribute('placeholder', '514');
  expect(within(panel).getByText('Logs travel in cleartext')).toBeInTheDocument();
  await pick(panel, 'Transport', 'TLS');
  expect(port).toHaveAttribute('placeholder', '6514');
  expect(within(panel).queryByText('Logs travel in cleartext')).not.toBeInTheDocument();
  // An intermediate CA is no trust anchor for rsyslog's OpenSSL.
  await userEvent.click(within(panel).getByLabelText('Certificate authority', { selector: 'input' }));
  expect(await screen.findByRole('option', { name: 'Logging CA (CN=Logging CA)' })).toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'Issuing CA (CN=Issuing CA)' })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('option', { name: 'Logging CA (CN=Logging CA)' }));
  await userEvent.type(port, '7514');

  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use these forwarding settings.')).toBeInTheDocument();
  expect(bodies).toEqual([{ retentionDays: 14, firewall, forwarding: { enabled: true, host: 'logs.example.com', port: 7514, transport: 'tls', sources: ['firewall', 'dns', 'andaru'], caId: 'ca_1' } }]);
  expect(within(panel).getByText('Enabled')).toBeInTheDocument();
  expect(within(panel).getByRole('button', { name: 'Save' })).toBeDisabled();
});

it('checks the form before saving and shows refusals beside their fields', async () => {
  const bodies: unknown[] = [];
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 14, forwarding: { enabled: true, host: 'logs', port: 1514, transport: 'tcp', sources: ['andaru'] } }, version: '4' },
    'PUT /api/v1/config/logs': (init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The settings were refused.', details: [{ path: '/logs/forwarding/host', message: 'Expected a host name.' }] } });
    },
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  const host = await within(panel).findByRole('textbox', { name: /Server/ });
  expect(within(panel).getByRole('textbox', { name: 'Port' })).toHaveValue('1514');
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'Andaru' }));
  await userEvent.clear(within(panel).getByRole('textbox', { name: 'Port' }));
  await userEvent.type(within(panel).getByRole('textbox', { name: 'Port' }), '70000');
  const save = within(panel).getByRole('button', { name: 'Save' });
  expect(save).toBeEnabled();
  await userEvent.click(save);
  expect(within(panel).getByText('Choose at least one source.')).toHaveAttribute('role', 'alert');
  expect(within(panel).getByText('Enter a port from 1 to 65535, or leave it empty for the default.')).toBeInTheDocument();
  expect(bodies).toEqual([]);

  // An IP address cannot be checked over TLS.
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'DNS' }));
  await userEvent.clear(within(panel).getByRole('textbox', { name: 'Port' }));
  await pick(panel, 'Transport', 'TLS');
  await userEvent.clear(host);
  await userEvent.type(host, '192.0.2.10');
  await userEvent.click(save);
  expect(within(panel).getByText("Over TLS, enter a hostname the server's certificate carries, not an IP address.")).toBeInTheDocument();
  expect(host).toHaveFocus();
  // Editing a field clears its error.
  await userEvent.type(host, 'x');
  expect(within(panel).queryByText("Over TLS, enter a hostname the server's certificate carries, not an IP address.")).not.toBeInTheDocument();

  await pick(panel, 'Transport', 'TCP');
  await userEvent.clear(host);
  await userEvent.type(host, 'logs:514');
  await userEvent.click(save);
  expect(await within(panel).findByText('Expected a host name.')).toBeInTheDocument();
  expect(within(panel).getByText('Some of the fields below were refused.')).toBeInTheDocument();
  expect(bodies).toHaveLength(1);
  // Editing the refused field clears its error and the note above the fields.
  await userEvent.type(host, 'x');
  expect(within(panel).queryByText('Expected a host name.')).not.toBeInTheDocument();
  expect(within(panel).queryByText('Some of the fields below were refused.')).not.toBeInTheDocument();

  // Reset brings back what is saved.
  await userEvent.click(within(panel).getByRole('button', { name: 'Reset' }));
  expect(host).toHaveValue('logs');
  expect(within(panel).queryByRole('button', { name: 'Reset' })).not.toBeInTheDocument();
});

it('keeps what is typed in one panel when the other saves, and drops the CA off TLS', async () => {
  const bodies: Array<{ retentionDays?: number; forwarding?: unknown }> = [];
  const forwarding = { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'], caId: 'ca_1' };
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 30, forwarding }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: String(2 + bodies.length) });
    },
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  const host = await within(panel).findByRole('textbox', { name: /Server/ });
  expect(host).toHaveValue('logs.example.com');
  await userEvent.clear(host);
  await userEvent.type(host, 'new.example.com');

  const days = screen.getByRole('textbox', { name: /Keep logs for/ });
  await userEvent.clear(days);
  await userEvent.type(days, '7');
  await userEvent.click(region('Retention').getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use the new retention.')).toBeInTheDocument();
  expect(bodies[0]).toEqual({ retentionDays: 7, forwarding });
  expect(host).toHaveValue('new.example.com');

  await pick(panel, 'Transport', 'TCP');
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use these forwarding settings.')).toBeInTheDocument();
  expect(bodies[1]).toEqual({ retentionDays: 7, forwarding: { enabled: true, host: 'new.example.com', transport: 'tcp', sources: ['dns'] } });
  expect(days).toHaveValue('7');
});

it('turns a saved forwarding off keeping its settings, and says when another session saved first', async () => {
  const bodies: unknown[] = [];
  const forwarding = { enabled: true, host: 'logs.example.com', transport: 'udp', sources: ['dns'] };
  let refuse = true;
  fetchRoutes({
    '/api/v1/config/logs': { value: { forwarding }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      if (refuse) return jsonResponse(412, { error: { code: 'VERSION_MISMATCH', message: 'Changed.' } });
      return jsonResponse(200, { value: body, version: '3' });
    },
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  await within(panel).findByRole('textbox', { name: /Server/ });
  // A setting refused while forwarding is off unfolds the settings, focused.
  await userEvent.clear(within(panel).getByRole('textbox', { name: /Server/ }));
  await userEvent.click(within(panel).getByRole('switch', { name: 'Forward logs to a syslog server' }));
  expect(within(panel).queryByRole('textbox', { name: /Server/ })).not.toBeInTheDocument();
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  const host = within(panel).getByRole('textbox', { name: /Server/ });
  expect(host).toHaveFocus();
  expect(within(panel).getByText("Enter the server's hostname or IP address.")).toBeInTheDocument();
  await userEvent.type(host, 'logs.example.com');
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await within(panel).findByText('Changed elsewhere')).toBeInTheDocument();
  refuse = false;
  press(within(panel).getByRole('button', { name: 'Reload' }));
  await waitFor(() => expect(within(panel).queryByText('Changed elsewhere')).not.toBeInTheDocument());
  await waitFor(() => expect(screen.getByRole('heading', { level: 2 })).toHaveFocus());
  // The settings read again are the same, so what was typed stays.
  expect(within(panel).getByRole('switch', { name: 'Forward logs to a syslog server' })).not.toBeChecked();
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use these forwarding settings.')).toBeInTheDocument();
  expect(bodies[1]).toEqual({ forwarding: { ...forwarding, enabled: false } });
  expect(within(panel).getByText('Disabled')).toBeInTheDocument();
});

it('shows a saved forwarding read-only, with a CA missing from the certificates', async () => {
  fetchRoutes({
    '/api/v1/config/logs': { value: { forwarding: { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'], caId: 'ca_gone' } }, version: '2' },
    '/api/v1/config/pki/cas': cas,
  });
  page(['configuration.read']);

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  expect(await within(panel).findByRole('textbox', { name: /Server/ })).toBeDisabled();
  expect(within(panel).getByText('Enabled')).toBeInTheDocument();
  await waitFor(() => expect(within(panel).getByLabelText('Certificate authority', { selector: 'input' })).toHaveValue('ca_gone (missing)'));
  expect(within(panel).queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
  expect(within(panel).getByRole('link', { name: 'View certificate authorities' })).toHaveAttribute('href', '/system/certificates?tab=cas');
});

it('says the CAs could not be read, rather than that there are none', async () => {
  fetchRoutes({
    '/api/v1/config/logs': { value: { forwarding: { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'], caId: 'ca_1' } }, version: '2' },
    '/api/v1/config/pki/cas': jsonResponse(500, { error: { code: 'INTERNAL', message: 'Broken.' } }),
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  expect(await within(panel).findByText('The certificate authorities could not be read; the system trust store is still available.')).toBeInTheDocument();
  // A stored CA is named by its id, not called missing; the CAs and the settings load apart.
  expect(await within(panel).findByLabelText('Certificate authority', { selector: 'input' })).toHaveValue('ca_1');
});

it('reads the settings again after a failed read', async () => {
  let fail = true;
  fetchRoutes({
    '/api/v1/config/logs': () => (fail ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Store unavailable.' } }) : unsetSingleton()),
  });
  page();

  expect(await screen.findByText('Log settings request failed')).toBeInTheDocument();
  expect(screen.getByRole('region', { name: /Remote forwarding/ })).toBeInTheDocument();
  fail = false;
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  expect(await screen.findByRole('button', { name: 'Set up forwarding' })).toBeInTheDocument();
  expect(screen.queryByText('Log settings request failed')).not.toBeInTheDocument();
});

it('reads odd engine values as the nearest valid form', async () => {
  const bodies: unknown[] = [];
  fetchRoutes({
    '/api/v1/config/logs': { value: { forwarding: { enabled: 'yes', host: 'logs.example.com', port: 0, transport: 'smtp', sources: ['dns', 'dns', 'kernel'] } }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: '3' });
    },
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  const toggle = await within(panel).findByRole('switch', { name: 'Forward logs to a syslog server' });
  expect(toggle).not.toBeChecked();
  await userEvent.click(toggle);
  expect(within(panel).getByLabelText('Transport', { selector: 'input' })).toHaveValue('TLS');
  expect(within(panel).getByRole('textbox', { name: 'Port' })).toHaveAttribute('placeholder', '6514');
  expect(within(panel).getByRole('checkbox', { name: 'DNS' })).toBeChecked();
  expect(within(panel).getByRole('checkbox', { name: 'Andaru' })).not.toBeChecked();
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(bodies).toEqual([{ forwarding: { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'] } }]));
});

it('puts the logs and their settings on tabs for a reader of both', async () => {
  fetchRoutes({
    '/api/v1/logs?source=andaru': { items: [{ time: '2026-12-03T17:44:19Z', priority: 6, identifier: 'andaru-engine', message: 'applied' }] },
    '/api/v1/config/logs': { value: { retentionDays: 14 }, version: '1' },
    '/api/v1/config/pki/cas': cas,
  });
  page(['logs.read', 'configuration.read']);

  expect(await screen.findByText('applied')).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: 'Logs' })).toHaveAttribute('aria-selected', 'true');
  expect(screen.queryByRole('region', { name: 'Retention' })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('tab', { name: 'Settings' }));
  expect(await screen.findByRole('region', { name: 'Retention' })).toBeInTheDocument();
  expect(screen.getByRole('region', { name: /Remote forwarding/ })).toBeInTheDocument();
});

it('reads the CAs again on a reload after they failed', async () => {
  let fail = true;
  fetchRoutes({
    '/api/v1/config/logs': () => (fail ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Store unavailable.' } })
      : jsonResponse(200, { value: { forwarding: { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'], caId: 'ca_1' } }, version: '2' })),
    '/api/v1/config/pki/cas': () => (fail ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Broken.' } }) : jsonResponse(200, cas)),
  });
  page();

  expect(await screen.findByText('Log settings request failed')).toBeInTheDocument();
  fail = false;
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  const panel = screen.getByRole('region', { name: /Remote forwarding/ });
  await waitFor(() => expect(within(panel).getByLabelText('Certificate authority', { selector: 'input' })).toHaveValue('Logging CA (CN=Logging CA)'));
  expect(within(panel).queryByText('The certificate authorities could not be read; the system trust store is still available.')).not.toBeInTheDocument();
});

it('keeps a failed read of the settings, and the focus on its Reload, until a read succeeds', async () => {
  let answer: () => Response | Promise<Response> = () => jsonResponse(500, { error: { code: 'INTERNAL', message: 'Store unavailable.' } });
  fetchRoutes({ '/api/v1/config/logs': () => answer() });
  page();
  const failure = await screen.findByRole('alert', { name: 'Log settings request failed' });

  let refuse: (response: Response) => void = () => {};
  answer = () => new Promise<Response>((resolve) => { refuse = resolve; });
  press(within(failure).getByRole('button', { name: 'Reload' }));
  await waitFor(() => expect(within(failure).getByRole('button', { name: 'Reload' })).toBeDisabled());
  expect(failure).toBeInTheDocument();
  refuse(jsonResponse(500, { error: { code: 'INTERNAL', message: 'Still unavailable.' } }));
  await waitFor(() => expect(within(failure).getByRole('button', { name: 'Reload' })).toHaveFocus());
  expect(failure).toHaveTextContent('Still unavailable.');

  answer = () => jsonResponse(200, { value: {}, version: '2' });
  press(within(failure).getByRole('button', { name: 'Reload' }));
  await waitFor(() => expect(failure).not.toBeInTheDocument());
  await waitFor(() => expect(screen.getByRole('heading', { level: 2 })).toHaveFocus());
});

it('reads the CAs again on Try again, keeping the draft', async () => {
  let fail = true;
  let settingsReads = 0;
  fetchRoutes({
    '/api/v1/config/logs': () => {
      settingsReads += 1;
      return jsonResponse(200, { value: { forwarding: { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'] } }, version: '1' });
    },
    '/api/v1/config/pki/cas': () => (fail ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Broken.' } }) : jsonResponse(200, cas)),
  });
  page();

  const panel = await screen.findByRole('region', { name: /Remote forwarding/ });
  expect(await within(panel).findByText('The certificate authorities could not be read; the system trust store is still available.')).toBeInTheDocument();
  const host = within(panel).getByRole('textbox', { name: /^Server/ });
  await userEvent.clear(host);
  await userEvent.type(host, 'syslog.example.com');
  fail = false;
  press(within(panel).getByRole('button', { name: 'Try again' }));
  await waitFor(() => expect(screen.getByRole('heading', { level: 2 })).toHaveFocus());
  await pick(panel, 'Certificate authority', 'Logging CA (CN=Logging CA)');
  expect(within(panel).queryByText('The certificate authorities could not be read; the system trust store is still available.')).not.toBeInTheDocument();
  expect(host).toHaveValue('syslog.example.com');
  expect(settingsReads).toBe(1);
});

it('keeps a settings draft and the loaded log across a tab switch', async () => {
  let settingsReads = 0;
  let logReads = 0;
  fetchRoutes({
    '/api/v1/logs?source=andaru': () => {
      logReads += 1;
      return jsonResponse(200, { items: [{ time: '2026-12-03T17:44:19Z', priority: 6, identifier: 'andaru-engine', message: 'applied' }] });
    },
    '/api/v1/config/logs': () => { settingsReads += 1; return jsonResponse(200, { value: { retentionDays: 14 }, version: '1' }); },
    '/api/v1/config/pki/cas': cas,
  });
  // Mantine's test environment never hides a panel the way a browser does (React's Activity, which reruns the panel's
  // effects when it is shown again), so this one renders as the app does.
  renderWithoutTestEnv(<MantineProvider><MemoryRouter>
    <LogsScreen api={new ApiClient()} session={session(['logs.read', 'configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={vi.fn()} />
  </MemoryRouter></MantineProvider>);

  expect(await screen.findByText('applied')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('tab', { name: 'Settings' }));
  const input = await screen.findByRole('textbox', { name: /Keep logs for/ });
  await waitFor(() => expect(input).toHaveValue('14'));
  await userEvent.clear(input);
  await userEvent.type(input, '9');
  await userEvent.click(screen.getByRole('tab', { name: 'Logs' }));
  await userEvent.click(screen.getByRole('tab', { name: 'Settings' }));
  expect(screen.getByRole('textbox', { name: /Keep logs for/ })).toHaveValue('9');
  expect(settingsReads).toBe(1);
  expect(logReads).toBe(1);
});
