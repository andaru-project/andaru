import { expect, it } from 'vitest';
import { findingPlace } from './findingPlace';
import type { Finding } from './types';

// A link, its segment and its zone often have one name.
const saved = {
  links: [{ id: 'lnk_wan', name: 'WAN', kind: 'ethernet', permanentMac: '02:00:00:00:00:01' }, { id: 'lnk_00000000-0000-0000-0000-0000000000ab', name: 'Trunk', kind: 'bridge', members: ['lnk_wan'] }],
  segments: [{ id: 'seg_lan', name: 'WAN' }],
  zones: [{ id: 'zon_wan', name: 'WAN' }],
  dns: { segments: ['seg_lan'], upstreams: [{ address: '192.0.2.53' }] },
  dhcp: [{ segment: 'seg_lan' }],
  virtualAddresses: [{ id: 'vip_a', name: 'Shop', address: '192.0.2.7' }],
  vpn: { wireguard: [{ id: 'wg_a', name: 'Road', peers: [{ id: 'peer_a', name: 'Phone' }] }] },
  nat: { portForwards: [{ id: 'nat_a', name: 'Web' }] },
  pfblockerng: { ipLists: [{ id: 'l4', name: 'Bad', family: 'ipv4' }, { id: 'l6', name: 'Bad', family: 'ipv6' }], ipFeeds: [{ id: 'f6', name: 'Feed', family: 'ipv6' }],
    dnsLists: [{ id: 'd1', name: 'Ads' }], dnsFeeds: [{ id: 'n1', name: 'Typed' }], users: [{ id: 'u1', name: 'Emma' }], userGroups: [{ id: 'g1', name: 'Children' }], policies: [{ id: 'p1', name: 'School' }] },
  addons: [{ id: 'org.andaru.adguard-home', settings: { rows: [{ name: 'typed by the user' }] } }],
};
const all = ['configuration.read', 'status.read', 'addons.read', 'users.read'];
const at = (path: string, code = 'X', declaration: Record<string, unknown> | undefined = saved, capabilities = all) =>
  findingPlace({ severity: 'error', code, path, message: '' } as Finding, declaration, capabilities);

it.each([
  ['/links/0/permanentMac', 'Network › Interfaces › WAN', '/network/interfaces'],
  ['/links/1/members/0', 'Network › Interfaces › Trunk › WAN', '/network/interfaces'],
  ['/segments/0/addressing/ipv6/ra/mode', 'Network › Interfaces › WAN', '/network/interfaces'],
  ['/management/ssh/port', 'Network › Interfaces', '/network/interfaces'],
  ['/dns/segments/0', 'Network › DNS › WAN', '/network/dns'],
  ['/dhcp/0/dnsServers', 'Network › DHCP › WAN', '/network/dhcp'],
  ['/dhcp6/0/pool', 'Network › DHCP', '/network/dhcp'],
  ['/virtualAddresses/0/address', 'Network › Virtual IPs › Shop', '/network/virtual-ips'],
  ['/dns/upstreams/0/address', 'Network › DNS › 192.0.2.53', '/network/dns'],
  ['/vpn/wireguard/0/peers/0/presharedKeyRef', 'VPN › WireGuard › Road › Phone', '/vpn/wireguard'],
  ['/nat/portForwards/0', 'Firewall › NAT › Web', '/firewall/nat'],
  ['/addons/0/settings/rows/0/name', 'System › Add-ons › org.andaru.adguard-home', '/system/addons'],
  ['/pfblockerng/ipSettings/proxy/password', 'pfBlockerNG › General', '/pfblockerng/general'],
  ...['allowedHosts/0', 'blockPrivateHosts', 'checkText', 'maxFailures', 'scheduledUpdates', 'updateAt']
    .map((setting) => [`/pfblockerng/ipSettings/${setting}`, 'pfBlockerNG › General', '/pfblockerng/general']),
  ['/pfblockerng/ipSettings/combined/0', 'pfBlockerNG › IP', '/pfblockerng/ip?tab=general'],
  ...['maxmind/licenseKey', 'countrySource', 'asnSource', 'ipinfoToken', 'ip2locationToken']
    .map((setting) => [`/pfblockerng/ipSettings/${setting}`, 'pfBlockerNG › IP', '/pfblockerng/ip?tab=geoip']),
  ['/pfblockerng/ipSettings/crowdsec/key', 'pfBlockerNG › IP', '/pfblockerng/ip?tab=crowdsec'],
  ['/pfblockerng/ipSettings/haproxy', 'pfBlockerNG › IP', '/pfblockerng/ip?tab=haproxy'],
  ['/pfblockerng/ipSettings/reputation/excludedCountries/0', 'pfBlockerNG › IP', '/pfblockerng/ip?tab=reputation'],
  ['/pfblockerng/ipLists/0/name', 'pfBlockerNG › IP › Bad', '/pfblockerng/ip?family=ipv4'],
  ['/pfblockerng/ipLists/1/name', 'pfBlockerNG › IP › Bad', '/pfblockerng/ip?family=ipv6'],
  ['/pfblockerng/ipFeeds/0/credential', 'pfBlockerNG › Feeds › Feed', '/pfblockerng/feeds?family=ipv6'],
  ['/pfblockerng/dnsLists/0/entries', 'pfBlockerNG › DNS › Ads', '/pfblockerng/dns'],
  ['/pfblockerng/dnsFeeds/0/text', 'pfBlockerNG › Feeds › Typed', '/pfblockerng/feeds?family=dns'],
  ['/pfblockerng/dnsSettings/tlds', 'pfBlockerNG › DNS', '/pfblockerng/dns?tab=settings'],
  ['/pfblockerng/scripts/0/content', 'pfBlockerNG › IP', '/pfblockerng/ip?tab=general'],
  ['/pfblockerng/policies/0/dnsLists/0', 'pfBlockerNG › Policies › School', '/pfblockerng/policies'],
  ['/pfblockerng/users/0/identifiers/0', 'pfBlockerNG › Users › Emma', '/pfblockerng/users'],
  ['/pfblockerng/userGroups/0/networks/0', 'pfBlockerNG › Users › Children', '/pfblockerng/users'],
  ['/pfblockerng/credentials/0', 'pfBlockerNG › Feeds', '/pfblockerng/feeds?tab=credentials'],
  ['/pfblockerng', 'pfBlockerNG › General', '/pfblockerng/general'],
  ['/vpn/ipsec/0/caId', 'VPN › IPsec', '/vpn/ipsec'],
  ['/vpn/openvpn/0/caId', 'VPN › OpenVPN', '/vpn/openvpn'],
  ['/upnp', 'Services › UPnP & NAT-PMP', '/services/upnp'],
  ['/metrics/certificate', 'System › Metrics', '/system/metrics'],
  ['/logs/forwarding/caId', 'System › Logs', '/system/logs'],
])('says where the setting %s is', (path, text, to) => {
  expect(at(path)).toEqual({ text, to });
});

it('names the page alone when it cannot name the object', () => {
  expect(at('/links/7')).toEqual({ text: 'Network › Interfaces', to: '/network/interfaces' });
  expect(findingPlace({ severity: 'error', code: 'X', path: '/links/0', message: '' }, undefined, all)).toEqual({ text: 'Network › Interfaces', to: '/network/interfaces' });
});

it('names the device that a finding about none of the settings is for', () => {
  expect(at('enp1s0', 'WOULD_UNCONFIGURE')).toEqual({ text: 'Network › Interfaces › enp1s0', to: '/network/interfaces' });
  expect(at('/run/systemd/network/50-andaru-br000000000000.netdev', 'NETDEV_CHANGE_UNSUPPORTED')).toEqual({ text: 'Network › Interfaces › Trunk', to: '/network/interfaces' });
  expect(at('/run/systemd/network/50-andaru-br12.netdev', 'NETDEV_CHANGE_UNSUPPORTED')).toEqual({ text: 'Network › Interfaces › br12', to: '/network/interfaces' });
});

it('says nothing for what no page has, and links to no page that the account cannot open', () => {
  expect(at('')).toBeUndefined();
  expect(at('nftables.service')).toBeUndefined();
  expect(at('/constructor/0')).toBeUndefined();
  for (const path of ['hooks/0/content', 'hooks']) expect(at(`/pfblockerng/${path}`)).toBeUndefined();
  for (const [path, text] of [['/links/0', 'Network › Interfaces › WAN'], ['/segments/0', 'Network › Interfaces › WAN'], ['/management/ssh', 'Network › Interfaces'], ['/addons/0', 'System › Add-ons › org.andaru.adguard-home']]) {
    expect(at(path, 'X', saved, ['configuration.read'])).toEqual({ text, to: undefined });
  }
});
