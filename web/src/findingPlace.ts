import { t } from './i18n';
import type { Finding, SavedLink } from './types';
import { kernelName } from './zones';

const network = t('nav.group.network');
const firewall = t('nav.group.firewall');
const pfBlockerNG = t('nav.group.pfblockerng');
const vpn = t('nav.group.vpn');
const services = t('nav.group.services');
const system = t('nav.group.system');

// The page of each part of the configuration that the engine has findings about: its group and name in the navigation, and its address. The first row that a
// path starts with counts. The last column is the capability the page needs beyond configuration.read, which findings need.
type Page = [part: string, group: string, page: string, to: string, need?: string];
const pages: Page[] = [
  ['links', network, t('nav.network.interfaces'), '/network/interfaces', 'status.read'],
  ['segments', network, t('nav.network.interfaces'), '/network/interfaces', 'status.read'],
  ['management', network, t('nav.network.interfaces'), '/network/interfaces', 'status.read'],
  ['dhcp', network, t('nav.network.dhcp'), '/network/dhcp'],
  ['dhcp6', network, t('nav.network.dhcp'), '/network/dhcp'],
  ['dns', network, t('nav.network.dns'), '/network/dns'],
  ['virtualAddresses', network, t('nav.network.virtual_ips'), '/network/virtual-ips'],
  ['nat', firewall, t('nav.firewall.nat'), '/firewall/nat'],
  ['pfblockerng/ipLists', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip'],
  ['pfblockerng/ipFeeds', pfBlockerNG, t('nav.pfblockerng.feeds'), '/pfblockerng/feeds'],
  ['pfblockerng/dnsLists', pfBlockerNG, t('nav.pfblockerng.dns'), '/pfblockerng/dns'],
  ['pfblockerng/dnsFeeds', pfBlockerNG, t('nav.pfblockerng.feeds'), '/pfblockerng/feeds?family=dns'],
  ['pfblockerng/dnsSettings', pfBlockerNG, t('nav.pfblockerng.dns'), '/pfblockerng/dns?tab=settings'],
  ['pfblockerng/policies', pfBlockerNG, t('nav.pfblockerng.policies'), '/pfblockerng/policies'],
  ['pfblockerng/users', pfBlockerNG, t('nav.pfblockerng.users'), '/pfblockerng/users'],
  ['pfblockerng/userGroups', pfBlockerNG, t('nav.pfblockerng.users'), '/pfblockerng/users'],
  ['pfblockerng/credentials', pfBlockerNG, t('nav.pfblockerng.feeds'), '/pfblockerng/feeds?tab=credentials'],
  ['pfblockerng/scripts', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=general'],
  ...['allowedHosts', 'blockPrivateHosts', 'checkText', 'maxFailures', 'proxy', 'scheduledUpdates', 'updateAt']
    .map((setting): Page => [`pfblockerng/ipSettings/${setting}`, pfBlockerNG, t('nav.pfblockerng.general'), '/pfblockerng/general']),
  ...['maxmind', 'countrySource', 'asnSource', 'ipinfoToken', 'ip2locationToken']
    .map((setting): Page => [`pfblockerng/ipSettings/${setting}`, pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=geoip']),
  ['pfblockerng/ipSettings/crowdsec', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=crowdsec'],
  ['pfblockerng/ipSettings/haproxy', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=haproxy'],
  ['pfblockerng/ipSettings/reputation', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=reputation'],
  ['pfblockerng/ipSettings', pfBlockerNG, t('nav.pfblockerng.ip'), '/pfblockerng/ip?tab=general'],
  ['pfblockerng', pfBlockerNG, t('nav.pfblockerng.general'), '/pfblockerng/general'],
  ['vpn/wireguard', vpn, t('nav.vpn.wireguard'), '/vpn/wireguard'],
  ['vpn/ipsec', vpn, t('nav.vpn.ipsec'), '/vpn/ipsec'],
  ['vpn/openvpn', vpn, t('nav.vpn.openvpn'), '/vpn/openvpn'],
  ['upnp', services, t('nav.services.upnp'), '/services/upnp'],
  ['addons', system, t('nav.system.addons'), '/system/addons', 'addons.read'],
  ['metrics', system, t('nav.system.metrics'), '/system/metrics'],
  ['logs', system, t('nav.system.logs'), '/system/logs'],
];

const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined);

// objectNames names the objects on the way to a path, from the outside in: a WireGuard interface, then its peer.
function objectNames(declaration: Record<string, unknown>, parts: string[]) {
  // What a path leads to as an ID is a link or a segment. Theirs are not the names of the diff, which add the ID to a name used twice.
  const named = [declaration.links, declaration.segments].flat() as Array<{ id: string; name: string } | undefined>;
  const nameOf = (id: unknown) => named.find((item) => item?.id === id)?.name;
  const found: string[] = [];
  let node: unknown = declaration;
  for (const part of parts) {
    if (!node || typeof node !== 'object') break;
    const list = Array.isArray(node);
    node = (node as Record<string, unknown>)[part];
    if (!list) continue;
    if (typeof node === 'string') found.push(nameOf(node) ?? '');
    if (!node || typeof node !== 'object') break;
    const item = node as Record<string, unknown>;
    // What is in the settings of an add-on is its own: only its ID is known here.
    if (parts[0] === 'addons') return [text(item.id) ?? ''];
    found.push(text(item.name) ?? nameOf(item.segment) ?? text(item.address) ?? '');
  }
  return found.filter(Boolean);
}

// findingPlace says where the setting is that a finding is about, as the interface calls it, and which page changes it.
// declaration is the configuration that was checked: a path only counts its objects. There is no place for what no page
// has, and no page (to) that these capabilities do not open.
export function findingPlace({ code, path }: Finding, declaration: Record<string, unknown> | undefined, capabilities: string[]) {
  let parts = path.startsWith('/') ? path.slice(1).split('/') : [];
  // These two are about an interface of the firewall: its name, or the file that makes it.
  const device = code === 'WOULD_UNCONFIGURE' ? path : code === 'NETDEV_CHANGE_UNSUPPORTED' ? /-andaru-(.+)\.netdev$/.exec(path)?.[1] : undefined;
  if (device) parts = ['links'];
  const place = pages.find(([part]) => `${parts.join('/')}/`.startsWith(`${part}/`));
  // No page has the hooks of pfBlockerNG.
  if (!place || (parts[0] === 'pfblockerng' && parts[1] === 'hooks')) return undefined;
  const [, group, page, to, need] = place;
  const links = (declaration?.links ?? []) as SavedLink[];
  const names = device ? [links.find((link) => kernelName(link, links) === device)?.name ?? device] : declaration ? objectNames(declaration, parts) : [];
  // The lists and feeds of each family have a tab.
  const [, kind, index] = parts;
  const lists = declaration && (kind === 'ipLists' || kind === 'ipFeeds') ? (declaration.pfblockerng as Record<string, Array<{ family?: string }>> | undefined)?.[kind] : undefined;
  const family = lists?.[Number(index)]?.family;
  return { text: [group, page, ...names].join(' › '), to: need && !capabilities.includes(need) ? undefined : family ? `${to}?family=${family}` : to };
}
