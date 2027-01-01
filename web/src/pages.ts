import { matchPath } from 'react-router';
import { t } from './i18n';

// pageTitles are the application's pages, each with its title.
export const pageTitles: Record<string, string> = {
  '/': t('page.root'),
  '/network/interfaces': t('page.network.interfaces'),
  '/network/dhcp': t('page.network.dhcp'),
  '/network/dns': t('page.network.dns'),
  '/network/virtual-ips': t('page.network.virtual_ips'),
  '/network/routes': t('page.network.routes'),
  '/network/topology': t('page.network.topology'),
  '/network/vlans': t('page.network.vlans'),
  '/network/vlans/flow': t('page.network.vlans.flow'),
  '/network/devices': t('page.network.devices'),
  '/network/clients': t('page.network.clients'),
  '/network/diagnostics': t('page.network.diagnostics'),
  '/diagnostics/traffic-flow': t('page.diagnostics.traffic_flow'),
  '/diagnostics/connections': t('page.diagnostics.connections'),
  '/firewall/rules': t('page.firewall.rules'),
  '/firewall/nat': t('page.firewall.nat'),
  '/firewall/aliases': t('page.firewall.aliases'),
  '/firewall/schedules': t('page.firewall.schedules'),
  '/firewall/zones': t('page.firewall.zones'),
  '/pfblockerng/general': t('page.pfblockerng.general'),
  '/pfblockerng/ip': t('page.pfblockerng.ip'),
  '/pfblockerng/dns': t('page.pfblockerng.dns'),
  '/pfblockerng/policies': t('page.pfblockerng.policies'),
  '/pfblockerng/users': t('page.pfblockerng.users'),
  '/pfblockerng/update': t('page.pfblockerng.update'),
  '/pfblockerng/feeds': t('page.pfblockerng.feeds'),
  '/vpn/wireguard': t('page.vpn.wireguard'),
  '/vpn/ipsec': t('page.vpn.ipsec'),
  '/services/ddns': t('page.services.ddns'),
  '/services/upnp': t('page.services.upnp'),
  '/vpn/openvpn': t('page.vpn.openvpn'),
  '/changes': t('page.changes'),
  '/system/details': t('page.system.details'),
  '/system/certificates': t('page.system.certificates'),
  '/system/addons': t('page.system.addons'),
  '/system/updates': t('page.system.updates'),
  '/system/backups': t('page.system.backups'),
  '/system/metrics': t('page.system.metrics'),
  '/system/notifications': t('page.system.notifications'),
  '/system/users': t('page.system.users'),
  '/system/roles': t('page.system.roles'),
  '/system/tokens': t('page.system.tokens'),
  '/system/audit': t('page.system.audit'),
  '/system/logs': t('page.system.logs'),
  '/system/upgrade': t('page.system.upgrade'),
  '/system/session': t('page.system.session'),
};

// The return path of a sign-in through the provider, which leaves the application: kept for this tab only.
const returnKey = 'andaru.returnPath';

// keepReturnPath remembers the page a person wanted before a sign-in leaves the application. The front page keeps what
// an earlier try remembered: a sign-in that failed comes back there.
export function keepReturnPath() {
  const { pathname, search, hash } = window.location;
  if (pathname === '/') return;
  try {
    sessionStorage.setItem(returnKey, pathname + search + hash);
  } catch {
    // without storage, the sign-in ends on the front page
  }
}

// openReturnPath opens the page remembered, once, when the sign-in ended on the front page: only one of the
// application's own pages, never another site's address.
export function openReturnPath() {
  try {
    const path = sessionStorage.getItem(returnKey);
    sessionStorage.removeItem(returnKey);
    if (!path?.startsWith('/') || window.location.pathname !== '/') return;
    const url = new URL(path, window.location.origin); // as the browser reads it: //host and /\host are another host
    const pages = [...Object.keys(pageTitles), '/system/addons/:slug', '/network/devices/:id'];
    if (url.origin !== window.location.origin || !pages.some((page) => matchPath(page, url.pathname))) return;
    window.history.replaceState(null, '', url.pathname + url.search + url.hash);
  } catch {
    // no storage, or not an address: the front page stays
  }
}
