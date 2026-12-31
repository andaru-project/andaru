import { ApiError, fieldErrors } from './api';
import { parseIpv6Groups, raModeFrom } from './dhcpEdit';
import { t } from './i18n';
import type { BondMode, ConfigBatchOperation, LacpRate, LinkStatus, LldpEmitMode, LldpReceiveMode, OffloadKey, RaConfig, RaMode, RaPriority, SavedLink, SavedObject, Segment, Snapshot, TransmitHashPolicy, VirtualLinkKind } from './types';

export { raModeFrom };

// What the interface panel edits: the link, and the segment that puts a network on it.
export interface InterfaceDraft {
  kind: SavedLink['kind'];
  name: string;
  enabled: boolean;
  mtu: string;
  parent: string;
  vlanId: string;
  pppoeUsername: string;
  pppoePassword: string;
  members: string[];
  bondMode: BondMode | '';
  stp: boolean;
  stpPriority: string;
  forwardDelay: string;
  helloTime: string;
  maxAge: string;
  multicastSnooping: boolean;
  lacpRate: LacpRate | '';
  miiMonitorMs: string;
  transmitHashPolicy: TransmitHashPolicy | '';
  lldp: LldpReceiveMode;
  emitLldp: LldpEmitMode;
  // Only the offloads set: the rest keep the device default.
  offloads: Partial<Record<OffloadKey, boolean>>;
  // Whether the interface carries a network of its own: a segment, with a zone and addressing.
  // A link without one still serves as a VLAN trunk's parent or a bridge member.
  assigned: boolean;
  // Unassigned, whether the segment stays, not bound on this node, rather than being deleted.
  keepUnbound: boolean;
  // Assigned on a link without a segment, the unbound segment it binds; empty for a new one.
  bind: string;
  segmentName: string;
  zone: string;
  newZone: string;
  ipv4Mode: string;
  ipv4Addresses: string;
  ipv4Gateway: string;
  ipv6Mode: string;
  ipv6Addresses: string;
  ipv6Gateway: string;
  ipv6PrefixLength: string;
  ipv6From: string;
  ipv6SubnetId: string;
  raMode: RaMode;
  raPriority: '' | RaPriority;
  raRouterLifetime: string;
  raValidLifetime: string;
  raPreferredLifetime: string;
  raPref64: string;
  raDnsOverride: boolean;
  raDnsServers: string;
  raDnsSearchDomains: string;
  dnsServers: string;
  searchDomains: string;
}

export const bondModes: Array<{ value: BondMode; label: string }> = [
  { value: '802.3ad', label: '802.3ad (LACP)' },
  { value: 'active-backup', label: t('interfaces.bondMode.activeBackup') },
  { value: 'balance-rr', label: t('interfaces.bondMode.balanceRr') },
  { value: 'balance-xor', label: t('interfaces.bondMode.balanceXor') },
  { value: 'broadcast', label: t('interfaces.bondMode.broadcast') },
  { value: 'balance-tlb', label: t('interfaces.bondMode.balanceTlb') },
  { value: 'balance-alb', label: t('interfaces.bondMode.balanceAlb') },
];

export const lacpRates: Array<{ value: '' | LacpRate; label: string }> = [
  { value: '', label: t('interfaces.lacpRate.default') },
  { value: 'slow', label: t('interfaces.lacpRate.slow') },
  { value: 'fast', label: t('interfaces.lacpRate.fast') },
];

export const transmitHashPolicies: Array<{ value: '' | TransmitHashPolicy; label: string }> = [
  { value: '', label: t('interfaces.hashPolicy.default') },
  { value: 'layer2', label: t('interfaces.hashPolicy.layer2') },
  { value: 'layer2+3', label: t('interfaces.hashPolicy.layer23') },
  { value: 'layer3+4', label: t('interfaces.hashPolicy.layer34') },
  { value: 'encap2+3', label: t('interfaces.hashPolicy.encap23') },
  { value: 'encap3+4', label: t('interfaces.hashPolicy.encap34') },
];

export const hashPolicyModes = new Set<BondMode>(['balance-xor', '802.3ad']);

export const lldpReceiveModes: Array<{ value: LldpReceiveMode; label: string }> = [
  { value: 'off', label: t('interfaces.lldp.off') },
  { value: 'receive', label: t('interfaces.lldp.receive') },
  { value: 'routers-only', label: t('interfaces.lldp.routersOnly') },
];

export const lldpEmitModes: Array<{ value: LldpEmitMode; label: string }> = [
  { value: 'off', label: t('interfaces.lldp.off') },
  { value: 'nearest-bridge', label: t('interfaces.lldp.nearestBridge') },
  { value: 'non-tpmr-bridge', label: t('interfaces.lldp.nonTpmrBridge') },
  { value: 'customer-bridge', label: t('interfaces.lldp.customerBridge') },
];

export const offloadOptions: Array<{ key: OffloadKey; label: string }> = [
  { key: 'receiveChecksum', label: t('interfaces.offload.receiveChecksum') },
  { key: 'transmitChecksum', label: t('interfaces.offload.transmitChecksum') },
  { key: 'tcpSegmentation', label: t('interfaces.offload.tcpSegmentation') },
  { key: 'tcp6Segmentation', label: t('interfaces.offload.tcp6Segmentation') },
  { key: 'genericSegmentation', label: t('interfaces.offload.genericSegmentation') },
  { key: 'genericReceive', label: t('interfaces.offload.genericReceive') },
  { key: 'genericReceiveHardware', label: t('interfaces.offload.genericReceiveHardware') },
  { key: 'largeReceive', label: t('interfaces.offload.largeReceive') },
  { key: 'vlanReceiveAcceleration', label: t('interfaces.offload.vlanReceiveAcceleration') },
  { key: 'vlanTransmitAcceleration', label: t('interfaces.offload.vlanTransmitAcceleration') },
  { key: 'vlanReceiveFilter', label: t('interfaces.offload.vlanReceiveFilter') },
  { key: 'ntupleFilter', label: t('interfaces.offload.ntupleFilter') },
];

export const raModes: Array<{ value: RaMode; label: string }> = [
  { value: 'disabled', label: t('interfaces.raMode.disabled') },
  { value: 'unmanaged', label: t('interfaces.raMode.unmanaged') },
  { value: 'assisted', label: t('interfaces.raMode.assisted') },
  { value: 'managed', label: t('interfaces.raMode.managed') },
  { value: 'stateless', label: t('interfaces.raMode.stateless') },
  { value: 'router', label: t('interfaces.raMode.router') },
];

export const raModeDescription: Record<RaMode, string> = {
  disabled: t('interfaces.raMode.disabled.description'),
  unmanaged: t('interfaces.raMode.unmanaged.description'),
  assisted: t('interfaces.raMode.assisted.description'),
  managed: t('interfaces.raMode.managed.description'),
  stateless: t('interfaces.raMode.stateless.description'),
  router: t('interfaces.raMode.router.description'),
};

export const raPriorities: Array<{ value: '' | RaPriority; label: string }> = [
  { value: '', label: t('interfaces.raPriority.default') },
  { value: 'low', label: t('interfaces.raPriority.low') },
  { value: 'medium', label: t('interfaces.raPriority.medium') },
  { value: 'high', label: t('interfaces.raPriority.high') },
];

const knownRaPriorities = new Set<string>(['low', 'medium', 'high']);

export function raPriorityFrom(ra?: RaConfig): '' | RaPriority {
  return ra?.priority && knownRaPriorities.has(ra.priority) ? (ra.priority as RaPriority) : '';
}

const isIpv4Mapped = (groups: string[]) => groups.slice(0, 5).every((g) => g === '0') && groups[5] === 'ffff';

// Matches internal/config/validate.go: masked IPv6 prefix of length 32, 40, 48, 56, 64, or 96 (no whitespace, zone, or IPv4-mapped).
export function validatePref64(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const invalid = t('interfaces.validation.pref64Invalid');
  if (/\s/.test(trimmed) || trimmed.includes('%')) return invalid;
  const slash = trimmed.indexOf('/');
  if (slash <= 0 || trimmed.indexOf('/', slash + 1) !== -1) return invalid;
  const addr = trimmed.slice(0, slash);
  const lenStr = trimmed.slice(slash + 1);
  if (!/^(?:32|40|48|56|64|96)$/.test(lenStr)) return invalid;
  const groups = parseIpv6Groups(addr);
  if (!groups || isIpv4Mapped(groups)) return invalid;
  const bits = Number(lenStr);
  for (let i = 0; i < 8; i += 1) {
    const groupStart = i * 16;
    if (groupStart >= bits) {
      if (parseInt(groups[i], 16) !== 0) return t('interfaces.validation.pref64HostBits');
    } else if (groupStart + 16 > bits) {
      const mask = (1 << (groupStart + 16 - bits)) - 1;
      if ((parseInt(groups[i], 16) & mask) !== 0) return t('interfaces.validation.pref64HostBits');
    }
  }
  return undefined;
}

// Validate RDNSS server list (0..8 unique bare unicast IPv6 addresses, no link-local/loopback/multicast/unspecified/IPv4-mapped).
export function validateRaDnsServers(raw: string): string | undefined {
  const servers = words(raw);
  if (servers.length > 8) return t('interfaces.validation.raDnsTooMany');
  const seen = new Set<string>();
  for (const item of servers) {
    if (item.includes('/') || item.includes('%')) return t('interfaces.validation.raDnsBare');
    const groups = parseIpv6Groups(item);
    if (!groups || isIpv4Mapped(groups)) return t('interfaces.validation.raDnsIpv6');
    const first = parseInt(groups[0], 16);
    const isUnspecified = groups.every((g) => g === '0');
    const isLoopback = groups.slice(0, 7).every((g) => g === '0') && groups[7] === '1';
    if (isUnspecified || isLoopback || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00) {
      return t('interfaces.validation.raDnsUnicast');
    }
    const canonical = groups.join(':');
    if (seen.has(canonical)) return t('interfaces.validation.raDnsDuplicate');
    seen.add(canonical);
  }
  return undefined;
}

export const supportsRouterAdvertisements = (kind: SavedLink['kind'], ipv6Mode: string) =>
  kind !== 'pppoe' && (ipv6Mode === 'static' || ipv6Mode === 'delegated');

// How a segment gets its addresses, in the words the panel and the table use.
export const ipv4Modes = [{ value: 'none', label: t('interfaces.mode.none') }, { value: 'dhcp', label: t('interfaces.mode.dhcp') }, { value: 'static', label: t('interfaces.mode.static') }, { value: 'ppp', label: 'PPP' }];
export const ipv6Modes = [
  { value: 'none', label: t('interfaces.mode.none') }, { value: 'slaac', label: 'SLAAC' }, { value: 'dhcp6', label: t('interfaces.mode.dhcp6') },
  { value: 'static', label: t('interfaces.mode.static') }, { value: 'delegated', label: t('interfaces.mode.delegated') },
];
export const modeLabel = (modes: Array<{ value: string; label: string }>, mode: string) => modes.find((item) => item.value === mode)?.label ?? mode;

// The table's short words for a method; the panel uses the full ones above.
const shortMethod: Record<string, string> = { dhcp: 'DHCP', static: t('interfaces.method.static'), ppp: 'PPP', slaac: 'SLAAC', dhcp6: 'DHCPv6', delegated: t('interfaces.method.delegated') };

export interface AddressLine {
  family: 'IPv4' | 'IPv6';
  method?: string;
  addresses: string[];
  // Saved static addresses the device does not have yet: a change not applied.
  pending: string[];
}

// addressLines pairs each family's saved method with the addresses it has: the live ones, link-local left out,
// and the saved static ones where they differ; with no device on the box, the saved ones alone. A family with no
// method and no address is left out.
// shortcut: addresses compare as written, case aside; an IPv6 address saved in another spelling shows as pending.
export function addressLines(live: LinkStatus | undefined, segment: Segment | undefined): AddressLine[] {
  return (['IPv4', 'IPv6'] as const).flatMap((family) => {
    const saved = segment?.addressing[family === 'IPv4' ? 'ipv4' : 'ipv6'] as { mode: string; addresses?: string[] } | undefined;
    const method = saved && saved.mode !== 'none' ? shortMethod[saved.mode] ?? saved.mode : undefined;
    const fixed = saved?.addresses ?? [];
    const now = (live?.addresses ?? []).filter((item) => item.family === family.toLowerCase() && item.scope !== 'link').map((item) => `${item.address}/${item.prefixLength}`);
    const addresses = live ? now : fixed;
    const pending = live ? fixed.filter((address) => !now.some((item) => item.toLowerCase() === address.toLowerCase())) : [];
    return method || addresses.length > 0 || pending.length > 0 ? [{ family, method, addresses, pending }] : [];
  });
}

// isPort says whether a live link is hardware a saved Ethernet link can name, by its permanent address, as the
// renderer matches it. A VLAN, bridge or veth has a kind of its own, and the loopback is no Ethernet device.
export const isPort = (live?: LinkStatus) => live?.linkType === 'ether' && !live.kind && Boolean(live.permanentAddress);

// The zone option that makes a new zone from the name typed beside it.
export const newZoneOption = '__new';

type Fields = Record<string, unknown>;

const list = (value: unknown) => (Array.isArray(value) ? value.join(', ') : '');
const text = (value: unknown) => (value === undefined ? '' : String(value));
export const words = (raw: string) => raw.split(/[\s,]+/).filter(Boolean);

export interface LinkOption {
  value: string;
  label: string;
}

// selfId and every link that depends directly or transitively on it (via parent or members) cannot become selfId's parent or member without a cycle.
function dependentsOf(links: SavedLink[], selfId: string | undefined): Set<string> {
  const blocked = new Set<string>();
  if (!selfId) return blocked;
  blocked.add(selfId);
  let grew = true;
  while (grew) {
    grew = false;
    for (const item of links) {
      if (blocked.has(item.id)) continue;
      if ((item.parent && blocked.has(item.parent)) || item.members?.some((member) => blocked.has(member))) {
        blocked.add(item.id);
        grew = true;
      }
    }
  }
  return blocked;
}

function withSelectedLinks(options: LinkOption[], selected: string[], links: SavedLink[]): LinkOption[] {
  const byId = new Map(links.map((item) => [item.id, item.name]));
  const present = new Set(options.map((item) => item.value));
  const missing: LinkOption[] = [];
  for (const id of selected) {
    if (!id || present.has(id)) continue;
    present.add(id);
    missing.push({ value: id, label: byId.get(id) ?? id });
  }
  return missing.length > 0 ? [...options, ...missing] : options;
}

// A VLAN parent must be a non-PPPoE link that is not a member of a bridge or bond, and cannot depend on this link.
export function vlanParentOptions(snapshot: Snapshot, selfId: string | undefined, selected: string): LinkOption[] {
  const links = snapshot.value.links;
  const enslaved = new Set(links.flatMap((item) => item.members ?? []));
  const blocked = dependentsOf(links, selfId);
  const options = links
    .filter((item) => item.kind !== 'pppoe' && !enslaved.has(item.id) && !blocked.has(item.id))
    .map((item) => ({ value: item.id, label: item.name }));
  return withSelectedLinks(options, selected ? [selected] : [], links);
}

// Bridge/bond members allow Ethernet/VLAN/bond for bridges (Ethernet only for bonds), cannot already belong to another master,
// cannot carry a segment or child VLAN/PPPoE links, and cannot depend on this link.
export function memberLinkOptions(snapshot: Snapshot, kind: 'bridge' | 'bond', selfId: string | undefined, selected: string[]): LinkOption[] {
  const links = snapshot.value.links;
  const otherMasters = new Set<string>();
  const parents = new Set<string>();
  for (const item of links) {
    if (item.id !== selfId) for (const member of item.members ?? []) otherMasters.add(member);
    if (item.parent) parents.add(item.parent);
  }
  const segmented = new Set(snapshot.value.segments.map((item) => item.link));
  const blocked = dependentsOf(links, selfId);
  const options = links
    .filter((item) => {
      if (blocked.has(item.id)) return false;
      if (kind === 'bond' ? item.kind !== 'ethernet' : item.kind !== 'ethernet' && item.kind !== 'vlan' && item.kind !== 'bond') return false;
      if (otherMasters.has(item.id) || segmented.has(item.id) || parents.has(item.id)) return false;
      return true;
    })
    .map((item) => ({ value: item.id, label: item.name }));
  return withSelectedLinks(options, selected, links);
}

const utf8Encoder = new TextEncoder();
const pppoeCredentialByteLimit = 255;
const controlChars = /\p{Cc}/u;
const utf8ByteLength = (value: string) => utf8Encoder.encode(value).length;

export function validatePppoeUsername(raw: string): string | undefined {
  const username = raw.trim();
  if (!username) return t('interfaces.validation.pppoeUsernameRequired');
  if (controlChars.test(username)) return t('interfaces.validation.usernameControl');
  if (utf8ByteLength(username) > pppoeCredentialByteLimit) return t('interfaces.validation.usernameTooLong', { limit: pppoeCredentialByteLimit });
  return undefined;
}

export function validatePppoePassword(password: string, required: boolean): string | undefined {
  if (required && password.length === 0) return t('interfaces.validation.pppoePasswordRequired');
  if (password.includes('\0')) return t('interfaces.validation.passwordNull');
  if (utf8ByteLength(password) > pppoeCredentialByteLimit) return t('interfaces.validation.passwordTooLong', { limit: pppoeCredentialByteLimit });
  return undefined;
}

export function existingSecretsOf(snapshot: Snapshot | undefined): string[] {
  if (!snapshot) return [];
  const used = snapshot.value.links.flatMap((item) => (item.password?.secret ? [item.password.secret] : []));
  return [...used, ...(snapshot.unusedSecrets ?? [])];
}

// Allocate a collision-free core secret name matching ^[A-Za-z_][A-Za-z0-9_]{0,63}$.
export function nextPppoeSecretName(name: string, existingSecrets: Iterable<string> = []): string {
  const used = new Set(existingSecrets);
  const slug = name.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40).replace(/_+$/, '');
  const base = slug ? `PPPOE_${slug}_PASSWORD` : 'PPPOE_PASSWORD';
  if (!used.has(base)) return base;
  for (let i = 2; ; i += 1) {
    const candidate = `${base}_${i}`;
    if (!used.has(candidate)) return candidate;
  }
}

export function draftOf(link: SavedLink | undefined, segment: Segment | undefined, live: LinkStatus | undefined, newKind?: VirtualLinkKind): InterfaceDraft {
  const kind: SavedLink['kind'] = link?.kind ?? newKind ?? 'ethernet';
  const addressing = (segment?.addressing ?? {}) as Fields;
  const ipv4 = (addressing.ipv4 ?? { mode: kind === 'pppoe' ? 'ppp' : 'none' }) as Fields;
  const ipv6 = (addressing.ipv6 ?? { mode: 'none' }) as Fields;
  const ra = ipv6.ra as RaConfig | undefined;
  const dns = (addressing.dns ?? {}) as Fields;
  return {
    kind,
    name: link?.name ?? live?.name ?? '',
    enabled: link?.enabled ?? true,
    mtu: String(link?.mtu ?? live?.mtu ?? (kind === 'pppoe' ? 1492 : 1500)),
    parent: link?.parent ?? '',
    vlanId: link?.vlanId !== undefined ? String(link.vlanId) : '',
    pppoeUsername: link?.username ?? '',
    pppoePassword: '',
    members: link?.members ? [...link.members] : [],
    bondMode: link?.mode ?? (kind === 'bond' ? '802.3ad' : ''),
    stp: link?.stp ?? false,
    stpPriority: text(link?.stpPriority),
    forwardDelay: text(link?.forwardDelay),
    helloTime: text(link?.helloTime),
    maxAge: text(link?.maxAge),
    multicastSnooping: link?.multicastSnooping ?? true,
    lacpRate: link?.lacpRate ?? '',
    miiMonitorMs: link ? text(link.miiMonitorMs) : kind === 'bond' ? '100' : '',
    transmitHashPolicy: link?.transmitHashPolicy ?? '',
    lldp: link?.lldp ?? 'off',
    emitLldp: link?.emitLldp ?? 'off',
    offloads: { ...link?.offloads },
    assigned: link ? Boolean(segment) : kind !== 'bond',
    keepUnbound: false,
    bind: '',
    segmentName: segment?.name ?? link?.name ?? live?.name ?? '',
    zone: segment?.zone ?? '',
    newZone: '',
    ipv4Mode: text(ipv4.mode),
    ipv4Addresses: list(ipv4.addresses),
    ipv4Gateway: text(ipv4.gateway),
    ipv6Mode: text(ipv6.mode),
    ipv6Addresses: list(ipv6.addresses),
    ipv6Gateway: text(ipv6.gateway),
    ipv6PrefixLength: text(ipv6.requestPrefixLength),
    ipv6From: text(ipv6.from),
    ipv6SubnetId: text(ipv6.subnetId),
    raMode: raModeFrom(ra),
    raPriority: raPriorityFrom(ra),
    raRouterLifetime: text(ra?.routerLifetime),
    raValidLifetime: text(ra?.validLifetime),
    raPreferredLifetime: text(ra?.preferredLifetime),
    raPref64: text(ra?.pref64),
    raDnsOverride: Boolean(ra?.dns),
    raDnsServers: list(ra?.dns?.servers),
    raDnsSearchDomains: list(ra?.dns?.searchDomains),
    dnsServers: list(dns.servers),
    searchDomains: list(dns.searchDomains),
  };
}

// Optional fields are set when filled and left out when empty.
function put(target: Fields, key: string, value: unknown) {
  if (value === '' || value === undefined || (Array.isArray(value) && value.length === 0)) delete target[key];
  else target[key] = value;
}

// An addressing family keeps what the panel does not show (router advertisements, DHCPv6 options) while its mode
// stays; a new mode starts over, keeping only the router advertisements, which IPv6 modes other than none carry.
function family(saved: Fields | undefined, mode: string, keep: string[]): Fields {
  if (saved?.mode === mode) return { ...saved };
  const out: Fields = { mode };
  for (const key of keep) if (saved?.[key] !== undefined) out[key] = saved[key];
  return out;
}

function ipv4Of(draft: InterfaceDraft, saved: Fields | undefined): Fields {
  const out = family(saved, draft.ipv4Mode, []);
  if (draft.ipv4Mode === 'static') {
    put(out, 'addresses', words(draft.ipv4Addresses));
    put(out, 'gateway', draft.ipv4Gateway.trim());
  }
  return out;
}

function ipv6Of(draft: InterfaceDraft, saved: Fields | undefined): Fields {
  const out = family(saved, draft.ipv6Mode, ['ra']);
  const savedRa = saved?.ra as RaConfig | undefined;
  if (supportsRouterAdvertisements(draft.kind, draft.ipv6Mode)) {
    const showPrefixLifetimes = draft.ipv6Mode === 'static' && draft.raMode !== 'router';
    const raUnchanged = draft.raMode === 'disabled'
      ? raModeFrom(savedRa) === 'disabled'
      : draft.raMode === raModeFrom(savedRa)
        && draft.raPriority === raPriorityFrom(savedRa)
        && draft.raRouterLifetime.trim() === text(savedRa?.routerLifetime)
        && (!showPrefixLifetimes || (
          draft.raValidLifetime.trim() === text(savedRa?.validLifetime)
          && draft.raPreferredLifetime.trim() === text(savedRa?.preferredLifetime)
        ))
        && draft.raPref64.trim() === text(savedRa?.pref64)
        && draft.raDnsOverride === Boolean(savedRa?.dns)
        && (!draft.raDnsOverride || (
          same(words(draft.raDnsServers), savedRa?.dns?.servers ?? [])
          && same(words(draft.raDnsSearchDomains), savedRa?.dns?.searchDomains ?? [])
        ));
    if (raUnchanged) {
      if (savedRa) {
        const ra: Fields = { ...(savedRa as Fields) };
        // A delegated prefix's lifetimes are the upstream lease's, and router mode announces no prefixes.
        if (draft.ipv6Mode === 'delegated' || (!showPrefixLifetimes && draft.raMode !== 'disabled')) {
          delete ra.validLifetime;
          delete ra.preferredLifetime;
        }
        out.ra = ra;
      } else {
        delete out.ra;
      }
    } else if (draft.raMode === 'disabled') {
      delete out.ra;
    } else {
      const ra: Fields = { mode: draft.raMode };
      if (draft.raPriority) ra.priority = draft.raPriority;
      putOptionalInt(ra, 'routerLifetime', draft.raRouterLifetime);
      if (showPrefixLifetimes) {
        putOptionalInt(ra, 'validLifetime', draft.raValidLifetime);
        putOptionalInt(ra, 'preferredLifetime', draft.raPreferredLifetime);
      }
      put(ra, 'pref64', draft.raPref64.trim());
      if (draft.raDnsOverride) {
        const raDns: Fields = { servers: words(draft.raDnsServers) };
        put(raDns, 'searchDomains', words(draft.raDnsSearchDomains));
        ra.dns = raDns;
      }
      out.ra = ra;
    }
  } else if (out.ra) {
    const ra: Fields = { ...(out.ra as Fields) };
    // Router advertisements cannot be sent without IPv6, on PPPoE, or on upstream-facing (SLAAC/DHCPv6) segments:
    // turn them off when changing into an unsupported mode (or on none/PPPoE) so active RAs never stay hidden.
    if (draft.ipv6Mode === 'none' || draft.kind === 'pppoe' || saved?.mode !== draft.ipv6Mode) {
      if ('mode' in ra || !('enabled' in ra)) ra.mode = 'disabled';
      if ('enabled' in ra) ra.enabled = false;
    }
    out.ra = ra;
  }
  if (draft.ipv6Mode === 'static') {
    put(out, 'addresses', words(draft.ipv6Addresses));
    put(out, 'gateway', draft.ipv6Gateway.trim());
  } else if (draft.ipv6Mode === 'dhcp6') {
    put(out, 'requestPrefixLength', draft.ipv6PrefixLength.trim() === '' ? undefined : Number(draft.ipv6PrefixLength));
  } else if (draft.ipv6Mode === 'delegated') {
    put(out, 'from', draft.ipv6From);
    put(out, 'subnetId', draft.ipv6SubnetId.trim());
    // Static addresses beside the delegated prefix, such as a unique local one.
    put(out, 'addresses', words(draft.ipv6Addresses));
  }
  return out;
}

// Key order does not make two values differ.
function same(a: unknown, b: unknown): boolean {
  const canonical = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([x], [y]) => x.localeCompare(y)).map(([k, v]) => [k, canonical(v)]));
    return value;
  };
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

function putOptionalDefault<T>(target: Fields, saved: Fields, key: string, value: T, defaultValue: T) {
  if (value !== defaultValue) target[key] = value;
  else if (saved[key] === defaultValue) target[key] = defaultValue;
  else delete target[key];
}

function putOptionalInt(target: Fields, key: string, raw: string) {
  const trimmed = raw.trim();
  if (trimmed === '') delete target[key];
  else target[key] = Number(trimmed);
}

// interfaceOperations is the one batch that makes the configuration say what the panel says: a new zone, the link,
// and its segment created, replaced or deleted. Only what changed is sent, so an unchanged link is not rewritten.
export function interfaceOperations(
  draft: InterfaceDraft,
  link: SavedObject<SavedLink> | undefined,
  segment: SavedObject<Segment> | undefined,
  live: LinkStatus | undefined,
  snapshot?: Snapshot,
): ConfigBatchOperation[] {
  const operations: ConfigBatchOperation[] = [];
  // A PPPoE password is read as its state, not its value: left out of a replace, the engine keeps it.
  const saved: Fields = { ...link?.value };
  delete saved.password;
  const linkValue: Fields = link
    ? { ...saved, name: draft.name.trim(), enabled: draft.enabled, mtu: Number(draft.mtu) }
    : { name: draft.name.trim(), kind: draft.kind, mtu: Number(draft.mtu), enabled: draft.enabled };
  if (!link && draft.kind === 'ethernet') linkValue.permanentMac = (live?.permanentAddress ?? '').toLowerCase();
  if (draft.kind === 'vlan') {
    linkValue.parent = draft.parent;
    linkValue.vlanId = Number(draft.vlanId);
  } else if (draft.kind === 'pppoe') {
    linkValue.parent = draft.parent;
    linkValue.username = draft.pppoeUsername.trim();
    if (!link || draft.pppoePassword !== '') {
      linkValue.password = {
        secret: link?.value.password?.secret || nextPppoeSecretName(draft.name.trim(), existingSecretsOf(snapshot)),
        set: draft.pppoePassword,
        expectedVersion: link?.value.password?.version || '0',
      };
    }
  } else if (draft.kind === 'bridge') {
    linkValue.members = [...draft.members];
    putOptionalDefault(linkValue, saved, 'stp', draft.stp, false);
    if (draft.stp) {
      putOptionalInt(linkValue, 'stpPriority', draft.stpPriority);
      putOptionalInt(linkValue, 'forwardDelay', draft.forwardDelay);
      putOptionalInt(linkValue, 'helloTime', draft.helloTime);
      putOptionalInt(linkValue, 'maxAge', draft.maxAge);
    } else {
      delete linkValue.stpPriority;
      delete linkValue.forwardDelay;
      delete linkValue.helloTime;
      delete linkValue.maxAge;
    }
    putOptionalDefault(linkValue, saved, 'multicastSnooping', draft.multicastSnooping, true);
  } else if (draft.kind === 'bond') {
    linkValue.mode = draft.bondMode;
    linkValue.members = [...draft.members];
    if (draft.bondMode === '802.3ad' && draft.lacpRate) linkValue.lacpRate = draft.lacpRate;
    else delete linkValue.lacpRate;
    if (draft.bondMode && hashPolicyModes.has(draft.bondMode) && draft.transmitHashPolicy) linkValue.transmitHashPolicy = draft.transmitHashPolicy;
    else delete linkValue.transmitHashPolicy;
    putOptionalInt(linkValue, 'miiMonitorMs', draft.miiMonitorMs);
  }
  if (draft.kind === 'ethernet') {
    putOptionalDefault(linkValue, saved, 'lldp', draft.lldp, 'off');
    putOptionalDefault(linkValue, saved, 'emitLldp', draft.emitLldp, 'off');
    if (Object.keys(draft.offloads).length > 0) linkValue.offloads = { ...draft.offloads };
    else delete linkValue.offloads;
  } else {
    delete linkValue.lldp;
    delete linkValue.emitLldp;
    delete linkValue.offloads;
  }
  if (!link) operations.push({ op: 'create', collection: 'links', localId: 'link', value: linkValue });
  else if (!same(linkValue, saved)) operations.push({ op: 'replace', collection: 'links', id: link.value.id, expectedVersion: link.version, value: linkValue });

  // Unassigned, the panel drops the segment it had; one it only chose to bind is left as it is.
  if (!draft.assigned) {
    if (!segment?.value.link) return operations;
    if (draft.keepUnbound) {
      // Not bound on this node: the link and its addressing go, the segment and what names it stay.
      const unbound: Fields = { ...segment.value };
      delete unbound.link;
      delete unbound.addressing;
      operations.push({ op: 'replace', collection: 'segments', id: segment.value.id, expectedVersion: segment.version, value: unbound });
    } else operations.push({ op: 'delete', collection: 'segments', id: segment.value.id, expectedVersion: segment.version });
    return operations;
  }
  let zone = draft.zone;
  if (zone === newZoneOption) {
    operations.push({ op: 'create', collection: 'zones', localId: 'zone', value: { name: draft.newZone.trim() } });
    zone = '@zone';
  }
  const savedAddressing = (segment?.value.addressing ?? {}) as Fields;
  const addressing: Fields = {
    ...savedAddressing,
    ipv4: ipv4Of(draft, savedAddressing.ipv4 as Fields | undefined),
    ipv6: ipv6Of(draft, savedAddressing.ipv6 as Fields | undefined),
  };
  const servers = words(draft.dnsServers);
  if (servers.length === 0) delete addressing.dns;
  else {
    const dns: Fields = { servers };
    put(dns, 'searchDomains', words(draft.searchDomains));
    addressing.dns = dns;
  }
  const segmentValue: Fields = { ...segment?.value, name: draft.segmentName.trim(), link: link?.value.id ?? '@link', zone, addressing };
  if (!segment) operations.push({ op: 'create', collection: 'segments', value: segmentValue });
  else if (!same(segmentValue, segment.value)) operations.push({ op: 'replace', collection: 'segments', id: segment.value.id, expectedVersion: segment.version, value: segmentValue });
  return operations;
}

// removeOperations takes the interface out of the configuration: its segment, then its link.
export function removeOperations(link: SavedObject<SavedLink>, segment: SavedObject<Segment> | undefined): ConfigBatchOperation[] {
  return [
    ...(segment ? [{ op: 'delete' as const, collection: 'segments', id: segment.value.id, expectedVersion: segment.version }] : []),
    { op: 'delete', collection: 'links', id: link.value.id, expectedVersion: link.version },
  ];
}

// The panel's field for each part of an object the engine may refuse, by the object's collection; the first match wins.
const fieldOf: Record<string, Array<[RegExp, string]>> = {
  zones: [[/^\/name/, 'newZone']],
  links: [
    [/^\/name/, 'name'],
    [/^\/mtu/, 'mtu'],
    [/^\/parent/, 'parent'],
    [/^\/vlanId/, 'vlanId'],
    [/^\/username(\/|$)/, 'pppoeUsername'],
    [/^\/password(\/|$)/, 'pppoePassword'],
    [/^\/members/, 'members'],
    [/^\/mode/, 'bondMode'],
    [/^\/stpPriority(\/|$)/, 'stpPriority'],
    [/^\/forwardDelay(\/|$)/, 'forwardDelay'],
    [/^\/helloTime(\/|$)/, 'helloTime'],
    [/^\/maxAge(\/|$)/, 'maxAge'],
    [/^\/stp(\/|$)/, 'stp'],
    [/^\/multicastSnooping(\/|$)/, 'multicastSnooping'],
    [/^\/lacpRate(\/|$)/, 'lacpRate'],
    [/^\/miiMonitorMs(\/|$)/, 'miiMonitorMs'],
    [/^\/transmitHashPolicy(\/|$)/, 'transmitHashPolicy'],
    [/^\/lldp(\/|$)/, 'lldp'],
    [/^\/emitLldp(\/|$)/, 'emitLldp'],
    [/^\/offloads(\/|$)/, 'offloads'],
  ],
  segments: [
    [/^\/name/, 'segmentName'], [/^\/zone/, 'zone'],
    [/^\/addressing\/ipv4\/addresses/, 'ipv4Addresses'], [/^\/addressing\/ipv4\/gateway/, 'ipv4Gateway'], [/^\/addressing\/ipv4/, 'ipv4'],
    [/^\/addressing\/ipv6\/addresses/, 'ipv6Addresses'], [/^\/addressing\/ipv6\/gateway/, 'ipv6Gateway'], [/^\/addressing\/ipv6\/requestPrefixLength/, 'ipv6PrefixLength'],
    [/^\/addressing\/ipv6\/from/, 'ipv6From'], [/^\/addressing\/ipv6\/subnetId/, 'ipv6SubnetId'],
    [/^\/addressing\/ipv6\/ra\/priority(\/|$)/, 'raPriority'],
    [/^\/addressing\/ipv6\/ra\/routerLifetime(\/|$)/, 'raRouterLifetime'],
    [/^\/addressing\/ipv6\/ra\/validLifetime(\/|$)/, 'raValidLifetime'],
    [/^\/addressing\/ipv6\/ra\/preferredLifetime(\/|$)/, 'raPreferredLifetime'],
    [/^\/addressing\/ipv6\/ra\/pref64(\/|$)/, 'raPref64'],
    [/^\/addressing\/ipv6\/ra\/dns\/searchDomains(\/|$)/, 'raDnsSearchDomains'],
    [/^\/addressing\/ipv6\/ra\/dns(\/|$)/, 'raDnsServers'],
    [/^\/addressing\/ipv6\/ra(\/|$)/, 'raMode'],
    [/^\/addressing\/ipv6/, 'ipv6'],
    [/^\/addressing\/dns\/searchDomains/, 'searchDomains'], [/^\/addressing\/dns/, 'dns'],
  ],
};

const outsideServed = 'config.dhcp.outsideServed';

// serversLeftBehind is an engine refusal with one detail for each DHCP server that a new primary address leaves behind,
// rather than one for each of its ranges and leases, and whether there is such a server.
export function serversLeftBehind(error: unknown): { error: unknown; behind: boolean } {
  if (!(error instanceof ApiError)) return { error, behind: false };
  const servers = new Set<string>();
  const details = error.details.filter((d) => {
    const server = d.path?.split('/', 3).join('/') ?? '';
    return d.key !== outsideServed || (!servers.has(server) && servers.add(server));
  });
  return { error: new ApiError(error.status, error.code, error.message, details, error.findings, error.collection), behind: servers.size > 0 };
}

// interfaceErrors puts each of the engine's refusals of a batch beside its field; the rest go above the form.
export function interfaceErrors(error: unknown, operations: ConfigBatchOperation[]) {
  return fieldErrors(error, (path) => {
    const match = /^\/operations\/(\d+)\/value(\/.*)?$/.exec(path);
    const fields = match ? fieldOf[operations[Number(match[1])]?.collection] : undefined;
    return fields?.find(([pattern]) => pattern.test(match?.[2] ?? ''))?.[1] ?? '';
  });
}

const raErrorKeys = new Set(['raMode', 'raPriority', 'raRouterLifetime', 'raValidLifetime', 'raPreferredLifetime', 'raPref64', 'raDnsServers', 'raDnsSearchDomains']);

// Fold errors targeting RA fields that are not currently rendered into the top banner ("") so refusals are never swallowed.
export function foldHiddenRaErrors(fields: Map<string, string>, draft: InterfaceDraft): Map<string, string> {
  const showRa = draft.assigned && supportsRouterAdvertisements(draft.kind, draft.ipv6Mode);
  const showOptions = showRa && draft.raMode !== 'disabled';
  const showLifetimes = showOptions && draft.ipv6Mode === 'static' && draft.raMode !== 'router';
  const showDns = showOptions && draft.raDnsOverride;
  const visible = new Set<string>();
  if (showRa) visible.add('raMode');
  if (showOptions) {
    visible.add('raPriority');
    visible.add('raRouterLifetime');
    visible.add('raPref64');
  }
  if (showLifetimes) {
    visible.add('raValidLifetime');
    visible.add('raPreferredLifetime');
  }
  if (showDns) {
    visible.add('raDnsServers');
    visible.add('raDnsSearchDomains');
  }
  const out = new Map<string, string>();
  const hidden: string[] = [];
  for (const [key, message] of fields) {
    if (raErrorKeys.has(key) && !visible.has(key)) hidden.push(message);
    else out.set(key, message);
  }
  if (hidden.length > 0) {
    const existing = out.get('');
    out.set('', existing ? [existing, ...hidden].join(' ') : hidden.join(' '));
  }
  return out;
}
