import { parseAddressLiteralValue, parsePortLiteralValue } from './aliasLiteral';
import { parseIpv6Groups } from './dhcpEdit';
import { t } from './i18n';
import { parsePortSpan } from './natEdit';
import { firewallZone, type AddressAlias, type Lease6, type LinkStatus, type PortAlias, type PortForward, type PrefixView, type RuleSide, type SavedLink, type Segment, type Snapshot } from './types';
import { kernelName } from './zones';

export type TrafficProtocol = 'tcp' | 'udp' | 'icmp' | 'icmpv6';
export type StepStage = 'ingress' | 'prerouting' | 'routing' | 'filter' | 'postrouting' | 'verdict';
export type StepOutcome = 'pass' | 'transform' | 'accept' | 'drop' | 'reject' | 'info' | 'warn';
export type FlowVerdict = 'accept' | 'drop' | 'reject' | 'no_route';

export interface TrafficProbe {
  ingressSegmentId: string;
  protocol: TrafficProtocol;
  srcIp: string;
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
  icmpType?: string;
}

export interface DecidingRef {
  label: string;
  to: string;
}

export interface FlowStep {
  stage: StepStage;
  title: string;
  summary: string;
  outcome: StepOutcome;
  decidedBy?: DecidingRef;
  zone?: { name: string; color?: string };
  isFirewall?: boolean;
  detail?: string;
}

export interface TrafficSimulation {
  verdict: FlowVerdict;
  verdictLabel: string;
  chain: 'input' | 'forward' | 'none';
  originalTuple: string;
  finalTuple: string;
  decidedBy?: DecidingRef;
  warnings: string[];
  steps: FlowStep[];
}

export interface ParsedIp {
  family: 4 | 6;
  value: bigint;
  canonical: string;
}

export interface ParsedPrefix {
  family: 4 | 6;
  ip: ParsedIp;
  network: bigint;
  mask: bigint;
  bits: number;
  raw: string;
}

const ipv4Max = (1n << 32n) - 1n;
const ipv6Max = (1n << 128n) - 1n;

export function parseIp(raw: string): ParsedIp | null {
  const s = raw.trim();
  if (!s || s.includes('/') || s.includes('%')) return null;
  if (!s.includes(':')) {
    const parts = s.split('.');
    if (parts.length !== 4) return null;
    let value = 0n;
    for (const part of parts) {
      if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
      const n = Number(part);
      if (n > 255) return null;
      value = (value << 8n) | BigInt(n);
    }
    return { family: 4, value, canonical: s };
  }
  const groups = parseIpv6Groups(s);
  if (!groups) return null;
  if (groups.slice(0, 5).every((g) => g === '0') && groups[5] === 'ffff') return null;
  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return { family: 6, value, canonical: formatIpv6(groups) };
}

function formatIpv6(groups: string[]): string {
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') { i += 1; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j += 1;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestStart < 0) return groups.join(':');
  return `${groups.slice(0, bestStart).join(':')}::${groups.slice(bestStart + bestLen).join(':')}`;
}

export function formatIp(family: 4 | 6, value: bigint): string {
  if (family === 4) {
    return [
      Number((value >> 24n) & 0xffn),
      Number((value >> 16n) & 0xffn),
      Number((value >> 8n) & 0xffn),
      Number(value & 0xffn),
    ].join('.');
  }
  const groups: string[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((value >> shift) & 0xffffn).toString(16));
  }
  return formatIpv6(groups);
}

export function parsePrefix(raw: string): ParsedPrefix | null {
  const s = raw.trim();
  if (!s || /\s/.test(s)) return null;
  const slash = s.indexOf('/');
  if (slash < 0) {
    const ip = parseIp(s);
    if (!ip) return null;
    const mask = ip.family === 4 ? ipv4Max : ipv6Max;
    return { family: ip.family, ip, network: ip.value, mask, bits: ip.family === 4 ? 32 : 128, raw: s };
  }
  const ip = parseIp(s.slice(0, slash));
  const lenStr = s.slice(slash + 1);
  if (!ip || !/^(?:0|[1-9]\d{0,2})$/.test(lenStr)) return null;
  const bits = Number(lenStr);
  const maxBits = ip.family === 4 ? 32 : 128;
  if (bits > maxBits) return null;
  const full = ip.family === 4 ? ipv4Max : ipv6Max;
  const mask = bits === 0 ? 0n : (full << BigInt(maxBits - bits)) & full;
  return { family: ip.family, ip, network: ip.value & mask, mask, bits, raw: s };
}

export function prefixContains(prefix: ParsedPrefix, ip: ParsedIp): boolean {
  return prefix.family === ip.family && (ip.value & prefix.mask) === prefix.network;
}

function isLinkLocalIpv6(ip: ParsedIp): boolean {
  return ip.family === 6 && ((ip.value >> 118n) & 0x3ffn) === 0x3fan; // fe80::/10
}

function isLinkLocalMulticast(ip: ParsedIp): boolean {
  if (ip.family === 4) return ((ip.value >> 8n) & 0xffffffn) === 0xe00000n; // 224.0.0.0/24
  return ((ip.value >> 112n) & 0xffffn) === 0xff02n; // ff02::/16
}

function isBroadcastOrMulticast(ip: ParsedIp, enabledPrefixes: ParsedPrefix[]): boolean {
  if (ip.family === 4) {
    if (ip.value === ipv4Max) return true; // 255.255.255.255
    if (((ip.value >> 24n) & 0xf0n) === 0xe0n) return true; // 224.0.0.0/4
    for (const p of enabledPrefixes) {
      if (p.family !== 4 || p.bits > 30) continue;
      const bcast = p.network | ((1n << BigInt(32 - p.bits)) - 1n);
      if (ip.value === bcast) return true;
    }
    return false;
  }
  return ((ip.value >> 120n) & 0xffn) === 0xffn; // ff00::/8
}

// Walk parent links (vlan/pppoe) with cycle guard to mirror internal/render/resolve.go usability.
function isLinkUsable(linkId: string, linksById: Map<string, SavedLink>, visited = new Set<string>()): boolean {
  if (visited.has(linkId)) return false;
  visited.add(linkId);
  const link = linksById.get(linkId);
  if (!link || !link.enabled) return false;
  if ((link.kind === 'vlan' || link.kind === 'pppoe') && link.parent) {
    return isLinkUsable(link.parent, linksById, visited);
  }
  return true;
}

export function isUplink(segment: Segment, linksById: Map<string, SavedLink>): boolean {
  const link = linksById.get(segment.link);
  return Boolean(segment.addressing.ipv4.gateway) || segment.addressing.ipv4.mode === 'dhcp' || link?.kind === 'pppoe';
}

// Mirrors internal/render/pppoe.go (only emits defaultroute when ipv4.mode === 'ppp', and noip when 'none').
function isIpv4DefaultRoute(segment: Segment, linksById: Map<string, SavedLink>): boolean {
  const link = linksById.get(segment.link);
  if (link?.kind === 'pppoe') return segment.addressing.ipv4.mode === 'ppp';
  return Boolean(segment.addressing.ipv4.gateway) || segment.addressing.ipv4.mode === 'dhcp';
}

export function isIpv6Uplink(segment: Segment): boolean {
  return Boolean(segment.addressing.ipv6.gateway) || segment.addressing.ipv6.mode === 'slaac' || segment.addressing.ipv6.mode === 'dhcp6';
}

const virtualKernelKind: Record<string, string> = { vlan: 'vlan', bridge: 'bridge', bond: 'bond', pppoe: 'ppp' };

// Match a saved link to its live LinkStatus by unique permanent MAC (Ethernet) or derived kernel name + kind (virtual links).
export function findLiveLink(link: SavedLink | undefined, liveLinks: LinkStatus[]): LinkStatus | undefined {
  if (!link) return undefined;
  if (link.kind === 'ethernet') {
    if (link.permanentMac) {
      const targetMac = link.permanentMac.toLowerCase();
      const matches = liveLinks.filter((l) => l.linkType === 'ether' && !l.kind && (l.permanentAddress ?? l.linkAddress)?.toLowerCase() === targetMac);
      return matches.length === 1 ? matches[0] : undefined;
    }
    return liveLinks.find((l) => l.name === link.name);
  }
  const derived = kernelName(link, new Map());
  const expectedKind = virtualKernelKind[link.kind];
  return derived ? liveLinks.find((l) => l.name === derived && (!expectedKind || l.kind === expectedKind)) : undefined;
}

// Place a delegated IPv6 subnet/pool inside base (mirrors internal/delegation/delegation.go:Place).
function placeIpv6Prefix(base: ParsedPrefix, id: bigint, length: number): ParsedPrefix | null {
  if (base.family !== 6) return null;
  const free = length - base.bits;
  if (free < 0 || length > 64 || id < 0n || (free < 64 && (id >> BigInt(free)) !== 0n)) {
    return null;
  }
  const high = (base.network >> 64n) | (free > 0 ? (id << BigInt(64 - length)) : 0n);
  const value = high << 64n;
  const mask = length === 0 ? 0n : (ipv6Max << BigInt(128 - length)) & ipv6Max;
  const canonical = formatIp(6, value);
  return {
    family: 6,
    ip: { family: 6, value, canonical },
    network: value & mask,
    mask,
    bits: length,
    raw: `${canonical}/${length}`,
  };
}

function aliasHasFamily(aliasId: string, family: 4 | 6, byId: Map<string, Partial<AddressAlias> & { id: string; name: string }>, seen = new Set<string>()): boolean {
  if (seen.has(aliasId)) return false;
  seen.add(aliasId);
  const alias = byId.get(aliasId);
  if (!alias) {
    return parseAddressLiteralValue(aliasId)?.family === family;
  }
  switch (alias.kind) {
    case 'host':
      return parseIp(alias.address ?? '')?.family === family;
    case 'network':
      return parsePrefix(alias.prefix ?? '')?.family === family;
    case 'range':
      return parseIp(alias.first ?? '')?.family === family;
    case 'group':
      return (alias.members ?? []).some((m) => aliasHasFamily(m, family, byId, seen));
    default:
      return false;
  }
}

function matchesAddressAlias(aliasId: string, ip: ParsedIp, byId: Map<string, Partial<AddressAlias> & { id: string; name: string }>, seen = new Set<string>()): boolean {
  if (seen.has(aliasId)) return false;
  seen.add(aliasId);
  const alias = byId.get(aliasId);
  if (!alias) {
    const lit = parseAddressLiteralValue(aliasId);
    if (!lit || lit.family !== ip.family) return false;
    if (lit.kind === 'host') return lit.value === ip.value;
    if (lit.kind === 'network') return (ip.value & lit.mask) === lit.network;
    return ip.value >= lit.first && ip.value <= lit.last;
  }
  switch (alias.kind) {
    case 'host': {
      const host = parseIp(alias.address ?? '');
      return host !== null && host.family === ip.family && host.value === ip.value;
    }
    case 'network': {
      const prefix = parsePrefix(alias.prefix ?? '');
      return prefix !== null && prefixContains(prefix, ip);
    }
    case 'range': {
      const first = parseIp(alias.first ?? '');
      const last = parseIp(alias.last ?? '');
      return first !== null && last !== null && first.family === ip.family && last.family === ip.family && ip.value >= first.value && ip.value <= last.value;
    }
    case 'group':
      return (alias.members ?? []).some((m) => matchesAddressAlias(m, ip, byId, seen));
    default:
      return false;
  }
}

function matchesAddressList(
  refs: string[],
  negated: boolean,
  ip: ParsedIp,
  byId: Map<string, Partial<AddressAlias> & { id: string; name: string }>,
): boolean {
  if (refs.length === 0) return true;
  if (negated) {
    const sameFamily = refs.filter((id) => aliasHasFamily(id, ip.family, byId));
    if (sameFamily.length === 0) return true;
    return sameFamily.every((id) => !matchesAddressAlias(id, ip, byId));
  }
  return refs.some((id) => matchesAddressAlias(id, ip, byId));
}

function matchesPortAlias(
  aliasId: string,
  protocol: TrafficProtocol,
  dstPort: number | undefined,
  icmpType: string | undefined,
  byId: Map<string, Partial<PortAlias> & { id: string; name: string }>,
  seen = new Set<string>(),
): boolean {
  if (seen.has(aliasId)) return false;
  seen.add(aliasId);
  const alias: Partial<PortAlias> | undefined = byId.get(aliasId) ?? parsePortLiteralValue(aliasId) ?? undefined;
  if (!alias) return false;
  if (alias.protocol === 'group') {
    return (alias.members ?? []).some((m) => matchesPortAlias(m, protocol, dstPort, icmpType, byId, seen));
  }
  if (alias.protocol !== protocol) return false;
  if (protocol === 'tcp' || protocol === 'udp') {
    if (dstPort === undefined) return false;
    return (alias.ports ?? []).some((entry) => {
      const span = parsePortSpan(entry);
      return span !== null && dstPort >= span.first && dstPort <= span.last;
    });
  }
  const types = alias.types ?? [];
  if (types.length === 0) return true;
  if (!icmpType) return false;
  return types.includes(icmpType.trim().toLowerCase());
}

function formatEndpoint(ip: ParsedIp, port?: number): string {
  if (port === undefined) return ip.canonical;
  return ip.family === 6 ? `[${ip.canonical}]:${port}` : `${ip.canonical}:${port}`;
}

function formatTuple(proto: TrafficProtocol, src: ParsedIp, srcPort: number | undefined, dst: ParsedIp, dstPort: number | undefined, icmpType?: string): string {
  const base = `${proto.toUpperCase()} ${formatEndpoint(src, srcPort)} → ${formatEndpoint(dst, dstPort)}`;
  return (proto === 'icmp' || proto === 'icmpv6') && icmpType ? `${base} (${icmpType})` : base;
}

function matchesRuleSide(
  side: RuleSide,
  zoneId: string,
  ip: ParsedIp,
  isInputTo: boolean,
  addressesById: Map<string, Partial<AddressAlias> & { id: string; name: string }>,
): boolean {
  if (!isInputTo && side.zones.length > 0 && !side.zones.includes(zoneId)) return false;
  return matchesAddressList(side.addresses, Boolean(side.not), ip, addressesById);
}

// Shared 1:1 NAT matcher for inbound DNAT and outbound SNAT (matching internal/render/nat.go:258-326).
function matchOneToOne(
  entries: NonNullable<NonNullable<Snapshot['value']['nat']>['oneToOne']>,
  direction: 'inbound' | 'outbound',
  zoneId: string,
  allowReflection: boolean,
  translatedIp: ParsedIp,
  peerIp: ParsedIp,
  addressesById: Map<string, Partial<AddressAlias> & { id: string; name: string }>,
): { index: number; name: string; mappedIp: ParsedIp; reflected: boolean } | undefined {
  if (translatedIp.family !== 4) return undefined;
  const excludedByZone = new Map<string, ParsedPrefix[]>();
  for (let i = 0; i < entries.length; i += 1) {
    const o = entries[i];
    if (!o.enabled) continue;
    const internal = parsePrefix(o.internal);
    if (!internal || internal.family !== 4) continue;
    if (o.noBinat) {
      excludedByZone.set(o.zone, [...(excludedByZone.get(o.zone) ?? []), internal]);
      continue;
    }
    const external = parsePrefix(o.external ?? '');
    if (!external || external.family !== 4 || external.bits !== internal.bits) continue;

    const normalZone = o.zone === zoneId;
    const reflectZone = direction === 'inbound' && Boolean(o.reflection) && allowReflection;
    if (!normalZone && !reflectZone) continue;
    if (!matchesAddressList(o.destination, Boolean(o.destinationNegated), peerIp, addressesById)) continue;

    const fromPrefix = direction === 'inbound' ? external : internal;
    const toPrefix = direction === 'inbound' ? internal : external;
    if (!prefixContains(fromPrefix, translatedIp)) continue;

    const mappedVal = toPrefix.network + (translatedIp.value - fromPrefix.network);
    const mappedIp: ParsedIp = { family: 4, value: mappedVal, canonical: formatIp(4, mappedVal) };
    const internalIp = direction === 'inbound' ? mappedIp : translatedIp;
    if ((excludedByZone.get(o.zone) ?? []).some((x) => prefixContains(x, internalIp))) continue;

    return { index: i, name: o.name, mappedIp, reflected: !normalZone && reflectZone };
  }
  return undefined;
}

export function validateProbe(probe: TrafficProbe, snapshot: Snapshot['value']): Map<string, string> {
  const errors = new Map<string, string>();
  if (!probe.ingressSegmentId || !snapshot.segments.some((s) => s.id === probe.ingressSegmentId)) {
    errors.set('ingressSegmentId', t('traffic.error.ingress'));
  }
  const src = parseIp(probe.srcIp);
  const dst = parseIp(probe.dstIp);
  if (!src) errors.set('srcIp', t('traffic.error.srcIp'));
  if (!dst) errors.set('dstIp', t('traffic.error.dstIp'));
  if (src && dst && src.family !== dst.family) {
    errors.set('dstIp', t('traffic.error.family', { family: src.family }));
  }
  if (probe.protocol === 'icmp' && ((src && src.family !== 4) || (dst && dst.family !== 4))) {
    errors.set('protocol', t('traffic.error.icmp'));
  }
  if (probe.protocol === 'icmpv6' && ((src && src.family !== 6) || (dst && dst.family !== 6))) {
    errors.set('protocol', t('traffic.error.icmpv6'));
  }
  if (probe.protocol === 'tcp' || probe.protocol === 'udp') {
    if (probe.srcPort !== undefined && (!Number.isInteger(probe.srcPort) || probe.srcPort < 1 || probe.srcPort > 65535)) {
      errors.set('srcPort', t('traffic.error.srcPort'));
    }
    if (probe.dstPort === undefined || !Number.isInteger(probe.dstPort) || probe.dstPort < 1 || probe.dstPort > 65535) {
      errors.set('dstPort', t('traffic.error.dstPort'));
    }
  }
  return errors;
}

const ndpTypes = new Set(['nd-neighbor-solicit', 'nd-neighbor-advert', 'nd-router-solicit', 'nd-router-advert']);
// webInterfacePort is where andaru-web listens on the management addresses (internal/render/web.go).
const webInterfacePort = 8443;
const mldTypes = new Set(['mld-listener-query', 'mld-listener-report', 'mld-listener-done', 'mld2-listener-report']);

interface LocalOwner {
  label: string;
  to: string;
  segmentId?: string;
  isVirtual: boolean;
  linkLocal?: boolean;
}

interface FilterDecision {
  verdict: 'accept' | 'drop' | 'reject';
  decidedBy: DecidingRef;
  summary: string;
  outcome: StepOutcome;
  logged: boolean;
  rejectTcpReset: boolean;
}

function evaluateFilter(params: {
  chain: 'input' | 'forward';
  hasManagement: boolean;
  probe: TrafficProbe;
  srcIp: ParsedIp;
  srcPort?: number;
  effectiveDstIp: ParsedIp;
  effectiveDstPort?: number;
  icmpType?: string;
  ingressSegment: Segment;
  egressZoneId?: string;
  matchedPortForward?: { pf: PortForward; index: number; isLocalTarget: boolean };
  snapshot: Snapshot['value'];
  linksById: Map<string, SavedLink>;
  addressesById: Map<string, Partial<AddressAlias> & { id: string; name: string }>;
  portsById: Map<string, Partial<PortAlias> & { id: string; name: string }>;
}): FilterDecision {
  const {
    chain, hasManagement, probe, srcIp, srcPort, effectiveDstIp, effectiveDstPort, icmpType,
    ingressSegment, egressZoneId, matchedPortForward, snapshot, linksById, addressesById, portsById,
  } = params;

  if (!hasManagement) {
    if (chain === 'forward') {
      return {
        verdict: 'drop',
        decidedBy: { label: t('traffic.ref.noManagement'), to: '/network/interfaces' },
        summary: t('traffic.filter.noManagementForward'),
        outcome: 'drop',
        logged: false,
        rejectTcpReset: false,
      };
    }
    return {
      verdict: 'accept',
      decidedBy: { label: t('traffic.ref.noManagement'), to: '/network/interfaces' },
      summary: t('traffic.filter.noManagementInput'),
      outcome: 'warn',
      logged: false,
      rejectTcpReset: false,
    };
  }

  const fixedRulesRef: DecidingRef = { label: t('traffic.ref.fixedRules'), to: '/firewall/rules' };
  const ingressUsable = isLinkUsable(ingressSegment.link, linksById);

  // 4a: Fixed input rules (internal/render/nft.go:87-120)
  if (chain === 'input') {
    if (probe.protocol === 'icmpv6' && icmpType && ndpTypes.has(icmpType)) {
      return { verdict: 'accept', decidedBy: fixedRulesRef, summary: t('traffic.filter.ndp', { type: icmpType }), outcome: 'accept', logged: false, rejectTcpReset: false };
    }
    if (probe.protocol === 'udp' && isLinkLocalIpv6(srcIp) && srcPort === 547 && effectiveDstPort === 546) {
      return { verdict: 'accept', decidedBy: fixedRulesRef, summary: t('traffic.filter.dhcp6Client'), outcome: 'accept', logged: false, rejectTcpReset: false };
    }
    if (probe.protocol === 'icmpv6' && isLinkLocalIpv6(srcIp) && icmpType && mldTypes.has(icmpType)) {
      return { verdict: 'accept', decidedBy: fixedRulesRef, summary: t('traffic.filter.mld', { type: icmpType }), outcome: 'accept', logged: false, rejectTcpReset: false };
    }
    const servesDhcp4 = ingressUsable
      && ingressSegment.addressing.ipv4.mode === 'static'
      && (ingressSegment.addressing.ipv4.addresses?.length ?? 0) > 0
      && (snapshot.dhcp ?? []).some((e) => e.segment === ingressSegment.id);
    if (probe.protocol === 'udp' && srcPort === 68 && effectiveDstPort === 67 && servesDhcp4) {
      return {
        verdict: 'accept',
        decidedBy: { label: t('traffic.ref.dhcp4', { segment: ingressSegment.name }), to: '/network/dhcp' },
        summary: t('traffic.filter.dhcp4', { segment: ingressSegment.name }),
        outcome: 'accept',
        logged: false,
        rejectTcpReset: false,
      };
    }
    const hasStatic64 = ingressSegment.addressing.ipv6.mode === 'static'
      && (ingressSegment.addressing.ipv6.addresses ?? []).some((raw) => {
        const p = parsePrefix(raw);
        return p !== null && p.family === 6 && p.bits === 64 && !isLinkLocalIpv6(p.ip);
      });
    const delegatedSource = ingressSegment.addressing.ipv6.mode === 'delegated' && ingressSegment.addressing.ipv6.from
      ? snapshot.segments.find((s) => s.id === ingressSegment.addressing.ipv6.from)
      : undefined;
    const hasDelegated = Boolean(delegatedSource && isLinkUsable(delegatedSource.link, linksById));
    const servesDhcp6 = ingressUsable && (hasStatic64 || hasDelegated) && (snapshot.dhcp6 ?? []).some((e) => e.segment === ingressSegment.id);
    if (probe.protocol === 'udp' && isLinkLocalIpv6(srcIp) && srcPort === 546 && effectiveDstPort === 547 && servesDhcp6) {
      return {
        verdict: 'accept',
        decidedBy: { label: t('traffic.ref.dhcp6', { segment: ingressSegment.name }), to: '/network/dhcp' },
        summary: t('traffic.filter.dhcp6', { segment: ingressSegment.name }),
        outcome: 'accept',
        logged: false,
        rejectTcpReset: false,
      };
    }
    const management = snapshot.management;
    const managementSegment = management && snapshot.segments.find((s) => s.id === management.segment);
    const webAddresses = managementSegment?.addressing.ipv4.mode === 'static' ? (managementSegment.addressing.ipv4.addresses ?? []) : [];
    const sources = management?.allowedSources ?? [];
    // With allowed sources, the web interface's recovery listeners are closed to other sources too (nft.go): each
    // usable recovery segment's first address that is not IPv6 link-local, IPv4 first.
    const recoveryAddresses = sources.length === 0 ? [] : (management?.recoverySegments ?? []).flatMap((id) => {
      const s = snapshot.segments.find((x) => x.id === id);
      if (!s || !isLinkUsable(s.link, linksById)) return [];
      const first = [...(s.addressing.ipv4.addresses ?? []), ...(s.addressing.ipv6.addresses ?? [])].find((raw) => {
        const p = parsePrefix(raw);
        return p !== null && !(p.family === 6 && isLinkLocalIpv6(p.ip));
      });
      return first ? [first] : [];
    });
    // The management zones' interfaces answer as the management segment does; the web interface listens on the
    // addresses they hold, of which the configuration knows its segments' (an add-on's tunnel's are learnt at runtime).
    const managementZones = management?.zones ?? [];
    const zoneAddresses = webAddresses.length === 0 ? [] : snapshot.segments
      .filter((s) => managementZones.includes(s.zone) && isLinkUsable(s.link, linksById))
      .flatMap((s) => [...(s.addressing.ipv4.addresses ?? []), ...(s.addressing.ipv6.addresses ?? [])])
      .filter((raw) => {
        const p = parsePrefix(raw);
        return p !== null && !(p.family === 6 && isLinkLocalIpv6(p.ip));
      });
    const listeners = [...webAddresses, ...recoveryAddresses, ...zoneAddresses];
    if (management && managementSegment && probe.protocol === 'tcp' && (effectiveDstPort === 22 || (effectiveDstPort === webInterfacePort && listeners.length > 0))) {
      // Allowed sources narrow management for every rule, on every interface: SSH listens on every address, the web
      // interface on the management segment's static IPv4 addresses and the recovery segments' addresses. Without
      // them, every host on the management segment may manage, and a rule may open management to others.
      const onManagement = (management.segment === ingressSegment.id || managementZones.includes(ingressSegment.zone)) && (effectiveDstPort === 22 || webAddresses.length > 0);
      const allowed = matchesAddressList(sources, false, srcIp, addressesById);
      const toListener = effectiveDstPort === 22 || listeners.some((raw) => {
        const p = parsePrefix(raw);
        return p !== null && p.family === effectiveDstIp.family && p.ip.value === effectiveDstIp.value;
      });
      if (sources.length > 0 ? (onManagement && allowed) || (toListener && !allowed) : onManagement) {
        return {
          verdict: allowed ? 'accept' : 'drop',
          decidedBy: { label: t('traffic.ref.management', { segment: managementSegment.name }), to: '/network/interfaces' },
          summary: t(allowed ? 'traffic.filter.management' : 'traffic.filter.managementRefused', { segment: managementSegment.name, port: effectiveDstPort }),
          outcome: allowed ? 'accept' : 'drop',
          logged: false,
          rejectTcpReset: false,
        };
      }
    }
  }

  // 4b: Bound port-forward auto filter rule (nft.go:140-143, nat.go:153-168)
  if (
    matchedPortForward
    && matchedPortForward.pf.filterRule === 'auto'
    && matchedPortForward.pf.ingressZones.includes(ingressSegment.zone)
    && chain === (matchedPortForward.isLocalTarget ? 'input' : 'forward')
  ) {
    return {
      verdict: 'accept',
      decidedBy: { label: t('traffic.ref.portForwardAuto', { number: matchedPortForward.index + 1, name: matchedPortForward.pf.name }), to: '/firewall/nat' },
      summary: t('traffic.filter.portForwardAuto', { name: matchedPortForward.pf.name }),
      outcome: 'accept',
      logged: false,
      rejectTcpReset: false,
    };
  }

  // 4c: User firewall rules in order (nft.go:146-152, 382-385)
  const rules = snapshot.rules ?? [];
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (!rule.enabled) continue;
    const isInputRule = rule.to.zones.includes(firewallZone);
    if ((chain === 'input') !== isInputRule) continue;
    if (!matchesRuleSide(rule.from, ingressSegment.zone, srcIp, false, addressesById)) continue;
    if (!matchesRuleSide(rule.to, egressZoneId ?? '', effectiveDstIp, isInputRule, addressesById)) continue;
    if (rule.ports.length > 0 && !rule.ports.some((pid) => matchesPortAlias(pid, probe.protocol, effectiveDstPort, icmpType, portsById))) continue;

    // nft.go:383 emits `reject with tcp reset` only when a TCP port alias matched (not when ports is empty).
    const rejectTcpReset = rule.action === 'reject' && probe.protocol === 'tcp' && rule.ports.length > 0;
    return {
      verdict: rule.action,
      decidedBy: { label: t('traffic.ref.rule', { number: i + 1, name: rule.name }), to: '/firewall/rules' },
      summary: t(rule.log ? 'traffic.filter.ruleLogged' : 'traffic.filter.rule', {
        number: i + 1,
        name: rule.name,
        action: t(rejectTcpReset ? 'traffic.ruleAction.rejectRst' : `traffic.ruleAction.${rule.action}`),
      }),
      outcome: rule.action,
      logged: rule.log,
      rejectTcpReset,
    };
  }

  // 4d: Default chain policy: drop (nft.go:165-166)
  return {
    verdict: 'drop',
    decidedBy: { label: t('traffic.ref.defaultPolicy', { chain }), to: '/firewall/rules' },
    summary: t('traffic.filter.defaultPolicy', { chain }),
    outcome: 'drop',
    logged: false,
    rejectTcpReset: false,
  };
}

// Simulate a hypothetical packet through Andaru's pre-routing NAT, routing, firewall filter, and post-routing NAT.
export function simulateTrafficFlow(
  probe: TrafficProbe,
  snapshot: Snapshot['value'],
  liveLinks: LinkStatus[] = [],
  options: { evaluatingSavedDiffersFromLive?: boolean; liveLeases6?: Lease6[]; livePrefixes?: PrefixView; liveStatusVersionMismatch?: boolean } = {},
): TrafficSimulation {
  const srcIp = parseIp(probe.srcIp)!;
  const origDstIp = parseIp(probe.dstIp)!;
  const icmpType = probe.icmpType?.trim().toLowerCase() || undefined;
  const srcPort = probe.protocol === 'tcp' || probe.protocol === 'udp' ? probe.srcPort : undefined;
  const origDstPort = probe.protocol === 'tcp' || probe.protocol === 'udp' ? probe.dstPort : undefined;

  const linksById = new Map(snapshot.links.map((l) => [l.id, l]));
  const segmentsById = new Map(snapshot.segments.map((s) => [s.id, s]));
  const zonesById = new Map(snapshot.zones.map((z) => [z.id, z]));
  const addressesById = new Map((snapshot.aliases?.addresses ?? []).map((a) => [a.id, a]));
  const portsById = new Map((snapshot.aliases?.ports ?? []).map((p) => [p.id, p]));
  const ingressSegment = segmentsById.get(probe.ingressSegmentId)!;
  const ingressLink = linksById.get(ingressSegment.link);
  const ingressUsable = isLinkUsable(ingressSegment.link, linksById);
  const ingressZone = zonesById.get(ingressSegment.zone);
  const ingressZoneInfo = ingressZone ? { name: ingressZone.name, color: ingressZone.color } : undefined;
  const ingressIsInternal = ingressUsable && !isUplink(ingressSegment, linksById);

  const warnings: string[] = [];
  const steps: FlowStep[] = [];
  const originalTuple = formatTuple(probe.protocol, srcIp, srcPort, origDstIp, origDstPort, icmpType);

  if (!ingressUsable) {
    warnings.push(t('traffic.warning.ingressDisabled', { name: ingressLink?.name ?? ingressSegment.name }));
  }
  const mgmtSegment = snapshot.management?.segment
    ? segmentsById.get(snapshot.management.segment)
    : undefined;
  const hasManagement = Boolean(mgmtSegment && isLinkUsable(mgmtSegment.link, linksById));
  if (!hasManagement) {
    warnings.push(t('traffic.warning.noManagement'));
  }
  if (options.liveStatusVersionMismatch) {
    warnings.push(t('traffic.warning.liveChanged'));
  }

  // Gather usable segment prefixes and firewall-owned addresses (static + virtual + dynamic live).
  const usableSegmentPrefixes: Array<{ segment: Segment; prefix: ParsedPrefix; staticIpv4: boolean }> = [];
  const localOwners: Array<{ ip: ParsedIp; owner: LocalOwner }> = [];
  const internalOwn4 = new Set<bigint>();
  let usedLiveDynamic = false;

  for (const seg of snapshot.segments) {
    if (!isLinkUsable(seg.link, linksById)) continue;
    const link = linksById.get(seg.link);
    const segUplink = isUplink(seg, linksById);

    if (seg.addressing.ipv4.mode === 'static') {
      for (const raw of seg.addressing.ipv4.addresses ?? []) {
        const p = parsePrefix(raw);
        if (!p || p.family !== 4) continue;
        usableSegmentPrefixes.push({ segment: seg, prefix: p, staticIpv4: true });
        localOwners.push({ ip: p.ip, owner: { label: t('traffic.ref.interface', { name: seg.name }), to: '/network/interfaces', segmentId: seg.id, isVirtual: false } });
        if (!segUplink) internalOwn4.add(p.ip.value);
      }
    }
    if (seg.addressing.ipv6.mode === 'static' || seg.addressing.ipv6.mode === 'delegated') {
      for (const raw of seg.addressing.ipv6.addresses ?? []) {
        const p = parsePrefix(raw);
        if (!p || p.family !== 6) continue;
        const linkLocal = isLinkLocalIpv6(p.ip);
        if (!linkLocal) usableSegmentPrefixes.push({ segment: seg, prefix: p, staticIpv4: false });
        localOwners.push({ ip: p.ip, owner: { label: t('traffic.ref.interface', { name: seg.name }), to: '/network/interfaces', segmentId: seg.id, isVirtual: false, linkLocal } });
      }
    }

    // Merge live addresses only for dynamic addressing modes (plus link-local on ingress for DHCPv6/NDP/MLD).
    const live = findLiveLink(link, liveLinks);
    if (!live) continue;
    const dynamicV4 = seg.addressing.ipv4.mode === 'dhcp' || link?.kind === 'pppoe';
    const dynamicV6 = seg.addressing.ipv6.mode === 'slaac' || seg.addressing.ipv6.mode === 'dhcp6' || seg.addressing.ipv6.mode === 'delegated';
    for (const a of live.addresses) {
      const isLinkLocal = a.scope === 'link';
      if (isLinkLocal) {
        if (seg.id !== ingressSegment.id || a.family !== 'ipv6') continue;
      } else if (a.family === 'ipv4' ? !dynamicV4 : !dynamicV6) {
        continue;
      }
      const p = parsePrefix(`${a.address}/${a.prefixLength}`);
      if (!p) continue;
      if (!isLinkLocal) {
        usedLiveDynamic = true;
        if (!usableSegmentPrefixes.some((e) => e.segment.id === seg.id && e.prefix.family === p.family && e.prefix.ip.value === p.ip.value && e.prefix.bits === p.bits)) {
          usableSegmentPrefixes.push({ segment: seg, prefix: p, staticIpv4: false });
        }
      }
      if (!localOwners.some((o) => o.ip.family === p.family && o.ip.value === p.ip.value && (!isLinkLocal || o.owner.segmentId === seg.id))) {
        localOwners.push({
          ip: p.ip,
          owner: { label: t('traffic.ref.interfaceLive', { name: seg.name }), to: '/network/interfaces', segmentId: seg.id, isVirtual: false, linkLocal: isLinkLocal },
        });
      }
    }
  }

  if (usedLiveDynamic && options.evaluatingSavedDiffersFromLive) {
    warnings.push(t('traffic.warning.liveDynamic'));
  }

  const localVirtualOwners: Array<{ prefix: ParsedPrefix; owner: LocalOwner }> = [];
  const proxyArpRoutes: Array<{ vip: NonNullable<Snapshot['value']['virtualAddresses']>[number]; prefix: ParsedPrefix }> = [];
  const proxyNdpRoutes: Array<{ vip: NonNullable<Snapshot['value']['virtualAddresses']>[number]; ip: ParsedIp; hostSegment: Segment }> = [];
  for (const vip of snapshot.virtualAddresses ?? []) {
    if (vip.kind === 'proxyNdp') {
      // Matches internal/render/networkd.go: each proxyNdp entry installs a /128 on-link route
      // on hostSegment's link, active whenever hostSegment's link is usable regardless of uplink link state.
      const ip = parseIp(vip.address);
      const hostSeg = vip.hostSegment ? segmentsById.get(vip.hostSegment) : undefined;
      if (ip && ip.family === 6 && hostSeg && isLinkUsable(hostSeg.link, linksById)) {
        proxyNdpRoutes.push({ vip, ip, hostSegment: hostSeg });
      }
      continue;
    }
    const prefix = parsePrefix(vip.address);
    if (!prefix) continue;
    if (vip.kind === 'proxyArp') {
      // Matches internal/render/networkd.go virtualAddresses(): every proxyArp route lives on
      // the independent andaru-vip dummy device regardless of the associated segment's link state.
      if (prefix.family === 4) proxyArpRoutes.push({ vip, prefix });
      continue;
    }
    localVirtualOwners.push({ prefix, owner: { label: t('traffic.ref.virtualIp', { name: vip.name }), to: '/network/virtual-ips', isVirtual: true } });
  }

  const findLocalOwner = (ip: ParsedIp): LocalOwner | undefined =>
    localOwners.find((o) => o.ip.family === ip.family && o.ip.value === ip.value && (!o.owner.linkLocal || o.owner.segmentId === ingressSegment.id))?.owner
    ?? localVirtualOwners.find((o) => prefixContains(o.prefix, ip))?.owner;

  const isVirtual4 = (ip: ParsedIp): boolean =>
    ip.family === 4 && localVirtualOwners.some((o) => prefixContains(o.prefix, ip));
  const isInternalOwn4 = (ip: ParsedIp): boolean =>
    ip.family === 4 && (internalOwn4.has(ip.value) || isVirtual4(ip));

  const isLocalTarget4 = (ip: ParsedIp): boolean => Boolean(findLocalOwner(ip));

  // Table-wide hairpin reflection flag, matching nft.go:124-131 + nat.go:107,173,283-316.
  const hasActiveOneToOneReflection = (() => {
    const excludedByZone = new Map<string, ParsedPrefix[]>();
    for (const o of snapshot.nat?.oneToOne ?? []) {
      if (!o.enabled) continue;
      const internal = parsePrefix(o.internal);
      if (!internal || internal.family !== 4) continue;
      if (o.noBinat) {
        excludedByZone.set(o.zone, [...(excludedByZone.get(o.zone) ?? []), internal]);
        continue;
      }
      const wholeExcluded = (excludedByZone.get(o.zone) ?? []).some((x) => x.bits <= internal.bits && prefixContains(x, internal.ip));
      if (!wholeExcluded && o.reflection) return true;
    }
    return false;
  })();

  const reflectionEnabled = hasManagement && (
    (snapshot.nat?.portForwards ?? []).some((pf) => {
      if (!pf.enabled || pf.noRedirect) return false;
      if (pf.reflection) return true;
      if (pf.toNegated) {
        const six = pf.family === 'ipv6';
        const targetIp = pf.target?.address ? parseIp(pf.target.address) : null;
        const local = six || Boolean(pf.target?.self) || Boolean(targetIp && isLocalTarget4(targetIp));
        return !local;
      }
      return false;
    })
    || hasActiveOneToOneReflection
  );

  // Stage 1: Ingress
  const ingressRef: DecidingRef = { label: t('traffic.ref.interface', { name: ingressSegment.name }), to: '/network/interfaces' };
  steps.push({
    stage: 'ingress',
    title: t('traffic.step.ingress'),
    summary: ingressLink && ingressLink.name !== ingressSegment.name
      ? t('traffic.ingress.entersVia', { segment: ingressSegment.name, link: ingressLink.name, zone: ingressZone?.name ?? ingressSegment.zone })
      : t('traffic.ingress.enters', { segment: ingressSegment.name, zone: ingressZone?.name ?? ingressSegment.zone }),
    outcome: !ingressUsable ? 'drop' : 'pass',
    decidedBy: ingressRef,
    zone: ingressZoneInfo,
    detail: originalTuple,
  });

  if (!ingressUsable) {
    steps.push({
      stage: 'verdict',
      title: t('traffic.step.verdict'),
      summary: t('traffic.verdict.ingressDisabled', { name: ingressSegment.name }),
      outcome: 'drop',
      decidedBy: ingressRef,
      detail: originalTuple,
    });
    return {
      verdict: 'drop',
      verdictLabel: t('traffic.label.interfaceDisabled'),
      chain: 'none',
      originalTuple,
      finalTuple: originalTuple,
      decidedBy: ingressRef,
      warnings,
      steps,
    };
  }

  // Stage 2: Pre-routing NAT (Port forwards, then 1:1 NAT DNAT)
  let effectiveDstIp = origDstIp;
  let effectiveDstPort = origDstPort;
  let matchedPortForward: { pf: PortForward; index: number; isLocalTarget: boolean; toSelf: boolean } | undefined;
  let preroutingHandled = false;
  let didDnat = false;

  if (hasManagement && ingressUsable) {
    const enabledPrefixList = usableSegmentPrefixes.map((e) => e.prefix);
    const portForwards = snapshot.nat?.portForwards ?? [];
    for (let i = 0; i < portForwards.length; i += 1) {
      const pf = portForwards[i];
      if (!pf.enabled) continue;
      const pfFamily: 4 | 6 = pf.family === 'ipv6' ? 6 : 4;
      if (pfFamily !== origDstIp.family) continue;
      if (probe.protocol !== 'tcp' && probe.protocol !== 'udp') continue;
      if (pf.protocol !== 'tcp-udp' && pf.protocol !== probe.protocol) continue;
      const span = parsePortSpan(pf.ports);
      if (!span || origDstPort === undefined || origDstPort < span.first || origDstPort > span.last) continue;
      if (!matchesAddressList(pf.from, Boolean(pf.fromNegated), srcIp, addressesById)) continue;

      const normalIngress = pf.ingressZones.includes(ingressSegment.zone);
      const reflectionIngress = Boolean(pf.reflection) && !pf.noRedirect && pfFamily === 4 && ingressIsInternal;
      if (!normalIngress && !reflectionIngress) continue;

      const checkTo = (viaReflection: boolean): boolean => {
        if (pf.toNegated) {
          if (isBroadcastOrMulticast(origDstIp, enabledPrefixList)) return false;
          if (pf.to.self) return !findLocalOwner(origDstIp);
          return !matchesAddressAlias(pf.to.address, origDstIp, addressesById);
        }
        if (viaReflection) {
          if (pf.to.self) return Boolean(findLocalOwner(origDstIp)) && !isInternalOwn4(origDstIp);
          return matchesAddressAlias(pf.to.address, origDstIp, addressesById) && !isVirtual4(origDstIp);
        }
        if (pf.to.self) return Boolean(findLocalOwner(origDstIp));
        return matchesAddressAlias(pf.to.address, origDstIp, addressesById);
      };

      let usedReflection = false;
      if (normalIngress && checkTo(false)) {
        usedReflection = false;
      } else if (reflectionIngress && checkTo(true)) {
        usedReflection = true;
      } else {
        continue;
      }

      const ref: DecidingRef = { label: t('traffic.ref.portForward', { number: i + 1, name: pf.name }), to: '/firewall/nat' };
      if (pf.noRedirect) {
        // Matches nat.go:114-115 + nft.go:121-123: `accept` stops prerouting chain (both later forwards and 1:1 DNAT).
        steps.push({
          stage: 'prerouting',
          title: t('traffic.step.prerouting'),
          summary: t('traffic.prerouting.noRedirect', { name: pf.name }),
          outcome: 'pass',
          decidedBy: ref,
        });
        preroutingHandled = true;
        break;
      }

      const newPort = pf.targetPort !== undefined ? pf.targetPort + (origDstPort - span.first) : origDstPort;
      if (pf.target?.self) {
        // Linux netfilter `redirect` rewrites destination IP to the ingress interface's primary IP (drops if that family is absent on ingress).
        const ingressPrimary = localOwners.find((o) => o.owner.segmentId === ingressSegment.id && !o.owner.isVirtual && !o.owner.linkLocal && o.ip.family === origDstIp.family)?.ip;
        if (!ingressPrimary) {
          const familyName = origDstIp.family === 4 ? 'IPv4' : 'IPv6';
          const familyMode = origDstIp.family === 4 ? ingressSegment.addressing.ipv4.mode : ingressSegment.addressing.ipv6.mode;
          if (familyMode === 'none') {
            steps.push({
              stage: 'prerouting',
              title: t('traffic.step.prerouting'),
              summary: t('traffic.prerouting.redirectDropped', { name: pf.name, segment: ingressSegment.name, family: familyName }),
              outcome: 'drop',
              decidedBy: ref,
            });
            steps.push({
              stage: 'verdict',
              title: t('traffic.step.verdict'),
              summary: t('traffic.verdict.redirectDropped', { segment: ingressSegment.name, family: familyName }),
              outcome: 'drop',
              decidedBy: ref,
              detail: originalTuple,
            });
            return { verdict: 'drop', verdictLabel: t('traffic.label.dropped'), chain: 'none', originalTuple, finalTuple: originalTuple, decidedBy: ref, warnings, steps };
          }
          warnings.push(t('traffic.warning.redirectDynamic', { segment: ingressSegment.name, family: familyName }));
        }
        if (ingressPrimary) effectiveDstIp = ingressPrimary;
        effectiveDstPort = newPort;
        matchedPortForward = { pf, index: i, isLocalTarget: true, toSelf: true };
        preroutingHandled = true;
        didDnat = true;
        steps.push({
          stage: 'prerouting',
          title: t('traffic.step.prerouting'),
          summary: t(`traffic.prerouting.${usedReflection ? 'reflectRedirect' : 'redirect'}${newPort !== origDstPort ? 'Port' : ''}`, {
            address: ingressPrimary ? ingressPrimary.canonical : t('traffic.prerouting.dynamicAddress'),
            port: newPort ?? '',
          }),
          outcome: 'transform',
          decidedBy: ref,
          detail: ingressPrimary ? `${formatEndpoint(origDstIp, origDstPort)} → ${formatEndpoint(ingressPrimary, newPort)}` : `${formatEndpoint(origDstIp, origDstPort)} → ${t('traffic.endpoint.firewall', { port: newPort ?? '' })}`,
        });
        break;
      }
      if (pf.target?.address) {
        const targetIp = parseIp(pf.target.address);
        if (targetIp) {
          effectiveDstIp = targetIp;
          effectiveDstPort = newPort;
          const isLocalTarget = pfFamily === 6 || isLocalTarget4(targetIp);
          matchedPortForward = { pf, index: i, isLocalTarget, toSelf: false };
          preroutingHandled = true;
          didDnat = true;
          steps.push({
            stage: 'prerouting',
            title: t('traffic.step.prerouting'),
            summary: t(usedReflection ? 'traffic.prerouting.reflectTranslated' : 'traffic.prerouting.translated', { endpoint: formatEndpoint(targetIp, newPort) }),
            outcome: 'transform',
            decidedBy: ref,
            detail: `${formatEndpoint(origDstIp, origDstPort)} → ${formatEndpoint(targetIp, newPort)}`,
          });
          break;
        }
      }
    }

    if (!preroutingHandled) {
      const inboundOneToOne = matchOneToOne(
        snapshot.nat?.oneToOne ?? [],
        'inbound',
        ingressSegment.zone,
        ingressIsInternal,
        origDstIp,
        srcIp,
        addressesById,
      );
      if (inboundOneToOne) {
        effectiveDstIp = inboundOneToOne.mappedIp;
        preroutingHandled = true;
        didDnat = true;
        steps.push({
          stage: 'prerouting',
          title: t('traffic.step.prerouting'),
          summary: t(inboundOneToOne.reflected ? 'traffic.prerouting.oneToOneReflect' : 'traffic.prerouting.oneToOne', { address: effectiveDstIp.canonical }),
          outcome: 'transform',
          decidedBy: { label: t('traffic.ref.oneToOne', { number: inboundOneToOne.index + 1, name: inboundOneToOne.name }), to: '/firewall/nat' },
          detail: `${origDstIp.canonical} → ${effectiveDstIp.canonical}`,
        });
      }
    }
  }

  if (!preroutingHandled) {
    steps.push({
      stage: 'prerouting',
      title: t('traffic.step.prerouting'),
      summary: t(hasManagement ? 'traffic.prerouting.none' : 'traffic.prerouting.skipped'),
      outcome: 'info',
    });
  }

  // Stage 3: Routing decision
  let chain: 'input' | 'forward' | 'none' = 'none';
  let egressSegment: Segment | undefined;
  let egressZoneId: string | undefined;
  let connectedRoutePrefix: ParsedPrefix | undefined;

  const ingressPrefixes = usableSegmentPrefixes.filter((e) => e.segment.id === ingressSegment.id).map((e) => e.prefix);
  const isIngressBroadcast = effectiveDstIp.family === 4 && (
    effectiveDstIp.value === ipv4Max
    || ingressPrefixes.some((p) => p.family === 4 && p.bits <= 30 && effectiveDstIp.value === (p.network | ((1n << BigInt(32 - p.bits)) - 1n)))
  );
  const isLocalMulticast = isLinkLocalMulticast(effectiveDstIp);

  const localOwner = matchedPortForward?.toSelf
    ? { label: t('traffic.ref.thisFirewall', { segment: ingressSegment.name }), to: '/network/interfaces', segmentId: ingressSegment.id, isVirtual: false }
    : findLocalOwner(effectiveDstIp);

  const stopUnroutable = (
    summary: string,
    verdictSummary: string,
    decidedBy: DecidingRef = { label: t('traffic.ref.routingTable'), to: '/network/interfaces' },
  ): TrafficSimulation => {
    const finalTuple = formatTuple(probe.protocol, srcIp, srcPort, effectiveDstIp, effectiveDstPort, icmpType);
    steps.push({ stage: 'routing', title: t('traffic.step.routing'), summary, outcome: 'drop', decidedBy });
    steps.push({ stage: 'verdict', title: t('traffic.step.verdict'), summary: verdictSummary, outcome: 'drop', decidedBy, detail: finalTuple });
    return { verdict: 'no_route', verdictLabel: t('traffic.label.noRoute'), chain: 'none', originalTuple, finalTuple, decidedBy, warnings, steps };
  };

  if (localOwner || isIngressBroadcast || isLocalMulticast) {
    chain = 'input';
    egressZoneId = firewallZone;
    const routeDecidedBy = localOwner
      ? { label: localOwner.label, to: localOwner.to }
      : { label: t('traffic.ref.interface', { name: ingressSegment.name }), to: '/network/interfaces' };
    const routeSummary = localOwner
      ? t('traffic.routing.local', { owner: localOwner.label })
      : isIngressBroadcast
        ? t('traffic.routing.broadcast', { segment: ingressSegment.name })
        : t('traffic.routing.multicast', { segment: ingressSegment.name });
    steps.push({
      stage: 'routing',
      title: t('traffic.step.routing'),
      summary: routeSummary,
      outcome: 'pass',
      decidedBy: routeDecidedBy,
      isFirewall: true,
      detail: t('traffic.routing.chain', { chain: 'input' }),
    });
  } else {
    let bestConnected: { segment: Segment; prefix: ParsedPrefix } | undefined;
    for (const entry of usableSegmentPrefixes) {
      if (!prefixContains(entry.prefix, effectiveDstIp)) continue;
      if (!bestConnected || entry.prefix.bits > bestConnected.prefix.bits) {
        bestConnected = { segment: entry.segment, prefix: entry.prefix };
      }
    }
    if (effectiveDstIp.family === 4) {
      let bestProxyArp: { vip: NonNullable<Snapshot['value']['virtualAddresses']>[number]; prefix: ParsedPrefix } | undefined;
      for (const entry of proxyArpRoutes) {
        if (!prefixContains(entry.prefix, effectiveDstIp)) continue;
        if (!bestProxyArp || entry.prefix.bits > bestProxyArp.prefix.bits) bestProxyArp = entry;
      }
      if (bestProxyArp && bestProxyArp.prefix.bits >= (bestConnected?.prefix.bits ?? -1)) {
        const summary = didDnat
          ? t('traffic.routing.proxyArpTranslated', { address: effectiveDstIp.canonical, name: bestProxyArp.vip.name, entry: bestProxyArp.vip.address })
          : t('traffic.routing.proxyArp', { address: effectiveDstIp.canonical, name: bestProxyArp.vip.name, entry: bestProxyArp.vip.address });
        const verdictSummary = didDnat
          ? t('traffic.verdict.proxyArpTranslated')
          : t('traffic.verdict.proxyArp');
        return stopUnroutable(
          summary,
          verdictSummary,
          { label: t('traffic.ref.virtualIp', { name: bestProxyArp.vip.name }), to: '/network/virtual-ips' },
        );
      }
    }
    // Active DHCPv6 prefix-delegation lease routes (internal/generation/pdroutes.go:243-293) and
    // unreachable pool routes (internal/render/networkd.go:221-227 + pdroutes.go:188-197,277-284).
    let bestDelegated: { segment: Segment; prefix: ParsedPrefix; hostname: string } | undefined;
    let bestUnreachable: { segment: Segment; label: string; to: string; prefix: ParsedPrefix } | undefined;
    let hasUnresolvedDynamicPool = false;
    if (effectiveDstIp.family === 6) {
      // systemd-networkd installs an unreachable route for each WAN's delegated IPv6 prefix to prevent routing loops (prefixes.go:104-108).
      if (options.livePrefixes) {
        for (const seg of snapshot.segments) {
          if (!isLinkUsable(seg.link, linksById)) continue;
          if (seg.addressing.ipv6.mode !== 'dhcp6' && seg.addressing.ipv6.requestPrefixLength === undefined) continue;
          const link = linksById.get(seg.link);
          const iface = findLiveLink(link, liveLinks)?.name
            ?? (link && link.kind !== 'ethernet' ? kernelName(link, new Map()) : undefined);
          const wanView = iface ? options.livePrefixes.wans.find((w) => w.interface === iface) : undefined;
          const held = wanView?.current?.prefix ? parsePrefix(wanView.current.prefix) : null;
          if (held && held.family === 6 && prefixContains(held, effectiveDstIp) && (!bestUnreachable || held.bits > bestUnreachable.prefix.bits)) {
            bestUnreachable = { segment: seg, label: t('traffic.ref.delegatedPrefix', { segment: seg.name }), to: '/network/interfaces', prefix: held };
          }
        }
      }
      const dhcp6BySegment = new Map<string, Array<{ name: string; pool?: ParsedPrefix; dynamic?: boolean }>>();
      for (const e of snapshot.dhcp6 ?? []) {
        if (!e.prefixDelegation) continue;
        const seg = segmentsById.get(e.segment);
        if (!seg || !isLinkUsable(seg.link, linksById)) continue;
        if (e.prefixDelegation.prefix) {
          const pool = parsePrefix(e.prefixDelegation.prefix);
          if (pool && pool.family === 6) {
            if (prefixContains(pool, effectiveDstIp) && (!bestUnreachable || pool.bits > bestUnreachable.prefix.bits)) {
              bestUnreachable = { segment: seg, label: t('traffic.ref.dhcp6Pool', { name: e.name }), to: '/network/dhcp', prefix: pool };
            }
            dhcp6BySegment.set(e.segment, [...(dhcp6BySegment.get(e.segment) ?? []), { name: e.name, pool }]);
          }
          continue;
        }
        // Dynamically derived pool (subnetId/length): place inside the selected upstream WAN's observed prefix (delegation.go:Place).
        // Record as dynamic so active leases under a still-valid replaced WAN prefix stay routable during renumbering (pdroutes.go:replacedPools).
        dhcp6BySegment.set(e.segment, [...(dhcp6BySegment.get(e.segment) ?? []), { name: e.name, dynamic: true }]);
        const wanSeg = seg.addressing.ipv6.mode === 'delegated' && seg.addressing.ipv6.from
          ? segmentsById.get(seg.addressing.ipv6.from)
          : undefined;
        const wanLink = wanSeg ? linksById.get(wanSeg.link) : undefined;
        const wanIface = findLiveLink(wanLink, liveLinks)?.name
          ?? (wanLink && wanLink.kind !== 'ethernet' ? kernelName(wanLink, new Map()) : undefined);
        const wanView = wanIface ? options.livePrefixes?.wans.find((w) => w.interface === wanIface) : undefined;
        const base = wanView?.current?.prefix ? parsePrefix(wanView.current.prefix) : null;
        const rawSubnetId = e.prefixDelegation.subnetId?.trim() ?? '';
        const poolLength = e.prefixDelegation.length;
        if (!base || !/^[0-9a-fA-F]+$/.test(rawSubnetId) || poolLength === undefined) {
          hasUnresolvedDynamicPool = true;
          continue;
        }
        const pool = placeIpv6Prefix(base, BigInt(`0x${rawSubnetId}`), poolLength);
        if (pool && prefixContains(pool, effectiveDstIp) && (!bestUnreachable || pool.bits > bestUnreachable.prefix.bits)) {
          bestUnreachable = { segment: seg, label: t('traffic.ref.dhcp6Pool', { name: e.name }), to: '/network/dhcp', prefix: pool };
        }
      }
      for (const lease of options.liveLeases6 ?? []) {
        if (lease.type !== 'prefix' || lease.state !== 'active') continue;
        const seg = segmentsById.get(lease.segment);
        const pools = dhcp6BySegment.get(lease.segment);
        if (!seg || !pools) continue;
        const p = parsePrefix(lease.address);
        if (!p || p.family !== 6 || !prefixContains(p, effectiveDstIp)) continue;
        const servedByPool = pools.some((entry) => entry.dynamic || !entry.pool || (p.bits >= entry.pool.bits && prefixContains(entry.pool, p.ip)));
        if (!servedByPool) continue;
        if (!bestDelegated || p.bits > bestDelegated.prefix.bits) {
          bestDelegated = { segment: seg, prefix: p, hostname: lease.hostname };
        }
      }
    }
    // Longest-prefix match: connected > active PD lease (replaces equal-length pool unreachable per pdroutes.go:278) > unreachable pool.
    const delegatedBeatsConnected = Boolean(bestDelegated && (!bestConnected || bestDelegated.prefix.bits > bestConnected.prefix.bits));
    const unreachableWins = Boolean(
      bestUnreachable
      && (!bestConnected || bestUnreachable.prefix.bits > bestConnected.prefix.bits)
      && (!bestDelegated || bestUnreachable.prefix.bits > bestDelegated.prefix.bits),
    );
    // Proxy NDP installs a /128 on-link route on hostSegment, beating any shorter connected/delegated/unreachable prefix.
    const matchedProxyNdp = effectiveDstIp.family === 6
      ? proxyNdpRoutes.find((r) => r.ip.value === effectiveDstIp.value)
      : undefined;
    if (matchedProxyNdp) {
      if ((isLinkLocalIpv6(srcIp) || isLinkLocalIpv6(effectiveDstIp)) && matchedProxyNdp.hostSegment.id !== ingressSegment.id) {
        return stopUnroutable(
          t('traffic.routing.linkLocal', { from: ingressSegment.name, to: matchedProxyNdp.hostSegment.name }),
          t('traffic.verdict.linkLocal'),
        );
      }
      chain = 'forward';
      egressSegment = matchedProxyNdp.hostSegment;
      egressZoneId = egressSegment.zone;
      const ez = zonesById.get(egressZoneId);
      steps.push({
        stage: 'routing',
        title: t('traffic.step.routing'),
        summary: t('traffic.routing.proxyNdp', { address: effectiveDstIp.canonical, segment: egressSegment.name, zone: ez?.name ?? egressZoneId }),
        outcome: 'pass',
        decidedBy: { label: t('traffic.ref.virtualIp', { name: matchedProxyNdp.vip.name }), to: '/network/virtual-ips' },
        zone: ez ? { name: ez.name, color: ez.color } : undefined,
        detail: t('traffic.routing.chain', { chain: 'forward' }),
      });
    } else if (unreachableWins && bestUnreachable) {
      if (options.liveLeases6 === undefined && bestUnreachable.to === '/network/dhcp') {
        warnings.push(t('traffic.warning.leasesUnavailable', { address: effectiveDstIp.canonical, prefix: bestUnreachable.prefix.raw }));
      }
      return stopUnroutable(
        t('traffic.routing.unreachable', { prefix: bestUnreachable.prefix.raw, label: bestUnreachable.label, segment: bestUnreachable.segment.name }),
        t('traffic.verdict.unreachable', { prefix: bestUnreachable.prefix.raw }),
        { label: bestUnreachable.label, to: bestUnreachable.to },
      );
    } else if (delegatedBeatsConnected && bestDelegated) {
      if ((isLinkLocalIpv6(srcIp) || isLinkLocalIpv6(effectiveDstIp)) && bestDelegated.segment.id !== ingressSegment.id) {
        return stopUnroutable(
          t('traffic.routing.linkLocal', { from: ingressSegment.name, to: bestDelegated.segment.name }),
          t('traffic.verdict.linkLocal'),
        );
      }
      warnings.push(t('traffic.warning.delegatedInferred', { prefix: bestDelegated.prefix.raw }));
      chain = 'forward';
      egressSegment = bestDelegated.segment;
      egressZoneId = egressSegment.zone;
      const ez = zonesById.get(egressZoneId);
      steps.push({
        stage: 'routing',
        title: t('traffic.step.routing'),
        summary: t(bestDelegated.hostname ? 'traffic.routing.delegatedHost' : 'traffic.routing.delegated', {
          prefix: bestDelegated.prefix.raw,
          hostname: bestDelegated.hostname,
          segment: egressSegment.name,
          zone: ez?.name ?? egressZoneId,
        }),
        outcome: 'pass',
        decidedBy: { label: t('traffic.ref.pdLease', { segment: egressSegment.name }), to: '/network/dhcp' },
        zone: ez ? { name: ez.name, color: ez.color } : undefined,
        detail: t('traffic.routing.chain', { chain: 'forward' }),
      });
    } else if (bestConnected) {
      if ((isLinkLocalIpv6(srcIp) || isLinkLocalIpv6(effectiveDstIp)) && bestConnected.segment.id !== ingressSegment.id) {
        return stopUnroutable(
          t('traffic.routing.linkLocal', { from: ingressSegment.name, to: bestConnected.segment.name }),
          t('traffic.verdict.linkLocal'),
        );
      }
      chain = 'forward';
      egressSegment = bestConnected.segment;
      egressZoneId = egressSegment.zone;
      connectedRoutePrefix = bestConnected.prefix;
      const ez = zonesById.get(egressZoneId);
      steps.push({
        stage: 'routing',
        title: t('traffic.step.routing'),
        summary: t('traffic.routing.connected', { prefix: bestConnected.prefix.raw, segment: egressSegment.name, zone: ez?.name ?? egressZoneId }),
        outcome: 'pass',
        decidedBy: { label: t('traffic.ref.interface', { name: egressSegment.name }), to: '/network/interfaces' },
        zone: ez ? { name: ez.name, color: ez.color } : undefined,
        detail: t('traffic.routing.chain', { chain: 'forward' }),
      });
    } else {
      if (isLinkLocalIpv6(srcIp) || isLinkLocalIpv6(effectiveDstIp)) {
        return stopUnroutable(
          t('traffic.routing.linkLocalDefault'),
          t('traffic.verdict.linkLocal'),
        );
      }
      const uplinks = snapshot.segments.filter((s) => {
        if (!isLinkUsable(s.link, linksById)) return false;
        return effectiveDstIp.family === 4 ? isIpv4DefaultRoute(s, linksById) : isIpv6Uplink(s);
      });
      if (uplinks.length > 0) {
        chain = 'forward';
        egressSegment = uplinks[0];
        egressZoneId = egressSegment.zone;
        const ez = zonesById.get(egressZoneId);
        const gw = effectiveDstIp.family === 4 ? egressSegment.addressing.ipv4.gateway : egressSegment.addressing.ipv6.gateway;
        if (!gw) {
          const hasLiveAddr = localOwners.some((o) => o.owner.segmentId === egressSegment!.id && !o.owner.linkLocal && o.ip.family === effectiveDstIp.family);
          if (!hasLiveAddr) {
            warnings.push(t('traffic.warning.dynamicUplink', { segment: egressSegment.name, family: effectiveDstIp.family }));
          }
        }
        if (uplinks.length > 1) {
          warnings.push(t('traffic.warning.multipleUplinks', { family: effectiveDstIp.family, uplinks: uplinks.map((u) => u.name).join(', '), segment: egressSegment.name }));
        }
        if (hasUnresolvedDynamicPool) {
          warnings.push(t('traffic.warning.poolsUnavailable'));
        }
        steps.push({
          stage: 'routing',
          title: t('traffic.step.routing'),
          summary: t(gw ? 'traffic.routing.defaultGateway' : 'traffic.routing.default', { segment: egressSegment.name, gateway: gw ?? '', zone: ez?.name ?? egressZoneId }),
          outcome: 'pass',
          decidedBy: { label: t('traffic.ref.interface', { name: egressSegment.name }), to: '/network/interfaces' },
          zone: ez ? { name: ez.name, color: ez.color } : undefined,
          detail: t('traffic.routing.chain', { chain: 'forward' }),
        });
      } else {
        return stopUnroutable(
          t('traffic.routing.noRoute', { family: effectiveDstIp.family, address: effectiveDstIp.canonical }),
          t('traffic.verdict.noRoute'),
        );
      }
    }
  }

  // Stage 4: Firewall filter (input or forward chain)
  const filter = evaluateFilter({
    chain,
    hasManagement,
    probe,
    srcIp,
    srcPort,
    effectiveDstIp,
    effectiveDstPort,
    icmpType,
    ingressSegment,
    egressZoneId,
    matchedPortForward,
    snapshot,
    linksById,
    addressesById,
    portsById,
  });
  steps.push({
    stage: 'filter',
    title: t('traffic.step.filter', { chain }),
    summary: filter.summary,
    outcome: filter.outcome,
    decidedBy: filter.decidedBy,
  });

  // Stage 5: Post-routing NAT (only for accepted forwarded traffic)
  let effectiveSrcIp = srcIp;
  let snatNote = '';
  if (chain === 'forward' && filter.verdict === 'accept' && egressSegment && hasManagement) {
    let snatApplied = false;

    const outboundOneToOne = matchOneToOne(
      snapshot.nat?.oneToOne ?? [],
      'outbound',
      egressSegment.zone,
      false,
      srcIp,
      effectiveDstIp,
      addressesById,
    );
    if (outboundOneToOne) {
      effectiveSrcIp = outboundOneToOne.mappedIp;
      snatApplied = true;
      steps.push({
        stage: 'postrouting',
        title: t('traffic.step.postrouting'),
        summary: t('traffic.postrouting.oneToOne', { address: effectiveSrcIp.canonical }),
        outcome: 'transform',
        decidedBy: { label: t('traffic.ref.oneToOne', { number: outboundOneToOne.index + 1, name: outboundOneToOne.name }), to: '/firewall/nat' },
        detail: `${srcIp.canonical} → ${effectiveSrcIp.canonical}`,
      });
    }

    // 5b: Hairpin NAT reflection masquerade (nft.go:124-131): eligible on source prefix match, source IP from dst next-hop route.
    if (!snatApplied && reflectionEnabled && didDnat && srcIp.family === 4 && !isUplink(egressSegment, linksById) && egressSegment.addressing.ipv4.mode === 'static') {
      const segPrefix = usableSegmentPrefixes.find((e) => e.segment.id === egressSegment.id && e.staticIpv4 && prefixContains(e.prefix, srcIp));
      if (segPrefix) {
        effectiveSrcIp = connectedRoutePrefix?.family === 4 ? connectedRoutePrefix.ip : segPrefix.prefix.ip;
        snatApplied = true;
        steps.push({
          stage: 'postrouting',
          title: t('traffic.step.postrouting'),
          summary: t('traffic.postrouting.hairpin', { address: effectiveSrcIp.canonical, segment: egressSegment.name }),
          outcome: 'transform',
          decidedBy: { label: t('traffic.ref.reflection'), to: '/firewall/nat' },
          detail: `${srcIp.canonical} → ${effectiveSrcIp.canonical}`,
        });
      }
    }

    // 5c: Outbound automatic masquerade (nft.go:170-173): select source IP from the egress route's next hop (connected subnet or gateway).
    if (!snatApplied && srcIp.family === 4 && snapshot.nat?.outbound?.mode === 'automatic' && isUplink(egressSegment, linksById)) {
      let egressAddr: ParsedIp | undefined = connectedRoutePrefix?.family === 4 ? connectedRoutePrefix.ip : undefined;
      if (!egressAddr && egressSegment.addressing.ipv4.gateway) {
        const gwIp = parseIp(egressSegment.addressing.ipv4.gateway);
        if (gwIp?.family === 4) {
          let bestPrefix: ParsedPrefix | null = null;
          for (const entry of usableSegmentPrefixes) {
            if (entry.segment.id !== egressSegment.id || entry.prefix.family !== 4) continue;
            if (!prefixContains(entry.prefix, gwIp)) continue;
            if (!bestPrefix || entry.prefix.bits > bestPrefix.bits) {
              bestPrefix = entry.prefix;
            }
          }
          if (bestPrefix) egressAddr = bestPrefix.ip;
        }
      }
      if (!egressAddr) {
        egressAddr = localOwners.find((o) => o.owner.segmentId === egressSegment.id && !o.owner.isVirtual && !o.owner.linkLocal && o.ip.family === 4)?.ip;
      }
      snatApplied = true;
      if (egressAddr) {
        effectiveSrcIp = egressAddr;
      } else {
        snatNote = ` ${t('traffic.postrouting.note', { segment: egressSegment.name })}`;
      }
      steps.push({
        stage: 'postrouting',
        title: t('traffic.step.postrouting'),
        summary: egressAddr
          ? t('traffic.postrouting.outbound', { address: egressAddr.canonical, segment: egressSegment.name })
          : t('traffic.postrouting.outboundDynamic', { segment: egressSegment.name }),
        outcome: 'transform',
        decidedBy: { label: t('traffic.ref.outbound'), to: '/firewall/nat' },
        detail: egressAddr ? `${srcIp.canonical} → ${egressAddr.canonical}` : `${srcIp.canonical} → ${egressSegment.name} IPv4`,
      });
    }

    if (!snatApplied) {
      steps.push({
        stage: 'postrouting',
        title: t('traffic.step.postrouting'),
        summary: t('traffic.postrouting.none'),
        outcome: 'info',
      });
    }
  }

  // Stage 6: Final verdict
  const finalTuple = formatTuple(probe.protocol, effectiveSrcIp, srcPort, effectiveDstIp, effectiveDstPort, icmpType) + snatNote;
  const verdictLabel = t(filter.verdict === 'accept'
    ? 'traffic.label.allowed'
    : filter.verdict === 'reject'
      ? (filter.rejectTcpReset ? 'traffic.label.rejectedRst' : 'traffic.label.rejected')
      : 'traffic.label.dropped');

  const verdictKey = filter.verdict === 'accept'
    ? (chain === 'input' ? 'delivered' : 'forwarded')
    : filter.verdict === 'reject'
      ? (filter.rejectTcpReset ? 'rejectedRst' : 'rejected')
      : 'dropped';
  const verdictSummary = t(`traffic.verdict.${verdictKey}${filter.logged ? 'Logged' : ''}`, { segment: egressSegment?.name ?? '' });

  steps.push({
    stage: 'verdict',
    title: t('traffic.step.verdict'),
    summary: verdictSummary,
    outcome: filter.verdict,
    decidedBy: filter.decidedBy,
    detail: finalTuple,
  });

  return {
    verdict: filter.verdict,
    verdictLabel,
    chain,
    originalTuple,
    finalTuple,
    decidedBy: filter.decidedBy,
    warnings,
    steps,
  };
}
