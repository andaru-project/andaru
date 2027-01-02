import { t } from './i18n';
import { parseIp, parsePrefix, prefixContains, type ParsedPrefix } from './networkHelpers';
import type { SavedLink, SavedObject, Segment, Snapshot, VirtualAddress, VirtualAddressKind } from './types';

export interface VirtualIpUse {
  key: string;
  label: string;
  to: string;
  locksAddress: boolean;
}

export interface StaticSubnet {
  cidr: string;
  prefix: ParsedPrefix;
}

export const maxVirtualAddresses = 64;

export const virtualAddressKindLabel: Record<VirtualAddressKind, string> = {
  address: t('virtualIps.kind.address'),
  proxyArp: t('virtualIps.kind.proxyArp'),
  proxyNdp: t('virtualIps.kind.proxyNdp'),
};

export function virtualAddressKind(vip: Pick<VirtualAddress, 'kind'>): VirtualAddressKind {
  if (vip.kind === 'proxyArp') return 'proxyArp';
  if (vip.kind === 'proxyNdp') return 'proxyNdp';
  return 'address';
}

function prefixesOverlap(a: ParsedPrefix, b: ParsedPrefix): boolean {
  if (a.family !== b.family) return false;
  const mask = a.bits <= b.bits ? a.mask : b.mask;
  return (a.network & mask) === (b.network & mask);
}

function prefixContainsPrefix(outer: ParsedPrefix, inner: ParsedPrefix): boolean {
  return outer.family === inner.family && outer.bits <= inner.bits && (inner.network & outer.mask) === outer.network;
}

function isSinglePrefix(prefix: ParsedPrefix): boolean {
  return prefix.bits === (prefix.family === 4 ? 32 : 128);
}

export function virtualAddressFamily(vip: Pick<VirtualAddress, 'address' | 'kind'>): 'IPv4' | 'IPv6' | undefined {
  const kind = virtualAddressKind(vip);
  if (kind === 'proxyNdp') {
    return parseIp(vip.address)?.family === 6 ? 'IPv6' : undefined;
  }
  const parsed = parsePrefix(vip.address);
  if (!parsed) return undefined;
  if (kind === 'proxyArp') {
    return parsed.family === 4 ? 'IPv4' : undefined;
  }
  return parsed.family === 4 ? 'IPv4' : 'IPv6';
}

// Single held address (/32 IPv4 or /128 IPv6) eligible as a DNS listener.
export function isSingleVirtualAddress(vip: Pick<VirtualAddress, 'address' | 'kind'>): boolean {
  if (virtualAddressKind(vip) !== 'address') return false;
  const parsed = parsePrefix(vip.address);
  return parsed !== null && isSinglePrefix(parsed);
}

function parseSubnets(addresses: string[] | undefined, family: 4 | 6): StaticSubnet[] {
  const out: StaticSubnet[] = [];
  for (const raw of addresses ?? []) {
    if (!raw.includes('/')) continue;
    const prefix = parsePrefix(raw);
    if (prefix && prefix.family === family) out.push({ cidr: raw, prefix });
  }
  return out;
}

export function staticIpv4Subnets(segment: Segment): StaticSubnet[] {
  return segment.addressing.ipv4.mode === 'static' ? parseSubnets(segment.addressing.ipv4.addresses, 4) : [];
}

export function staticIpv6Subnets(segment: Segment): StaticSubnet[] {
  return segment.addressing.ipv6.mode === 'static' ? parseSubnets(segment.addressing.ipv6.addresses, 6) : [];
}

function staticSegmentPrefixes(segment: Segment): ParsedPrefix[] {
  return [
    ...staticIpv4Subnets(segment),
    ...staticIpv6Subnets(segment),
    ...(segment.addressing.ipv6.mode === 'delegated' ? parseSubnets(segment.addressing.ipv6.addresses, 6) : []),
  ].map((sub) => sub.prefix);
}

// A /32 static address leaves no room for another address on the subnet (the only IP is the segment's own).
export function isProxyArpEligibleSegment(segment: Segment): boolean {
  return staticIpv4Subnets(segment).some((sub) => sub.prefix.bits < 32);
}

// Proxy NDP uplinks must be non-PPPoE segments with static, SLAAC, or DHCPv6 IPv6 addressing (not none or delegated).
export function isProxyNdpUplinkSegment(segment: Segment, links?: SavedLink[]): boolean {
  if (links?.find((l) => l.id === segment.link)?.kind === 'pppoe') return false;
  const mode = segment.addressing.ipv6.mode;
  return mode === 'static' || mode === 'slaac' || mode === 'dhcp6';
}

// Proxy NDP host segments must be non-PPPoE inside segments with static or delegated IPv6 addressing.
export function isProxyNdpHostSegment(segment: Segment, links?: SavedLink[]): boolean {
  if (links?.find((l) => l.id === segment.link)?.kind === 'pppoe') return false;
  const mode = segment.addressing.ipv6.mode;
  return mode === 'static' || mode === 'delegated';
}

function isAllowedIpv4Value(val: bigint): boolean {
  const o0 = Number((val >> 24n) & 0xffn);
  const o1 = Number((val >> 16n) & 0xffn);
  if (val === 0n) return false; // 0.0.0.0 unspecified
  if (o0 === 127) return false; // 127.0.0.0/8 loopback
  if (o0 === 169 && o1 === 254) return false; // 169.254.0.0/16 link-local unicast
  if ((o0 & 0xf0) === 0xe0) return false; // 224.0.0.0/4 multicast
  if (val === 0xffffffffn) return false; // 255.255.255.255 limited broadcast
  return true;
}

function isAllowedIpv6Value(val: bigint): boolean {
  if (val === 0n) return false; // :: unspecified
  if (val === 1n) return false; // ::1 loopback
  if ((val >> 32n) === 0xffffn) return false; // ::ffff:0:0/96 IPv4-mapped
  if (((val >> 118n) & 0x3ffn) === 0x3fan) return false; // fe80::/10 link-local unicast
  if (((val >> 120n) & 0xffn) === 0xffn) return false; // ff00::/8 multicast
  return true;
}

// Global unicast IPv6: matches Go netip.Addr.IsGlobalUnicast() && !IsPrivate() && !Is4In6() (rejects fc00::/7 ULA too).
function isGlobalUnicastIpv6(val: bigint): boolean {
  return isAllowedIpv6Value(val) && ((val >> 121n) & 0x7fn) !== 0x7en;
}

// Matches internal/config/virtual.go: validUnicast(a) && !a.IsLinkLocalUnicast() && !a.Is4In6() across the prefix.
function isAllowedVirtualPrefix(prefix: ParsedPrefix): boolean {
  const maxBits = prefix.family === 4 ? 32 : 128;
  const last = prefix.network | ((1n << BigInt(maxBits - prefix.bits)) - 1n);
  if (prefix.family === 4) {
    return isAllowedIpv4Value(prefix.ip.value) && isAllowedIpv4Value(prefix.network) && isAllowedIpv4Value(last);
  }
  return isAllowedIpv6Value(prefix.ip.value) && isAllowedIpv6Value(prefix.network) && isAllowedIpv6Value(last);
}

// Where a saved virtual IP is referenced by DNS or targeted by NAT port forwards.
export function virtualAddressUses(vip: VirtualAddress, snapshot: Snapshot): VirtualIpUse[] {
  const found: VirtualIpUse[] = [];
  const dns = snapshot.value.dns;
  const usedByDns = dns?.virtualAddresses?.includes(vip.id)
    || dns?.resolverVip?.ipv4?.virtualAddressId === vip.id
    || dns?.resolverVip?.ipv6?.virtualAddressId === vip.id;
  if (usedByDns) {
    found.push({ key: 'dns', label: t('virtualIps.use.dns'), to: '/network/dns', locksAddress: false });
  }
  if (virtualAddressKind(vip) === 'address') {
    const vipPrefix = parsePrefix(vip.address);
    if (vipPrefix) {
      (snapshot.value.nat?.portForwards ?? []).forEach((pf, index) => {
        const targetIp = pf.target?.address ? parseIp(pf.target.address) : null;
        if (targetIp && prefixContains(vipPrefix, targetIp)) {
          found.push({
            key: `pfw:${pf.id}`,
            label: t('virtualIps.use.portForward', { number: index + 1, name: pf.name }),
            to: '/firewall/nat',
            locksAddress: true,
          });
        }
      });
    }
  }
  return found;
}

export function checkVirtualIp(
  name: string,
  address: string,
  existingVips: Array<SavedObject<VirtualAddress>>,
  editingId?: string,
  options?: {
    kind?: VirtualAddressKind;
    segment?: string;
    hostSegment?: string;
    segments?: Segment[];
    links?: SavedLink[];
  },
): { errors: Map<string, string>; duplicate: boolean; stale: boolean } {
  const kind: VirtualAddressKind = virtualAddressKind({ kind: options?.kind });
  const trimmedName = name.trim();
  const trimmedAddress = address.trim();
  const errors = new Map<string, string>();
  let duplicate = false;
  let stale = false;

  if (!trimmedName) {
    errors.set('name', t('virtualIps.error.nameRequired'));
  } else if (existingVips.some((v) => v.value.id !== editingId && v.value.name === trimmedName)) {
    errors.set('name', t('virtualIps.error.nameTaken'));
    duplicate = true;
    stale = true;
  }

  const others = existingVips.filter((v) => v.value.id !== editingId);
  const segments = options?.segments;
  const links = options?.links;

  if (kind === 'proxyNdp') {
    const segmentId = (options?.segment ?? '').trim();
    const hostSegmentId = (options?.hostSegment ?? '').trim();
    const chosenSegment = segments?.find((s) => s.id === segmentId);
    const chosenHostSegment = segments?.find((s) => s.id === hostSegmentId);
    const chosenLink = chosenSegment && links ? links.find((l) => l.id === chosenSegment.link) : undefined;

    if (!segmentId) {
      errors.set('segment', t('virtualIps.error.uplinkRequired'));
    } else if (segments && !chosenSegment) {
      errors.set('segment', t('virtualIps.error.uplinkMissing'));
      stale = true;
    } else if (chosenLink?.kind === 'pppoe') {
      errors.set('segment', t('virtualIps.error.uplinkPppoe'));
      stale = true;
    } else if (chosenSegment && !isProxyNdpUplinkSegment(chosenSegment, links)) {
      errors.set('segment', t('virtualIps.error.uplinkAddressing'));
      stale = true;
    }

    const chosenHostLink = chosenHostSegment && links ? links.find((l) => l.id === chosenHostSegment.link) : undefined;

    if (!hostSegmentId) {
      errors.set('hostSegment', t('virtualIps.error.hostSegmentRequired'));
    } else if (segments && !chosenHostSegment) {
      errors.set('hostSegment', t('virtualIps.error.hostSegmentMissing'));
      stale = true;
    } else if (segmentId && hostSegmentId === segmentId) {
      errors.set('hostSegment', t('virtualIps.error.hostSegmentSame'));
    } else if (chosenHostLink?.kind === 'pppoe') {
      errors.set('hostSegment', t('virtualIps.error.hostSegmentPppoe'));
      stale = true;
    } else if (chosenHostSegment && !isProxyNdpHostSegment(chosenHostSegment, links)) {
      errors.set('hostSegment', t('virtualIps.error.hostSegmentAddressing'));
      stale = true;
    }

    if (!trimmedAddress) {
      errors.set('address', t('virtualIps.error.ndpAddressRequired'));
    } else if (trimmedAddress.includes('%')) {
      errors.set('address', t('virtualIps.error.addressZone'));
    } else {
      const parsed = parseIp(trimmedAddress);
      if (!parsed || parsed.family !== 6 || !isGlobalUnicastIpv6(parsed.value)) {
        errors.set('address', t('virtualIps.error.ndpAddressInvalid'));
      } else {
        const uplinkSubnets = chosenSegment ? staticIpv6Subnets(chosenSegment) : [];
        if (uplinkSubnets.length > 0 && !uplinkSubnets.some((sub) => prefixContains(sub.prefix, parsed))) {
          errors.set('address', t('virtualIps.error.ndpAddressOffSubnet'));
          stale = true;
        }
        if (!errors.has('address') && segments) {
          const hitsStatic = segments.some((seg) => staticSegmentPrefixes(seg).some((sub) => sub.family === 6 && sub.ip.value === parsed.value));
          if (hitsStatic) {
            errors.set('address', t('virtualIps.error.ndpAddressStatic'));
            stale = true;
          }
        }
        if (!errors.has('address') && segments) {
          const hitsGateway = segments.some((seg) => {
            if (seg.addressing.ipv6.mode !== 'static') return false;
            const gw = seg.addressing.ipv6.gateway ? parseIp(seg.addressing.ipv6.gateway) : null;
            return gw !== null && gw.family === 6 && gw.value === parsed.value;
          });
          if (hitsGateway) {
            errors.set('address', t('virtualIps.error.ndpAddressGateway'));
            stale = true;
          }
        }
        if (!errors.has('address') && segments) {
          const otherSeg = segments.find((seg) => seg.id !== segmentId && staticSegmentPrefixes(seg).some((sub) => sub.family === 6 && prefixContains(sub, parsed)));
          if (otherSeg) {
            errors.set(
              'address',
              otherSeg.id === hostSegmentId
                ? t('virtualIps.error.ndpAddressHostSubnet')
                : t('virtualIps.error.ndpAddressOtherSubnet'),
            );
            stale = true;
          }
        }
        if (!errors.has('address')) {
          for (const other of others) {
            const otherPrefix = parsePrefix(other.value.address);
            if (!otherPrefix || !prefixContains(otherPrefix, parsed)) continue;
            const otherKind = virtualAddressKind(other.value);
            if (otherKind === 'proxyNdp') {
              errors.set('address', t('virtualIps.error.ndpAddressTaken'));
            } else {
              errors.set('address', t('virtualIps.error.ndpAddressOverlaps'));
            }
            duplicate = true;
            stale = true;
            break;
          }
        }
      }
    }

    return { errors, duplicate, stale };
  }

  if (kind === 'proxyArp') {
    const segmentId = (options?.segment ?? '').trim();
    const chosenSegment = segments?.find((s) => s.id === segmentId);
    const chosenSubnets = chosenSegment ? staticIpv4Subnets(chosenSegment).filter((sub) => sub.prefix.bits < 32) : [];

    if (!segmentId) {
      errors.set('segment', t('virtualIps.error.arpSegment'));
    } else if (segments && chosenSubnets.length === 0) {
      errors.set('segment', t('virtualIps.error.arpSegment'));
      stale = true;
    }

    if (!trimmedAddress) {
      errors.set('address', t('virtualIps.error.arpAddressRequired'));
    } else if (trimmedAddress.includes('%')) {
      errors.set('address', t('virtualIps.error.addressZone'));
    } else {
      const parsed = parsePrefix(trimmedAddress);
      if (parsed && parsed.family === 6) {
        errors.set('address', t('virtualIps.error.arpIpv6'));
      } else if (!parsed || parsed.family !== 4 || !isAllowedVirtualPrefix(parsed)) {
        errors.set('address', t('virtualIps.error.arpAddressInvalid'));
      } else if (parsed.bits < 24) {
        errors.set('address', t('virtualIps.error.arpPrefixLength'));
      } else if (trimmedAddress.includes('/') && parsed.ip.value !== parsed.network) {
        errors.set('address', t('virtualIps.error.hostBits'));
      } else {
        if (chosenSubnets.length > 0 && !chosenSubnets.some((sub) => prefixContainsPrefix(sub.prefix, parsed))) {
          errors.set('address', t('virtualIps.error.arpAddressOffSubnet'));
          stale = true;
        }
        if (!errors.has('address') && segments) {
          const hitsStatic = segments.some((seg) => staticIpv4Subnets(seg).some((sub) => prefixContains(parsed, sub.prefix.ip)));
          if (hitsStatic) {
            errors.set('address', t('virtualIps.error.arpAddressStatic'));
            stale = true;
          }
        }
        if (!errors.has('address') && segments) {
          const hitsGateway = segments.some((seg) => {
            if (seg.addressing.ipv4.mode !== 'static') return false;
            const gw = seg.addressing.ipv4.gateway ? parseIp(seg.addressing.ipv4.gateway) : null;
            return gw !== null && gw.family === 4 && prefixContains(parsed, gw);
          });
          if (hitsGateway) {
            errors.set('address', t('virtualIps.error.arpAddressGateway'));
            stale = true;
          }
        }
        if (!errors.has('address')) {
          for (const other of others) {
            const otherPrefix = parsePrefix(other.value.address);
            if (!otherPrefix || !prefixesOverlap(parsed, otherPrefix)) continue;
            errors.set(
              'address',
              virtualAddressKind(other.value) === 'proxyArp'
                ? t('virtualIps.error.arpOverlapsArp')
                : t('virtualIps.error.arpOverlapsHeld'),
            );
            duplicate = true;
            stale = true;
            break;
          }
        }
      }
    }

    return { errors, duplicate, stale };
  }

  if (!trimmedAddress) {
    errors.set('address', t('virtualIps.error.addressRequired'));
  } else if (trimmedAddress.includes('%')) {
    errors.set('address', t('virtualIps.error.addressZone'));
  } else {
    const parsed = parsePrefix(trimmedAddress);
    if (!parsed || !isAllowedVirtualPrefix(parsed)) {
      errors.set('address', t('virtualIps.error.addressInvalid'));
    } else if (parsed.family === 4 && parsed.bits < 24) {
      errors.set('address', t('virtualIps.error.ipv4PrefixLength'));
    } else if (parsed.family === 6 && parsed.bits < 48) {
      errors.set('address', t('virtualIps.error.ipv6PrefixLength'));
    } else if (trimmedAddress.includes('/') && parsed.ip.value !== parsed.network) {
      errors.set('address', t('virtualIps.error.hostBits'));
    } else {
      if (segments && segments.some((seg) => staticSegmentPrefixes(seg).some((sub) => prefixesOverlap(parsed, sub)))) {
        errors.set('address', t('virtualIps.error.overlapsSegment'));
        stale = true;
      }
      if (!errors.has('address')) {
        const parsedSingle = isSinglePrefix(parsed);
        for (const other of others) {
          const otherPrefix = parsePrefix(other.value.address);
          if (!otherPrefix || !prefixesOverlap(parsed, otherPrefix)) continue;
          const otherKind = virtualAddressKind(other.value);
          if (otherKind === 'proxyArp') {
            errors.set('address', t('virtualIps.error.overlapsArp'));
          } else if (otherKind === 'proxyNdp') {
            errors.set('address', t('virtualIps.error.overlapsNdp'));
          } else if (parsedSingle && isSinglePrefix(otherPrefix)) {
            errors.set('address', t('virtualIps.error.addressTaken'));
          } else {
            errors.set('address', t('virtualIps.error.overlapsOther'));
          }
          duplicate = true;
          stale = true;
          break;
        }
      }
    }
  }

  return { errors, duplicate, stale };
}
