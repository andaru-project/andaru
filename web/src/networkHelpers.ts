import { parseIpv6Groups } from './dhcpEdit';
import type { LinkStatus, SavedLink, Segment } from './types';
import { kernelName } from './zones';

export interface ParsedIp {
  family: 4 | 6;
  value: bigint;
}

export interface ParsedPrefix {
  family: 4 | 6;
  ip: ParsedIp;
  network: bigint;
  mask: bigint;
  bits: number;
}

// webInterfacePort is where andaru-web listens on the management addresses (internal/render/web.go).
export const webInterfacePort = 8443;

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
    return { family: 4, value };
  }
  const groups = parseIpv6Groups(s);
  if (!groups) return null;
  if (groups.slice(0, 5).every((g) => g === '0') && groups[5] === 'ffff') return null;
  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return { family: 6, value };
}

export function parsePrefix(raw: string): ParsedPrefix | null {
  const s = raw.trim();
  if (!s || /\s/.test(s)) return null;
  const slash = s.indexOf('/');
  const ip = parseIp(slash < 0 ? s : s.slice(0, slash));
  if (!ip) return null;
  const maxBits = ip.family === 4 ? 32 : 128;
  let bits = maxBits;
  if (slash >= 0) {
    const lenStr = s.slice(slash + 1);
    if (!/^(?:0|[1-9]\d{0,2})$/.test(lenStr)) return null;
    bits = Number(lenStr);
    if (bits > maxBits) return null;
  }
  const full = ip.family === 4 ? ipv4Max : ipv6Max;
  const mask = bits === 0 ? 0n : (full << BigInt(maxBits - bits)) & full;
  return { family: ip.family, ip, network: ip.value & mask, mask, bits };
}

export function prefixContains(prefix: ParsedPrefix, ip: ParsedIp): boolean {
  return prefix.family === ip.family && (ip.value & prefix.mask) === prefix.network;
}

export function isUplink(segment: Segment, linksById: Map<string, SavedLink>): boolean {
  const link = linksById.get(segment.link);
  return Boolean(segment.addressing.ipv4.gateway) || segment.addressing.ipv4.mode === 'dhcp' || link?.kind === 'pppoe';
}

export function isIpv6Uplink(segment: Segment): boolean {
  return Boolean(segment.addressing.ipv6.gateway) || segment.addressing.ipv6.mode === 'slaac' || segment.addressing.ipv6.mode === 'dhcp6';
}

const virtualKernelKind: Record<string, string> = { vlan: 'vlan', bridge: 'bridge', bond: 'bond', pppoe: 'ppp' };

// Match a saved link to its live LinkStatus by unique permanent MAC (Ethernet) or derived kernel name + kind (virtual links).
export function findLiveLink(link: SavedLink | undefined, links: SavedLink[], liveLinks: LinkStatus[]): LinkStatus | undefined {
  if (!link) return undefined;
  if (link.kind === 'ethernet') {
    if (link.permanentMac) {
      const targetMac = link.permanentMac.toLowerCase();
      const matches = liveLinks.filter((l) => l.linkType === 'ether' && !l.kind && (l.permanentAddress ?? l.linkAddress)?.toLowerCase() === targetMac);
      return matches.length === 1 ? matches[0] : undefined;
    }
    return liveLinks.find((l) => l.name === link.name);
  }
  const derived = kernelName(link, links);
  const expectedKind = virtualKernelKind[link.kind];
  return derived ? liveLinks.find((l) => l.name === derived && (!expectedKind || l.kind === expectedKind)) : undefined;
}
