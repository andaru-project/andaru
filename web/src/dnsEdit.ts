import { fieldErrors } from './api';
import { t } from './i18n';
import { newRowKey, parseDecimalInt, parseIpv6Groups, staticIpv4 } from './dhcpEdit';
import { isIpv6Uplink, isUplink } from './networkHelpers';
import type { DnsMode, DnsResolverVipFamily, DnsService, DnsUpstreamProtocol, ResolverVipMode, Segment, Snapshot } from './types';

export interface DnsUpstreamDraft {
  key: number;
  address: string;
  tlsName: string;
  relay?: string;
}

export interface DnsDraft {
  mode: DnsMode;
  protocol: DnsUpstreamProtocol;
  upstreams: DnsUpstreamDraft[];
  segments: string[];
  virtualAddresses: string[];
  localDomain: string;
  searchDomains: string;
  registerLeases: boolean;
  dot: boolean;
  doh: boolean;
  doq: boolean;
  encryptedName: string;
  certificate: string;
  dohPort: string;
  dnr: boolean;
  dnrDohPort: string;
  resolverVip4Mode: 'none' | ResolverVipMode;
  resolverVip4Address: string;
  resolverVip4Id: string;
  resolverVip6Mode: 'none' | ResolverVipMode;
  resolverVip6Address: string;
  resolverVip6Id: string;
  resolverVipOnly: boolean;
}

export const resolverVipOn = (draft: DnsDraft) => draft.resolverVip4Mode !== 'none' || draft.resolverVip6Mode !== 'none';

const defaultDohPort = 4443;
const firstDohPort = 1024; // pfBlockerNG's Core may open none below it

export const encryptedDnsOn = (draft: DnsDraft) => draft.dot || draft.doh || draft.doq;

export const encryptedDnsName = (draft: DnsDraft) => draft.encryptedName.trim().toLowerCase();

// dohPort is the port that DNS over HTTPS can have, or null.
export function dohPort(draft: DnsDraft): number | null {
  const port = parseDecimalInt(draft.dohPort.trim());
  return port >= firstDohPort && port <= 65535 ? port : null;
}

// dnrDohPort is the optional DoH port advertised via DNR (1-65535), or null when unset or invalid.
export function dnrDohPort(draft: DnsDraft): number | null {
  const trimmed = draft.dnrDohPort.trim();
  if (!trimmed) return null;
  const port = parseDecimalInt(trimmed);
  return port >= 1 && port <= 65535 ? port : null;
}

const words = (raw: string) => raw.split(/[\s,]+/).filter(Boolean);

// First non-link-local static IPv6 address on a static or delegated segment, matching the engine's servedV6().
export function servedDnsIpv6(segment: Segment): string | null {
  const mode = segment.addressing.ipv6.mode;
  if (mode !== 'static' && mode !== 'delegated') return null;
  for (const raw of segment.addressing.ipv6.addresses ?? []) {
    const [addr, bitsRaw] = raw.split('/');
    if (!addr || !bitsRaw || addr.includes('%')) continue;
    const bits = parseDecimalInt(bitsRaw);
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) continue;
    const groups = parseIpv6Groups(addr);
    if (!groups) continue;
    const first = parseInt(groups[0], 16);
    // Reject link-local fe80::/10, multicast ff00::/8, unspecified ::, and loopback ::1.
    if ((first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00) continue;
    const allZeroPrefix = groups.slice(0, 7).every((g) => g === '0');
    if (allZeroPrefix && (groups[7] === '0' || groups[7] === '1')) continue;
    return addr;
  }
  return null;
}

// Addresses the DNS service will listen on for a segment (first static IPv4, link-local only when there is no other, and/or first non-link-local IPv6).
export function dnsListenAddresses(segment: Segment): string[] {
  const out: string[] = [];
  const all = staticIpv4(segment);
  const v4 = all.find((a) => !a.own.startsWith('169.254.')) ?? all[0];
  if (v4) out.push(v4.own);
  const v6 = servedDnsIpv6(segment);
  if (v6) out.push(v6);
  return out;
}

export function isDnsEligibleSegment(segment: Segment): boolean {
  return dnsListenAddresses(segment).length > 0;
}

// pfB-DNS answers on no link-local IPv4 address, so an apply refuses a segment that has no other.
export const linkLocalOnly = (segment: Segment) => dnsListenAddresses(segment)[0]?.startsWith('169.254.') ?? false;

export function defaultDnsSegments(snapshot: Snapshot): string[] {
  // A segment that reaches out is an uplink, whatever its zone is called.
  const linksById = new Map(snapshot.value.links.map((l) => [l.id, l]));
  return snapshot.value.segments
    .filter((s) => isDnsEligibleSegment(s) && !linkLocalOnly(s) && !isUplink(s, linksById) && !isIpv6Uplink(s))
    .slice(0, 64)
    .map((s) => s.id);
}

export function dnsDraftOf(dns: DnsService | null | undefined, snapshot: Snapshot): DnsDraft {
  const upstreams = (dns?.upstreams ?? []).map((u) => ({
    key: newRowKey(),
    address: u.address ?? '',
    tlsName: u.tlsName ?? '',
    relay: u.relay,
  }));
  return {
    mode: dns?.mode ?? 'recursive',
    protocol: dns?.upstreams?.[0]?.protocol ?? 'do53',
    upstreams,
    segments: dns ? [...dns.segments] : defaultDnsSegments(snapshot),
    virtualAddresses: [...(dns?.virtualAddresses ?? [])],
    localDomain: dns?.localDomain ?? 'home.arpa',
    searchDomains: (dns?.searchDomains ?? []).join(', '),
    registerLeases: dns?.registerLeases ?? true,
    dot: dns?.encrypted?.dot ?? false,
    doh: dns?.encrypted?.doh ?? false,
    doq: dns?.encrypted?.doq ?? false,
    encryptedName: dns?.encrypted?.name ?? '',
    certificate: dns?.encrypted?.certificate ?? '',
    dohPort: String(dns?.encrypted?.dohPort || defaultDohPort),
    dnr: dns?.encrypted?.dnr ?? false,
    dnrDohPort: dns?.encrypted?.dnrDohPort ? String(dns.encrypted.dnrDohPort) : '',
    resolverVip4Mode: dns?.resolverVip?.ipv4?.mode ?? 'none',
    resolverVip4Address: dns?.resolverVip?.ipv4?.address ?? '',
    resolverVip4Id: dns?.resolverVip?.ipv4?.virtualAddressId ?? '',
    resolverVip6Mode: dns?.resolverVip?.ipv6?.mode ?? 'none',
    resolverVip6Address: dns?.resolverVip?.ipv6?.address ?? '',
    resolverVip6Id: dns?.resolverVip?.ipv6?.virtualAddressId ?? '',
    resolverVipOnly: dns?.resolverVip?.vipOnly ?? false,
  };
}

const isBlankUpstream = (u: DnsUpstreamDraft, protocol: DnsUpstreamProtocol) =>
  protocol === 'odoh' ? !u.tlsName.trim() && !u.relay?.trim() : !u.address.trim() && (protocol === 'do53' || !u.tlsName.trim());

// Drop blank upstream rows in forward mode before validation and submission so indices match server errors 1:1.
export function pruneDnsDraft(draft: DnsDraft): DnsDraft {
  if (draft.mode !== 'forward') return draft;
  const nonBlank = draft.upstreams.filter((u) => !isBlankUpstream(u, draft.protocol));
  return {
    ...draft,
    upstreams: nonBlank.length > 0 ? nonBlank : draft.upstreams.slice(0, 1),
  };
}

export function checkDns(draft: DnsDraft): Map<string, string> {
  const found = new Map<string, string>();
  if (draft.mode === 'forward') {
    if (draft.upstreams.length === 0) {
      found.set('upstreams', t('dns.validation.upstreamRequired'));
    } else if (draft.upstreams.length > 8) {
      found.set('upstreams', t('dns.validation.upstreamsMax'));
    }
    draft.upstreams.forEach((u, i) => {
      if (draft.protocol === 'odoh') {
        if (!u.tlsName.trim()) found.set(`upstreams/${i}/tlsName`, t('dns.odoh.hostnameRequired'));
        if (!u.relay?.trim()) found.set(`upstreams/${i}/relay`, t('dns.odoh.relayHelp'));
        return;
      }
      if (!u.address.trim()) found.set(`upstreams/${i}/address`, t('dns.validation.address'));
      if (draft.protocol !== 'do53' && !u.tlsName.trim()) {
        found.set(`upstreams/${i}/tlsName`, t('dns.validation.tlsName'));
      }
    });
  }
  if (draft.segments.length > 64) {
    found.set('segments', t('dns.validation.segmentsMax'));
  }
  if (draft.virtualAddresses.length > 64) {
    found.set('virtualAddresses', t('dns.validation.virtualAddressesMax'));
  }
  if (draft.localDomain.trim().length > 189) {
    found.set('localDomain', t('dns.validation.localDomainLength'));
  }
  if (words(draft.searchDomains).length > 8) {
    found.set('searchDomains', t('dns.validation.searchDomainsMax'));
  }
  if (encryptedDnsOn(draft)) {
    if (!draft.encryptedName.trim()) found.set('encrypted/name', t('dns.validation.encryptedName'));
    if (!draft.certificate) found.set('encrypted/certificate', t('dns.validation.certificate'));
  }
  if (draft.doh && dohPort(draft) === null) {
    found.set('encrypted/dohPort', t('dns.validation.dohPort'));
  }
  if (draft.dnr && draft.doh && draft.dnrDohPort.trim() && dnrDohPort(draft) === null) {
    found.set('encrypted/dnrDohPort', t('dns.validation.dnrDohPort'));
  }
  if (draft.resolverVip4Mode === 'vip' && !draft.resolverVip4Id) {
    found.set('resolverVip/ipv4/virtualAddressId', t('dns.validation.resolverVipSelect'));
  }
  if (draft.resolverVip6Mode === 'vip' && !draft.resolverVip6Id) {
    found.set('resolverVip/ipv6/virtualAddressId', t('dns.validation.resolverVipSelect'));
  }
  return found;
}

export function dnsPayload(draft: DnsDraft): DnsService {
  const value: DnsService = {
    mode: draft.mode,
    segments: Array.from(new Set(draft.segments)).sort(),
    registerLeases: draft.registerLeases,
  };
  if (draft.mode === 'forward') {
    const upstreams = draft.upstreams
      .filter((u) => !isBlankUpstream(u, draft.protocol))
      .map((u) => ({
        protocol: draft.protocol,
        ...(draft.protocol === 'odoh' ? { relay: u.relay?.trim() } : { address: u.address.trim() }),
        ...(draft.protocol !== 'do53' ? { tlsName: u.tlsName.trim() } : {}),
      }));
    if (upstreams.length > 0) value.upstreams = upstreams;
  }
  if (draft.localDomain.trim()) value.localDomain = draft.localDomain.trim();
  const search = words(draft.searchDomains);
  if (search.length > 0) value.searchDomains = search;
  if (draft.virtualAddresses.length > 0) {
    value.virtualAddresses = Array.from(new Set(draft.virtualAddresses)).sort();
  }
  // Off, it goes as a whole: a certificate that it still named could not be deleted.
  if (encryptedDnsOn(draft)) {
    const advertisedDohPort = draft.dnr && draft.doh ? dnrDohPort(draft) : null;
    value.encrypted = {
      dot: draft.dot,
      doh: draft.doh,
      doq: draft.doq,
      // Without DNS over HTTPS its port is hidden, whatever is in it.
      dohPort: dohPort(draft) ?? defaultDohPort,
      name: encryptedDnsName(draft),
      certificate: draft.certificate,
      ...(draft.dnr ? { dnr: true } : {}),
      ...(advertisedDohPort !== null ? { dnrDohPort: advertisedDohPort } : {}),
    };
  }
  if (resolverVipOn(draft)) {
    const familyPayload = (mode: 'none' | ResolverVipMode, address: string, id: string): DnsResolverVipFamily | undefined => {
      if (mode === 'auto') {
        const trimmed = address.trim();
        return trimmed ? { mode: 'auto', address: trimmed } : { mode: 'auto' };
      }
      if (mode === 'vip') return { mode: 'vip', virtualAddressId: id };
      return undefined;
    };
    const ipv4 = familyPayload(draft.resolverVip4Mode, draft.resolverVip4Address, draft.resolverVip4Id);
    const ipv6 = familyPayload(draft.resolverVip6Mode, draft.resolverVip6Address, draft.resolverVip6Id);
    value.resolverVip = {
      ...(ipv4 ? { ipv4 } : {}),
      ...(ipv6 ? { ipv6 } : {}),
      ...(draft.resolverVipOnly ? { vipOnly: true } : {}),
    };
  }
  return value;
}

// Map engine JSON pointer error paths onto rendered field keys; anything unrendered maps to "" for the top banner.
export function dnsErrors(error: unknown, protocol?: DnsUpstreamProtocol): Map<string, string> {
  return fieldErrors(error, (path) => {
    if (!path || path === '/dns' || path.startsWith('/segments/')) return '';
    const clean = path.replace(/^\/dns\//, '').replace(/^\//, '');
    if (/^(searchDomains|segments|virtualAddresses)(\/\d+)?$/.test(clean)) return clean.split('/')[0];
    if (/^upstreams(\/\d+(\/protocol)?)?$/.test(clean)) return 'upstreams';
    if (/^upstreams\/\d+\/address$/.test(clean)) return protocol === 'odoh' ? 'upstreams' : clean;
    if (/^upstreams\/\d+\/tlsName$/.test(clean)) return protocol === 'do53' ? 'upstreams' : clean;
    if (/^upstreams\/\d+\/relay$/.test(clean)) return protocol === 'odoh' ? clean : 'upstreams';
    if (/^encrypted\/(dot|doq|dohPort|name|certificate|dnr|dnrDohPort)$/.test(clean)) return clean;
    if (/^resolverVip(\/vipOnly|\/(ipv4|ipv6)\/(address|virtualAddressId))?$/.test(clean)) return clean;
    if (clean === 'mode' || clean === 'localDomain' || clean === 'registerLeases') return clean;
    return '';
  });
}
