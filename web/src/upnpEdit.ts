import { fieldErrors } from './api';
import { newRowKey } from './dhcpEdit';
import type { SavedLink, Segment, UpnpRule, UpnpService } from './types';

type Links = Pick<SavedLink, 'id' | 'kind'>[];

export type UpnpAddressMode = 'interface' | 'override' | 'stun';

export interface UpnpRuleDraft extends UpnpRule {
  key: number;
}

export interface UpnpDraft {
  enabled: boolean;
  externalSegment: string;
  listenSegments: string[];
  upnp: boolean;
  natpmp: boolean;
  secureMode: boolean;
  addressMode: UpnpAddressMode;
  externalAddress: string;
  stunHost: string;
  stunPort: string;
  downloadKbps: string;
  uploadKbps: string;
  acl: UpnpRuleDraft[];
}

// An IPv4 uplink, as the engine judges one: a static gateway, DHCPv4 or a PPPoE link that takes IPv4.
export function isUpnpExternal(segment: Segment, links: Links): boolean {
  const v4 = segment.addressing.ipv4;
  return Boolean(v4.gateway) || v4.mode === 'dhcp' || (links.find((l) => l.id === segment.link)?.kind === 'pppoe' && v4.mode !== 'none');
}

// A segment that may listen: a static IPv4 address, and no uplink of either family.
export function isUpnpListener(segment: Segment, links: Links): boolean {
  const v6 = segment.addressing.ipv6;
  const uplink6 = Boolean(v6.gateway) || v6.mode === 'dhcp6' || v6.mode === 'slaac';
  return !isUpnpExternal(segment, links) && !uplink6 && segment.addressing.ipv4.mode === 'static'
    && (segment.addressing.ipv4.addresses ?? []).length > 0;
}

// The network of a static IPv4 address such as 192.168.1.1/24, as 192.168.1.0/24.
export function ipv4Network(cidr: string): string {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (!match) return '';
  const octets = match.slice(1, 5).map(Number);
  const length = Number(match[5]);
  if (octets.some((o) => o > 255) || length > 32) return '';
  const value = octets.reduce((acc, o) => acc * 256 + o, 0);
  const size = 2 ** (32 - length);
  const network = Math.floor(value / size) * size;
  return `${[24, 16, 8, 0].map((shift) => Math.floor(network / 2 ** shift) % 256).join('.')}/${length}`;
}

export const newUpnpRule = (address = ''): UpnpRuleDraft => ({ key: newRowKey(), action: 'allow', address, ports: '1024-65535', description: '' });

export function upnpDraftOf(value: UpnpService | null | undefined, segments: Segment[], links: Links): UpnpDraft {
  if (!value) {
    const external = segments.find((s) => isUpnpExternal(s, links));
    const listen = segments.find((s) => isUpnpListener(s, links));
    const network = listen ? ipv4Network(listen.addressing.ipv4.addresses?.[0] ?? '') : '';
    return {
      enabled: true, externalSegment: external?.id ?? '', listenSegments: listen ? [listen.id] : [], upnp: true, natpmp: true, secureMode: true,
      addressMode: 'interface', externalAddress: '', stunHost: '', stunPort: '', downloadKbps: '', uploadKbps: '',
      acl: network ? [newUpnpRule(network)] : [],
    };
  }
  return {
    enabled: value.enabled,
    externalSegment: value.externalSegment,
    listenSegments: [...value.listenSegments],
    upnp: value.upnp,
    natpmp: value.natpmp,
    secureMode: value.secureMode ?? true,
    addressMode: value.externalAddress ? 'override' : value.stun ? 'stun' : 'interface',
    externalAddress: value.externalAddress ?? '',
    stunHost: value.stun?.host ?? '',
    stunPort: value.stun?.port ? String(value.stun.port) : '',
    downloadKbps: value.downloadKbps ? String(value.downloadKbps) : '',
    uploadKbps: value.uploadKbps ? String(value.uploadKbps) : '',
    acl: (value.acl ?? []).map((r) => ({ ...r, description: r.description ?? '', key: newRowKey() })),
  };
}

export function upnpPayload(draft: UpnpDraft): UpnpService {
  const out: UpnpService = {
    enabled: draft.enabled,
    externalSegment: draft.externalSegment,
    listenSegments: draft.listenSegments,
    upnp: draft.upnp,
    natpmp: draft.natpmp,
    secureMode: draft.secureMode,
  };
  if (draft.addressMode === 'override') out.externalAddress = draft.externalAddress.trim();
  if (draft.addressMode === 'stun') {
    out.stun = { host: draft.stunHost.trim() };
    if (draft.stunPort.trim()) out.stun.port = Number(draft.stunPort);
  }
  if (draft.downloadKbps.trim()) out.downloadKbps = Number(draft.downloadKbps);
  if (draft.uploadKbps.trim()) out.uploadKbps = Number(draft.uploadKbps);
  if (draft.acl.length > 0) {
    out.acl = draft.acl.map(({ action, address, ports, description }) => {
      const rule: UpnpRule = { action, address: address.trim(), ports: ports.trim() };
      if (description?.trim()) rule.description = description.trim();
      return rule;
    });
  }
  return out;
}

const integer = (s: string, min: number, max: number) => /^\d+$/.test(s.trim()) && Number(s) >= min && Number(s) <= max;

// checkUpnp catches what the browser can before the engine judges the rest.
export function checkUpnp(draft: UpnpDraft): Map<string, string> {
  const found = new Map<string, string>();
  if (!draft.externalSegment) found.set('externalSegment', 'Choose the uplink clients open ports on.');
  if (draft.enabled && draft.listenSegments.length === 0) found.set('listenSegments', 'Choose at least one LAN segment to listen on.');
  if (draft.enabled && !draft.upnp && !draft.natpmp) found.set('upnp', 'Turn on UPnP IGD, NAT-PMP/PCP or both.');
  if (draft.addressMode === 'override' && !draft.externalAddress.trim()) found.set('externalAddress', 'Enter the public IPv4 address.');
  if (draft.addressMode === 'stun' && !draft.stunHost.trim()) found.set('stun/host', 'Enter a STUN server.');
  if (draft.addressMode === 'stun' && draft.stunPort.trim() && !integer(draft.stunPort, 1, 65535)) found.set('stun/port', 'Enter a port from 1 to 65535.');
  for (const field of ['downloadKbps', 'uploadKbps'] as const) {
    if (draft[field].trim() && !integer(draft[field], 1, 100_000_000)) found.set(field, 'Enter a whole number of kbit/s.');
  }
  draft.acl.forEach((rule, i) => {
    if (!rule.address.trim()) found.set(`acl/${i}/address`, 'Enter an IPv4 network.');
    if (!rule.ports.trim()) found.set(`acl/${i}/ports`, 'Enter a port or a range.');
  });
  return found;
}

// upnpErrors maps the engine's refusals onto the form's fields.
export function upnpErrors(error: unknown): Map<string, string> {
  return fieldErrors(error, (path) => {
    // A singleton's own write answers paths below it (/acl/0/address); a batch names it (/upnp/acl/0/address).
    const clean = path.replace(/^\/upnp(?=\/|$)/, '').replace(/^\//, '');
    if (/^acl\/\d+\/(address|ports|description)$/.test(clean)) return clean;
    if (/^listenSegments(\/\d+)?$/.test(clean)) return 'listenSegments';
    if (/^stun\/(host|port)$/.test(clean)) return clean;
    if (/^(externalSegment|upnp|natpmp|externalAddress|stun|downloadKbps|uploadKbps|acl)$/.test(clean)) return clean === 'natpmp' ? 'upnp' : clean;
    return '';
  });
}
