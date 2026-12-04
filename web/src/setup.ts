import { t } from './i18n';
import { nextPppoeSecretName } from './interfaceEdit';
import { firewallZone, type ConfigBatchOperation, type Snapshot } from './types';

export interface SetupNetworkDraft {
  mgmtMac: string;
  mgmtName: string;
  mgmtIpv4Address: string;
  mgmtIpv6Mode: 'none' | 'static' | 'delegated';
  mgmtIpv6Address: string;
  mgmtIpv6RaMode: 'unmanaged' | 'router' | 'disabled';
  serveDhcp: boolean;
  dhcpStart: string;
  dhcpEnd: string;
  serveDns: boolean;
  wanMac: string;
  wanName: string;
  wanIpv4Mode: 'dhcp' | 'pppoe' | 'static' | 'none';
  wanIpv4Address: string;
  wanIpv4Gateway: string;
  wanPppoeUsername: string;
  wanPppoePassword: string;
  wanPppoeVlanId: string;
  wanIpv6Mode: 'none' | 'dhcp6' | 'slaac' | 'static';
  wanIpv6Address: string;
  wanIpv6Gateway: string;
  wanDhcp6PrefixLen: string;
  wanDnsServers: string;
}

export interface SetupSingletonVersions {
  management?: string;
  dns?: string;
  natOutbound?: string;
  existingSecrets?: string[];
}

/** The saved management segment and its zone, which the assistant builds on instead of creating its own. */
export interface SetupManagement {
  segment: string;
  zone: string;
}

// The parts of a saved configuration the install seed and a factory reset write; every other part is empty there.
const managementParts = new Set(['schemaVersion', 'links', 'segments', 'zones', 'management', 'aliases']);

function empty(value: unknown): boolean {
  return value == null || (Array.isArray(value) ? value.length === 0 : typeof value === 'object' && Object.values(value).every(empty));
}

/**
 * Whether a saved configuration holds nothing beyond the management network, as the install seed and a factory reset
 * leave it: the management segment, its link with the links under it, its zone, the address aliases its allowed
 * sources name, and the management object. Then the setup assistant is offered, and builds on that network.
 */
export function holdsOnlyManagement(value: Snapshot['value']): boolean {
  const segments = value.segments ?? [];
  const segment = segments.find((s) => s.id === value.management?.segment);
  const reach = <T extends { id: string }>(items: T[], next: (item: T) => Array<string | undefined>, from: Array<string | undefined>) => {
    const found = new Set<string>();
    const pending = [...from];
    while (pending.length > 0) {
      const id = pending.pop();
      const item = items.find((i) => i.id === id);
      if (item && !found.has(item.id)) {
        found.add(item.id);
        pending.push(...next(item));
      }
    }
    return found;
  };
  const links = reach(value.links ?? [], (l) => [l.parent, ...(l.members ?? [])], [segment?.link]);
  const addresses = value.aliases?.addresses ?? [];
  const sources = reach(addresses, (a) => a.members ?? [], value.management?.allowedSources ?? []);
  return (
    Object.entries(value).every(([part, held]) => managementParts.has(part) || empty(held)) &&
    segments.every((s) => s === segment) &&
    (value.links ?? []).every((l) => links.has(l.id)) &&
    (value.zones ?? []).every((z) => z.id === segment?.zone) &&
    addresses.every((a) => sources.has(a.id)) &&
    empty(value.aliases?.ports)
  );
}

/** Suggest a default .100-.199 DHCP range when the management IPv4 address is a /24 outside it. */
export function defaultDhcpRange(cidr: string): { start: string; end: string } | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/24$/.exec(cidr.trim());
  if (!match || (Number(match[4]) >= 100 && Number(match[4]) <= 199)) return null;
  const [, a, b, c] = match;
  return { start: `${a}.${b}.${c}.100`, end: `${a}.${b}.${c}.199` };
}

export function effectiveMgmtIpv6Mode(draft: SetupNetworkDraft): 'none' | 'static' | 'delegated' {
  if (draft.mgmtIpv6Mode === 'delegated' && (!draft.wanMac || draft.wanIpv6Mode !== 'dhcp6')) {
    return 'none';
  }
  return draft.mgmtIpv6Mode;
}

function parseDnsServers(raw: string): string[] {
  return raw.split(/[\s,]+/).filter(Boolean);
}

/**
 * Build the atomic /api/v1/config/changes batch for the setup assistant's network choices. With a saved management
 * segment, the batch builds on it and its zone and leaves them as they are.
 */
export function buildSetupOperations(
  draft: SetupNetworkDraft,
  versions: SetupSingletonVersions = {},
  management?: SetupManagement,
): ConfigBatchOperation[] {
  const lanZone = management?.zone ?? '@lan_zone';
  const mgmtSeg = management?.segment ?? '@mgmt_seg';
  const ops: ConfigBatchOperation[] = management ? [] : [
    { op: 'create', collection: 'zones', localId: 'lan_zone', value: { name: 'LAN' } },
    {
      op: 'create',
      collection: 'links',
      localId: 'mgmt_link',
      value: { name: draft.mgmtName || 'lan0', kind: 'ethernet', permanentMac: draft.mgmtMac.toLowerCase(), mtu: 1500, enabled: true },
    },
  ];

  const hasWan = Boolean(draft.wanMac);
  const isPppoe = draft.wanIpv4Mode === 'pppoe';
  const effectiveWanIpv6Mode = isPppoe && draft.wanIpv6Mode === 'static' ? 'none' : draft.wanIpv6Mode;
  const wanHasStatic = draft.wanIpv4Mode === 'static' || effectiveWanIpv6Mode === 'static';
  const dnsList = parseDnsServers(draft.wanDnsServers);

  if (hasWan) {
    const wanIpv4: Record<string, unknown> =
      isPppoe
        ? { mode: 'ppp' }
        : draft.wanIpv4Mode === 'static'
          ? { mode: 'static', addresses: [draft.wanIpv4Address.trim()], gateway: draft.wanIpv4Gateway.trim() }
          : { mode: draft.wanIpv4Mode };
    const wanIpv6: Record<string, unknown> =
      effectiveWanIpv6Mode === 'static'
        ? { mode: 'static', addresses: [draft.wanIpv6Address.trim()], gateway: draft.wanIpv6Gateway.trim() }
        : effectiveWanIpv6Mode === 'dhcp6'
          ? {
              mode: 'dhcp6',
              ...(draft.wanDhcp6PrefixLen.trim() ? { requestPrefixLength: Number(draft.wanDhcp6PrefixLen.trim()) } : {}),
            }
          : { mode: effectiveWanIpv6Mode };
    const wanAddressing: Record<string, unknown> = { ipv4: wanIpv4, ipv6: wanIpv6 };
    // When the DNS service is enabled, Andaru requires upstream DNS servers on dns.upstreams
    // rather than on the WAN segment.
    if (!draft.serveDns && wanHasStatic && dnsList.length > 0) {
      wanAddressing.dns = { servers: dnsList };
    }
    const wanBaseName = draft.wanName || 'wan0';
    ops.push(
      { op: 'create', collection: 'zones', localId: 'wan_zone', value: { name: 'WAN' } },
      {
        op: 'create',
        collection: 'links',
        localId: isPppoe ? 'wan_port' : 'wan_link',
        value: { name: wanBaseName, kind: 'ethernet', permanentMac: draft.wanMac.toLowerCase(), mtu: 1500, enabled: true },
      },
    );
    if (isPppoe) {
      const rawVlan = draft.wanPppoeVlanId.trim();
      const vlanId = /^[1-9]\d*$/.test(rawVlan) ? Number(rawVlan) : 0;
      let pppoeParent = '@wan_port';
      if (vlanId >= 1 && vlanId <= 4094) {
        ops.push({
          op: 'create',
          collection: 'links',
          localId: 'wan_vlan',
          value: { name: `${wanBaseName}.${vlanId}`, kind: 'vlan', parent: '@wan_port', vlanId, mtu: 1500, enabled: true },
        });
        pppoeParent = '@wan_vlan';
      }
      ops.push({
        op: 'create',
        collection: 'links',
        localId: 'wan_link',
        value: {
          name: 'WAN PPPoE',
          kind: 'pppoe',
          parent: pppoeParent,
          mtu: 1492,
          enabled: true,
          username: draft.wanPppoeUsername.trim(),
          password: {
            secret: nextPppoeSecretName('WAN', versions.existingSecrets),
            set: draft.wanPppoePassword,
            expectedVersion: '0',
          },
        },
      });
    }
    ops.push({
      op: 'create',
      collection: 'segments',
      localId: 'wan_seg',
      value: { name: 'WAN', link: '@wan_link', zone: '@wan_zone', addressing: wanAddressing },
    });
  }

  const mgmtIpv4: Record<string, unknown> = { mode: 'static', addresses: [draft.mgmtIpv4Address.trim()] };
  const ipv6Mode = effectiveMgmtIpv6Mode(draft);
  const mgmtIpv6: Record<string, unknown> =
    ipv6Mode === 'static'
      ? { mode: 'static', addresses: [draft.mgmtIpv6Address.trim()], ra: { mode: draft.mgmtIpv6RaMode } }
      : ipv6Mode === 'delegated'
        ? { mode: 'delegated', from: '@wan_seg', subnetId: '0', ra: { mode: draft.mgmtIpv6RaMode } }
        : { mode: 'none' };

  if (!management) ops.push(
    {
      op: 'create',
      collection: 'segments',
      localId: 'mgmt_seg',
      value: { name: t('setup.default.managementSegment'), link: '@mgmt_link', zone: '@lan_zone', addressing: { ipv4: mgmtIpv4, ipv6: mgmtIpv6 } },
    },
    {
      op: 'replace',
      collection: 'management',
      expectedVersion: versions.management ?? '0',
      value: { segment: '@mgmt_seg' },
    },
  );

  if (draft.serveDhcp) {
    ops.push({
      op: 'create',
      collection: 'dhcp',
      value: {
        name: t('setup.default.managementDhcp'),
        segment: mgmtSeg,
        ranges: [{ first: draft.dhcpStart.trim(), last: draft.dhcpEnd.trim() }],
      },
    });
  }
  if (draft.serveDns) {
    const useForward = hasWan && wanHasStatic && dnsList.length > 0;
    ops.push({
      op: 'replace',
      collection: 'dns',
      expectedVersion: versions.dns ?? '0',
      value: useForward
        ? { mode: 'forward', upstreams: dnsList.map((address) => ({ address, protocol: 'do53' })), segments: [mgmtSeg] }
        : { mode: 'recursive', segments: [mgmtSeg] },
    });
  }
  if (hasWan) {
    ops.push({
      op: 'replace',
      collection: 'nat.outbound',
      expectedVersion: versions.natOutbound ?? '0',
      value: { mode: 'automatic' },
    });
  }

  // Setting management.segment enables default-drop input/forward nftables chains; add baseline
  // rules so HTTPS management stays reachable/confirmable, LAN DNS works when enabled, and LAN
  // clients can forward out to WAN.
  ops.push(
    {
      op: 'create',
      collection: 'aliases.ports',
      localId: 'port_https',
      value: { name: 'HTTPS', protocol: 'tcp', ports: ['443'] },
    },
    {
      op: 'create',
      collection: 'rules',
      value: {
        name: t('setup.default.ruleWebUi'),
        enabled: true,
        action: 'accept',
        from: { zones: [lanZone], addresses: [] },
        to: { zones: [firewallZone], addresses: [] },
        ports: ['@port_https'],
        log: false,
      },
    },
  );
  if (draft.serveDns) {
    ops.push(
      {
        op: 'create',
        collection: 'aliases.ports',
        localId: 'port_dns_udp',
        value: { name: 'DNS (UDP)', protocol: 'udp', ports: ['53'] },
      },
      {
        op: 'create',
        collection: 'aliases.ports',
        localId: 'port_dns_tcp',
        value: { name: 'DNS (TCP)', protocol: 'tcp', ports: ['53'] },
      },
      {
        op: 'create',
        collection: 'rules',
        value: {
          name: t('setup.default.ruleDns'),
          enabled: true,
          action: 'accept',
          from: { zones: [lanZone], addresses: [] },
          to: { zones: [firewallZone], addresses: [] },
          ports: ['@port_dns_udp', '@port_dns_tcp'],
          log: false,
        },
      },
    );
  }
  if (hasWan) {
    ops.push({
      op: 'create',
      collection: 'rules',
      value: {
        name: t('setup.default.ruleLanToWan'),
        enabled: true,
        action: 'accept',
        from: { zones: [lanZone], addresses: [] },
        to: { zones: ['@wan_zone'], addresses: [] },
        ports: [],
        log: false,
      },
    });
  }
  return ops;
}
