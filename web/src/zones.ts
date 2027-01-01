import type { Finding, Preview, SavedLink, Snapshot, Zone, ZoneColor } from './types';

const namePrefix: Record<string, string> = { vlan: 'vl', bridge: 'br', bond: 'bo', pppoe: 'pp' };

// kernelName mirrors internal/render (KernelNames): a virtual link's interface name derives from its ID, a VLAN's
// also from its tag and parent, which links holds. An Ethernet link is the interface the preview resolved from its
// permanent MAC.
export function kernelName(link: SavedLink, links: SavedLink[], resolved?: Map<string, string>): string | undefined {
  if (link.kind === 'ethernet') return resolved?.get(link.id);
  let hex = link.id.slice(link.id.indexOf('_') + 1).replaceAll('-', '');
  if (link.kind === 'vlan') {
    const parent = links.find((item) => item.id === link.parent);
    const on = parent && (kernelName(parent, links) ?? parent.permanentMac?.toLowerCase());
    let hash = 0xcbf29ce484222325n; // FNV-1a, 64 bits
    for (const character of `${link.vlanId ?? 0}/${on ?? ''}/${hex}`) hash = BigInt.asUintN(64, (hash ^ BigInt(character.charCodeAt(0))) * 0x100000001b3n);
    hex = hash.toString(16).padStart(16, '0');
  }
  return namePrefix[link.kind] + hex.slice(0, 12);
}

// These findings mean the renderer will not put the link on any device, whatever its name matches.
const bindingCode = /^(HARDWARE_|NAME_COLLISION$|DEPENDENCY_UNAVAILABLE$|SECRET_UNRESOLVED$|UNSUPPORTED_COMBINATION$|INTERFACE_NAME_UNSUPPORTED$)/;

// bindingFindings is the first such finding of each saved link, by the link's place in the configuration.
export function bindingFindings(preview: Preview, snapshot?: Pick<Snapshot, 'value'>) {
  const findings = new Map<number, Finding>();
  const linkIndexById = snapshot ? new Map(snapshot.value.links.map((link, index) => [link.id, index])) : undefined;
  for (const finding of preview.findings) {
    if (!bindingCode.test(finding.code)) continue;
    const linkMatch = /^\/links\/(\d+)(\/|$)/.exec(finding.path)?.[1];
    if (linkMatch !== undefined) {
      const idx = Number(linkMatch);
      if (!findings.has(idx)) findings.set(idx, finding);
      continue;
    }
    if (snapshot && linkIndexById && finding.code === 'UNSUPPORTED_COMBINATION') {
      const segMatch = /^\/segments\/(\d+)(\/|$)/.exec(finding.path)?.[1];
      const seg = segMatch !== undefined ? snapshot.value.segments[Number(segMatch)] : undefined;
      const idx = seg ? linkIndexById.get(seg.link) : undefined;
      if (idx !== undefined && snapshot.value.links[idx]?.kind === 'pppoe' && !findings.has(idx)) {
        findings.set(idx, finding);
      }
    }
  }
  return findings;
}

// linksByInterface is each saved link the renderer will bind, by its interface's name on the box. An interface two
// links claim, enabled or not, is left out: that is a conflict to sort out, not an answer.
export function linksByInterface(snapshot: Pick<Snapshot, 'value'>, preview: Preview) {
  const resolved = new Map(preview.resolved.map((item) => [item.link, item.interface]));
  const findings = bindingFindings(preview, snapshot);
  const links = new Map<string, SavedLink>();
  const contested = new Set<string>();
  snapshot.value.links.forEach((link, index) => {
    const name = findings.has(index) ? undefined : kernelName(link, snapshot.value.links, resolved);
    if (!name) return;
    if (links.has(name)) contested.add(name);
    links.set(name, link);
  });
  for (const name of contested) links.delete(name);
  return links;
}

// zonesByInterface says which zone the saved configuration puts each interface in, by the interface's name on
// the box. It is the saved assignment: until it is applied, the live one may differ. Only an enabled link's
// interface gets a zone.
export function zonesByInterface(snapshot: Snapshot, preview: Preview) {
  const zones = new Map<string, string>();
  for (const [name, link] of linksByInterface(snapshot, preview)) {
    const segment = snapshot.value.segments.find((item) => item.link === link.id);
    const zone = segment && snapshot.value.zones.find((item) => item.id === segment.zone);
    if (zone && link.enabled) zones.set(name, zone.name);
  }
  return zones;
}

// namesByInterface is the name the user gave each interface, a link's or a VPN's, by its name on the box.
export function namesByInterface(snapshot: Snapshot, preview: Preview) {
  const { wireguard = [], ipsec = [], openvpn = [] } = snapshot.value.vpn ?? {};
  const names = new Map([...linksByInterface(snapshot, preview)].map(([name, link]) => [name, link.name]));
  for (const { ifname, name } of [...wireguard, ...ipsec, ...openvpn]) if (ifname) names.set(ifname, name);
  return names;
}

// A zone keeps one colour everywhere. When an explicit colour is saved on the zone it takes precedence;
// otherwise the two every box has take green (LAN) and red (WAN) and any other zone takes a deterministic
// shade from its name. Every colour in the palette has a legible outline on both light and dark grounds.
export const zoneColors: readonly ZoneColor[] = ['green', 'red', 'blue', 'orange', 'teal', 'pink', 'cyan', 'lime', 'violet', 'indigo'];
const zoneColorSet = new Set<string>(zoneColors);
const known = new Map<string, ZoneColor>([['lan', 'green'], ['wan', 'red']]);
const palette: readonly ZoneColor[] = ['blue', 'orange', 'teal', 'pink', 'cyan', 'lime'];

export function zoneColor(name: string, explicit?: string): ZoneColor {
  if (explicit && zoneColorSet.has(explicit)) return explicit as ZoneColor;
  const lower = name.toLowerCase();
  let hash = 5381;
  for (const character of lower) hash = (hash * 33 + character.codePointAt(0)!) % 2147483647;
  return known.get(lower) ?? palette[hash % palette.length];
}

export function zoneColorMap(zones: Zone[]): Map<string, ZoneColor> {
  const out = new Map<string, ZoneColor>();
  for (const z of zones) {
    if (z.color && zoneColorSet.has(z.color)) out.set(z.id, z.color);
  }
  return out;
}
