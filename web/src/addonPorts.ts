import type { AddonPortsSpec, AddonSavedPort, Segment, VirtualAddress, WireGuardInterface } from './types';

// PortDraft is one port as the form holds it. A fixed port is the manifest's: only where it listens is the
// administrator's.
export interface PortDraft {
  key: string;
  fixed: boolean;
  name: string;
  protocol: 'tcp' | 'udp';
  port: number | '';
  lastPort: number | '';
  // places are interface IDs or the firewall's addresses, never both.
  places: string[];
}

export interface PortChoice {
  value: string;
  label: string;
  disabled?: boolean;
}

let nextKey = 0;
const newKey = () => `port-${++nextKey}`;

// initialPortDrafts lists the manifest's ports first, each with its saved places, then the administrator's own.
export function initialPortDrafts(spec: AddonPortsSpec | undefined, saved: AddonSavedPort[] | undefined): PortDraft[] {
  const fromSaved = (p: AddonSavedPort | undefined): Pick<PortDraft, 'places'> => ({ places: [...(p?.interfaces ?? []), ...(p?.addresses ?? [])] });
  const fixed = (spec?.fixed ?? []).map((f): PortDraft => ({
    key: newKey(),
    fixed: true,
    name: f.name,
    protocol: f.protocol,
    port: f.port,
    lastPort: f.lastPort ?? '',
    ...fromSaved(saved?.find((p) => p.name === f.name)),
  }));
  const own = spec?.userDefined
    ? (saved ?? [])
        .filter((p) => !spec.fixed?.some((f) => f.name === p.name))
        .map((p): PortDraft => ({ key: newKey(), fixed: false, name: p.name, protocol: p.protocol, port: p.port, lastPort: p.lastPort ?? '', ...fromSaved(p) }))
    : [];
  return [...fixed, ...own];
}

export function newPortDraft(): PortDraft {
  return { key: newKey(), fixed: false, name: '', protocol: 'tcp', port: '', lastPort: '', places: [] };
}

// isAddress tells a place that is an IP address from an interface ID, whether or not it is still offered.
export const isAddress = (place: string) => /^[0-9a-fA-F:.]+$/.test(place) && /[.:]/.test(place);

// buildPortsPayload is the entry's ports, each place an address or an interface. A fixed port without places is left
// out, so the engine says it needs them; rows[n] is the draft the n-th port came from.
export function buildPortsPayload(drafts: PortDraft[]): { ports: AddonSavedPort[]; rows: number[]; errors: Map<string, string> } {
  const errors = new Map<string, string>();
  const ports: AddonSavedPort[] = [];
  const rows: number[] = [];
  drafts.forEach((d, i) => {
    if (!d.fixed && !d.name.trim()) errors.set(`ports/${i}/name`, 'Enter a name.');
    if (d.port === '') errors.set(`ports/${i}/port`, 'Enter a port.');
    if (d.fixed && d.places.length === 0) return;
    const onAddresses = d.places.filter(isAddress);
    const onInterfaces = d.places.filter((p) => !isAddress(p));
    rows.push(i);
    ports.push({
      name: d.name.trim(),
      protocol: d.protocol,
      port: Number(d.port),
      ...(d.lastPort !== '' ? { lastPort: Number(d.lastPort) } : {}),
      ...(onInterfaces.length > 0 ? { interfaces: onInterfaces } : {}),
      ...(onAddresses.length > 0 ? { addresses: onAddresses } : {}),
    });
  });
  return { ports, rows, errors };
}

// withoutRow is errors after row removed goes: its own refusals go, and those of the rows after it move up one.
export function withoutRow(errors: Map<string, string>, removed: number): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, message] of errors) {
    const m = /^ports\/(\d+)(\/.*)?$/.exec(key);
    const row = m ? Number(m[1]) : -1;
    if (row === removed) continue;
    out.set(row > removed ? `ports/${row - 1}${m?.[2] ?? ''}` : key, message);
  }
  return out;
}

// portErrorPointer keys the engine's errors on the saved entry's ports as ports/<n>/<field>, n the port's draft row.
// The engine gives the saved entry's paths from the entry; an error on another add-on's port keeps its /addons/<i>
// path and is said above the form.
export function portErrorPointer(path: string, rows: number[]): string {
  const m = /^\/ports(?:\/(\d+)(\/.*)?)?$/.exec(path);
  if (!m) return '';
  return m[1] === undefined ? 'ports' : `ports/${rows[Number(m[1])] ?? m[1]}${m[2] ?? ''}`;
}

// listenChoices are what a port may listen on: segments and WireGuard interfaces, or the firewall's own addresses.
export function listenChoices(segments: Segment[], wireguards: WireGuardInterface[], virtuals: VirtualAddress[]) {
  const interfaces: PortChoice[] = [
    ...segments.map((s) => ({ value: s.id, label: s.name })),
    // A disabled one is shown, so a saved port keeps its name, but cannot be chosen.
    ...wireguards.map((w) => (w.enabled ? { value: w.id, label: w.name } : { value: w.id, label: `${w.name} (disabled)`, disabled: true })),
  ];
  const addresses: PortChoice[] = [];
  const add = (cidr: string, where: string) => {
    const address = cidr.split('/')[0];
    if (!addresses.some((a) => a.value === address)) addresses.push({ value: address, label: `${address} (${where})` });
  };
  for (const s of segments) {
    for (const cidr of [...(s.addressing.ipv4.addresses ?? []), ...(s.addressing.ipv6.addresses ?? [])]) add(cidr, s.name);
  }
  for (const w of wireguards) for (const cidr of w.addresses ?? []) add(cidr, w.name);
  for (const v of virtuals) {
    const single = !v.address.includes('/') || /\/(32|128)$/.test(v.address);
    if ((v.kind ?? 'address') === 'address' && single) add(v.address, v.name);
  }
  return { interfaces, addresses };
}
