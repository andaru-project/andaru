import { useCallback, useRef, useSyncExternalStore } from 'react';
import type { ApiClient } from './api';
import { ruleLists } from './dynamicAlias';
import { engineText, t } from './i18n';
import { countryName } from './pfbCountries';
import { familyName, type PfbFamily } from './pfblockerng';
import { categoryName } from './pfblockerng/categories';
import { formatTime } from './timezone';
import { firewallZone, type Applies, type Apply, type SecretView, type Snapshot } from './types';

// ChangeState is what the shell follows: every apply, the saved head's version, and when the window of the apply
// awaiting confirmation ends (windowEnd).
export interface ChangeState {
  applies: Applies;
  head: string;
  windowEnd?: number;
}

// windowEnd is when the confirmation window of an apply the engine answered with ends, on performance.now(), which no
// correction of the browser's clock moves; undefined when it does not await confirmation. Its time left counts from
// since. A read counts from its sending, so a slow answer shows too little time, never time that is not left. The
// switch to standby (SyncSetup) counts from its answer's arrival: that request lasts as long as the activation, before
// the window starts, and counting from its sending would stop following the apply too early.
export function windowEnd(apply: Apply | undefined, since: number) {
  return apply?.remainingSeconds === undefined ? undefined : since + apply.remainingSeconds * 1000;
}

export async function loadChangeState(api: ApiClient): Promise<ChangeState> {
  const sent = performance.now();
  const [applies, history] = await Promise.all([api.listApplies(), api.versions(1)]);
  return { applies, head: history.items[0]?.id ?? '0', windowEnd: windowEnd(applies.items[0], sent) };
}

// newer compares two saved versions: decimal strings without leading zeros.
export function newer(a: string, b: string) {
  return a.length !== b.length ? a.length > b.length : a > b;
}

// liveApply is the generation that runs now; null is the factory network, saved version 0.
export function liveApply(applies: Applies) {
  return applies.items.find((apply) => apply.id === applies.pointers.live) ?? null;
}

export type Notice =
  | { kind: 'awaiting' | 'activating'; apply: Apply }
  | { kind: 'failed' | 'rolled_back'; apply: Apply }
  | { kind: 'unapplied' }
  | null;

export function pendingNotice({ applies, head }: ChangeState): Notice {
  const latest = applies.items[0];
  if (latest?.state === 'awaiting_confirmation') return { kind: 'awaiting', apply: latest };
  if (latest?.state === 'activating') return { kind: 'activating', apply: latest };
  if (latest && (latest.state === 'failed' || latest.state === 'rolled_back') && !newer(head, latest.savedVersion)) return { kind: latest.state, apply: latest };
  if (applies.unapplied) return { kind: 'unapplied' };
  return null;
}

// askedFor says that somebody pressed Roll back: that the apply is gone is then no failure.
export const askedFor = (apply: Apply) => apply.state === 'rolled_back' && ['generation.requested', 'generation.requestedLastKnownGood'].includes(apply.reason?.key ?? '');

export const stateLabels: Record<Apply['state'], string> = {
  activating: t('changes.state.activating'),
  awaiting_confirmation: t('changes.state.awaiting_confirmation'),
  confirmed: t('changes.state.confirmed'),
  rolled_back: t('changes.state.rolled_back'),
  failed: t('changes.state.failed'),
};

// describe is the server's answer about one apply, as the page reports it.
export function describe(result: Apply) {
  const text = t('changes.applyResult', { id: result.id, state: stateLabels[result.state] });
  const reason = result.reason ? engineText(result.reason) : '';
  return reason ? `${text} ${reason}` : text;
}

export function clock(iso: string, timeZone?: string) {
  return formatTime(iso, timeZone);
}

type Declaration = Record<string, unknown>;

// objectAt finds one object of a declaration view: a collection's name is its path in the view
// (aliases.addresses, nat.portForwards). A change whose ID is its collection's name is a singleton
// (management, dns, nat.outbound) or the order of an ordered list (rules).
export function objectAt(declaration: Declaration, collection: string, id: string): unknown {
  const path = collection.split('.');
  let node: unknown = declaration;
  for (const key of path) node = node && typeof node === 'object' ? (node as Declaration)[key] : undefined;
  const items = Array.isArray(node) ? (node as Array<{ id?: string }>) : undefined;
  if (id === collection) return items ? items.map((item) => item.id) : node;
  return items?.find((item) => item.id === id);
}

// A collection's objects in words, one of them, and the order of those that have one.
const objectTypes: Record<string, string> = {
  links: t('changes.object.links'),
  segments: t('changes.object.segments'),
  zones: t('changes.object.zones'),
  roles: t('changes.object.roles'),
  'aliases.addresses': t('changes.object.aliases.addresses'),
  'aliases.ports': t('changes.object.aliases.ports'),
  rules: t('changes.object.rules'),
  'nat.portForwards': t('changes.object.nat.portForwards'),
  'nat.oneToOne': t('changes.object.nat.oneToOne'),
  'nat.outbound': t('changes.object.nat.outbound'),
  dhcp: t('changes.object.dhcp'),
  dhcp6: t('changes.object.dhcp6'),
  virtualAddresses: t('changes.object.virtualAddresses'),
  'notifications.channels': t('changes.object.notifications.channels'),
  addons: t('changes.object.addons'),
  'pki.cas': t('changes.object.pki.cas'),
  'pki.certificates': t('changes.object.pki.certificates'),
  'pki.tlsCryptKeys': t('changes.object.pki.tlsCryptKeys'),
  'acme.accounts': t('changes.object.acme.accounts'),
  'acme.orders': t('changes.object.acme.orders'),
  routes: t('changes.object.routes'),
  schedules: t('changes.object.schedules'),
  'vpn.wireguard': t('changes.object.vpn.wireguard'),
  'vpn.ipsec': t('changes.object.vpn.ipsec'),
  'vpn.openvpn': t('changes.object.vpn.openvpn'),
  ddns: t('changes.object.ddns'),
  'pfblockerng.dnsLists': t('changes.object.pfblockerng.dnsLists'),
  'pfblockerng.dnsFeeds': t('changes.object.pfblockerng.dnsFeeds'),
  'pfblockerng.users': t('changes.object.pfblockerng.users'),
  'pfblockerng.userGroups': t('changes.object.pfblockerng.userGroups'),
  'pfblockerng.policies': t('changes.object.pfblockerng.policies'),
  'pfblockerng.scripts': t('changes.object.pfblockerng.scripts'),
  'pfblockerng.hooks': t('changes.object.pfblockerng.hooks'),
  'pfblockerng.credentials': t('changes.object.pfblockerng.credentials'),
  'pfblockerng.ipSettings': t('changes.object.pfblockerng.ipSettings'),
  'pfblockerng.dnsSettings': t('changes.object.pfblockerng.dnsSettings'),
  'netplane.devices': t('changes.object.netplane.devices'),
  management: t('changes.object.management'),
  dns: t('changes.object.dns'),
  upnp: t('changes.object.upnp'),
  metrics: t('changes.object.metrics'),
  logs: t('changes.object.logs'),
  system: t('changes.object.system'),
  oidc: t('changes.object.oidc'),
  clock: t('changes.object.clock'),
};
const orders: Record<string, string> = {
  rules: t('changes.order.rules'),
  'nat.portForwards': t('changes.order.nat.portForwards'),
  'nat.oneToOne': t('changes.order.nat.oneToOne'),
  'pfblockerng.ipLists': t('changes.order.pfblockerng.ipLists'),
  'pfblockerng.dnsLists': t('changes.order.pfblockerng.dnsLists'),
  'pfblockerng.policies': t('changes.order.pfblockerng.policies'),
  'pfblockerng.hooks': t('changes.order.pfblockerng.hooks'),
};

// Two lists or feeds of pfBlockerNG may share a name, one of each family.
function objectType(collection: string, value: unknown) {
  const family = familyName[(value as { family?: PfbFamily } | undefined)?.family ?? 'ipv4'];
  if (collection === 'pfblockerng.ipLists') return t('changes.object.pfblockerng.ipLists', { family });
  if (collection === 'pfblockerng.ipFeeds') return t('changes.object.pfblockerng.ipFeeds', { family });
  return objectTypes[collection] ?? collection;
}

export interface ObjectDifference {
  collection: string;
  id: string;
  label: string;
  // type is what the object is, in words; empty when the label says it.
  type: string;
  kind: 'created' | 'changed' | 'deleted';
  before: unknown;
  after: unknown;
}

// differences compares each changed object between two declaration views, for display only.
// Objects whose value ends where it started (created then deleted, edited back) are left out.
export function differences(live: Declaration, head: Declaration, changes: Array<{ collection: string; id: string }>) {
  const seen = new Set<string>();
  const result: ObjectDifference[] = [];
  for (const { collection, id } of changes) {
    const key = JSON.stringify([collection, id]);
    if (seen.has(key)) continue;
    seen.add(key);
    // The engine leaves out an ordered list that is empty.
    const order = id === collection && collection in orders;
    const before = objectAt(live, collection, id) ?? (order ? [] : undefined);
    const after = objectAt(head, collection, id) ?? (order ? [] : undefined);
    if (JSON.stringify(before) === JSON.stringify(after)) continue;
    // One entry has no order: its own line says that it came or went.
    if (order && Array.isArray(before) && Array.isArray(after) && Math.max(before.length, after.length) < 2) continue;
    const named = (after ?? before) as { name?: unknown } | undefined;
    const type = objectType(collection, after ?? before);
    const label = id === collection ? (order ? orders[collection] : type) : typeof named?.name === 'string' ? named.name : id;
    result.push({ collection, id, label, type: id === collection ? '' : type, kind: before === undefined ? 'created' : after === undefined ? 'deleted' : 'changed', before, after });
  }
  return result;
}

// useCountdown shows the time left until end, on the clock of performance.now(). It is display only: the server owns
// the end and what happens then.
export function useCountdown(end: number | undefined) {
  const seconds = useSecondsLeft(end);
  if (seconds === undefined) return '';
  const two = (n: number) => String(n).padStart(2, '0');
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes}:${two(seconds % 60)}` : `${Math.floor(minutes / 60)}:${two(minutes % 60)}:${two(seconds % 60)}`;
}

// The clock is an external store: its time is taken when an end appears and on each tick, so the first render is already right
// and every snapshot read between ticks returns the same value. Seconds left round down, so that no time shows that is not left.
export function useSecondsLeft(end: number | undefined) {
  const clock = useRef({ end: NaN, now: 0 });
  const subscribe = useCallback((tick: () => void) => {
    if (end === undefined) return () => {};
    const timer = setInterval(() => {
      clock.current = { end, now: performance.now() };
      tick();
    }, 1000);
    return () => clearInterval(timer);
  }, [end]);
  const snapshot = () => {
    if (end === undefined) return 0;
    if (clock.current.end !== end) clock.current = { end, now: performance.now() };
    return clock.current.now;
  };
  const now = useSyncExternalStore(subscribe, snapshot);
  return end === undefined ? undefined : Math.max(0, Math.floor((end - now) / 1000));
}

export const isSecret = (value: unknown): value is SecretView => Boolean(value && typeof value === 'object' && 'isSet' in value && 'secret' in value);

type Fields = Record<string, unknown>;
const fieldsOf = (value: unknown) => (value && typeof value === 'object' && !Array.isArray(value) && !isSecret(value) ? value as Fields : undefined);

// What tells the entries of a list apart, the best first: a lease by its MAC or DUID, a range by its first address.
const entryKeys = ['id', 'username', 'name', 'mac', 'duid', 'commonName', 'serial', 'ref', 'group', 'code', 'first', 'address'];

// Lists inside an object whose order counts: the first UPnP rule that matches wins, the first DNS server is asked first,
// and an add-on's list may be either.
const orderedList = /^(acl|upstreams|settings\..+)$/;

// entriesOf is a list whose entries can be told apart, by what tells them.
function entriesOf(value: unknown) {
  if (!Array.isArray(value)) return undefined;
  const entries = new Map(value.map((item) => {
    const fields = fieldsOf(item) ?? {};
    return [fields[entryKeys.find((key) => fields[key] !== undefined) ?? ''], fields] as const;
  }));
  return entries.size === value.length && !entries.has(undefined) ? entries : undefined;
}

export interface FieldChange {
  // field is the path of the value, as referencePaths has it; place is that path as a person reads it, with the names of a
  // list's entries.
  field: string;
  place: string[];
  before: unknown;
  after: unknown;
}

// fieldChanges lists the values that differ between two versions of one object, for display only: it goes into fields,
// and into lists whose entries can be told apart. A value that it cannot go into is one change.
export function fieldChanges(before: unknown, after: unknown, field = '', place: string[] = []): FieldChange[] {
  const whole = [{ field, place, before, after }];
  // The engine leaves out an empty list.
  const a = entriesOf(before ?? (entriesOf(after) && []));
  const b = entriesOf(after ?? (entriesOf(before) && []));
  if (a && b) {
    const kept = (from: typeof a, other: typeof a) => JSON.stringify([...from.keys()].filter((key) => other.has(key)));
    const labels = (from: typeof a) => [...from].map(([key, { name }]) => String(name ?? key));
    // Entries that moved have a new order, and an entry that comes or goes among others has a place.
    const order = kept(a, b) !== kept(b, a) || (orderedList.test(field) && kept(a, b) !== '[]' && (a.size !== b.size || [...a.keys()].some((key) => !b.has(key))));
    const changes = [...new Set([...a.keys(), ...b.keys()])]
      .filter((key) => JSON.stringify(a.get(key)) !== JSON.stringify(b.get(key)))
      .flatMap((key) => {
        const { name } = b.get(key) ?? a.get(key) ?? {};
        const inside = fieldChanges(a.get(key), b.get(key), field, [...place, String(name ?? key)]);
        // An entry that comes or goes shows what is in it. Its ID says nothing, unless there is nothing else.
        const told = inside.filter((change) => change.field !== `${field}.id`);
        return told.length ? told : inside;
      });
    if (order) changes.unshift({ field, place, before: labels(a), after: labels(b) });
    return changes.length ? changes : whole;
  }
  // So does a field.
  const from = fieldsOf(before) ?? (before === undefined && fieldsOf(after) ? {} : undefined);
  const to = fieldsOf(after) ?? (after === undefined && fieldsOf(before) ? {} : undefined);
  if (!from || !to) return whole;
  const changes = [...new Set([...Object.keys(from), ...Object.keys(to)])]
    .filter((key) => JSON.stringify(from[key]) !== JSON.stringify(to[key]))
    .flatMap((key) => fieldChanges(from[key], to[key], field ? `${field}.${key}` : key, [...place, key]));
  // The caller found the two differ; if no field does (key order), show them whole rather than an empty table.
  return changes.length ? changes : whole;
}

const namedCollections = [
  'links',
  'segments',
  'zones',
  'roles',
  'rules',
  'aliases.addresses',
  'aliases.ports',
  'schedules',
  'nat.portForwards',
  'nat.oneToOne',
  'virtualAddresses',
  'pki.cas',
  'pki.certificates',
  'pki.tlsCryptKeys',
  'acme.accounts',
  'vpn.wireguard',
  'vpn.ipsec',
  'vpn.openvpn',
  'pfblockerng.ipFeeds',
  'pfblockerng.dnsLists',
  'pfblockerng.dnsFeeds',
  'pfblockerng.users',
  'pfblockerng.userGroups',
  'pfblockerng.policies',
  'pfblockerng.scripts',
  'pfblockerng.hooks',
  'pfblockerng.credentials',
];

function collectionItems(declaration: Declaration, path: string): Array<{ id?: unknown; name?: unknown; family?: unknown }> {
  let node: unknown = declaration;
  for (const key of path.split('.')) node = node && typeof node === 'object' ? (node as Declaration)[key] : undefined;
  return Array.isArray(node) ? (node as Array<{ id?: unknown; name?: unknown; family?: unknown }>) : [];
}

// referenceNames maps internal object IDs from live and saved declarations to human-readable names for diff display.
// Head names win over live names when an object was renamed; if two IDs of one kind share a name, each keeps its ID suffix.
export function referenceNames(live: Declaration, head: Declaration): Map<string, string> {
  const names = new Map<string, string>([[firewallZone, t('common.thisFirewall')]]);
  const kinds = new Map<string, string>();
  for (const source of [live, head]) {
    for (const path of namedCollections) {
      for (const item of collectionItems(source, path)) {
        if (item && typeof item === 'object' && typeof item.id === 'string' && item.id && item.id !== firewallZone && typeof item.name === 'string' && item.name) {
          // As its lists, a feed of pfBlockerNG may share its name with one of the other family.
          const family = path === 'pfblockerng.ipFeeds' && (item.family === 'ipv4' || item.family === 'ipv6') ? familyName[item.family] : undefined;
          kinds.set(item.id, path);
          names.set(item.id, family ? t('pfb.feed.named', { name: item.name, family }) : item.name);
        }
      }
    }
    for (const list of ruleLists({ value: source as unknown as Snapshot['value'] })) names.set(list.id, list.name);
  }
  const counts = new Map<string, number>();
  const kindAndName = ([id, name]: [string, string]) => JSON.stringify([kinds.get(id), name]);
  for (const entry of names) counts.set(kindAndName(entry), (counts.get(kindAndName(entry)) ?? 0) + 1);
  for (const [id, name] of names) {
    if ((counts.get(kindAndName([id, name])) ?? 0) > 1) names.set(id, `${name} (${id})`);
  }
  return names;
}

// Schema-defined reference paths per collection, relative to one object (empty string = root list order).
const referencePaths: Record<string, Set<string>> = {
  links: new Set(['parent', 'members']),
  segments: new Set(['link', 'zone', 'addressing.ipv6.from']),
  'aliases.addresses': new Set(['members']),
  'aliases.ports': new Set(['members']),
  rules: new Set(['', 'from.zones', 'from.addresses', 'to.zones', 'to.addresses', 'ports', 'schedule']),
  management: new Set(['certificate', 'segment', 'allowedSources', 'recoverySegments', 'zones', 'ssh.segments']),
  virtualAddresses: new Set(['segment', 'hostSegment']),
  'nat.portForwards': new Set(['', 'ingressZones', 'from', 'to.address', 'ports']),
  'nat.oneToOne': new Set(['', 'zone', 'destination']),
  oidc: new Set(['roles.role']),
  dns: new Set(['segments', 'virtualAddresses', 'encrypted.certificate', 'resolverVip.ipv4.virtualAddressId', 'resolverVip.ipv6.virtualAddressId']),
  dhcp: new Set(['segment']),
  dhcp6: new Set(['segment']),
  upnp: new Set(['externalSegment', 'listenSegments']),
  metrics: new Set(['segments', 'virtualAddresses', 'certificate']),
  logs: new Set(['forwarding.caId']),
  routes: new Set(['target.id']),
  ddns: new Set(['ipv4.segment', 'ipv6.segment']),
  addons: new Set(['interfaces.zone', 'ports.listen']),
  'pki.cas': new Set(['parentCaId']),
  'pki.certificates': new Set(['caId']),
  'acme.orders': new Set(['accountId', 'certificateId', 'challenge.http01.listenSegments']),
  'vpn.wireguard': new Set(['zone', 'allowListenSegments']),
  'vpn.ipsec': new Set(['zone', 'localSegment', 'auth.localCertId', 'auth.caId']),
  'vpn.openvpn': new Set(['zone', 'allowListenSegments', 'caId', 'certId', 'tlsCryptKeyId']),
  'pfblockerng.ipLists': new Set(['', 'inbound.zones', 'inbound.addresses', 'inbound.ports', 'outbound.zones', 'outbound.addresses', 'outbound.ports', 'entries.ref']),
  'pfblockerng.ipFeeds': new Set(['catalogFeed', 'credential', 'script']),
  'pfblockerng.dnsLists': new Set(['', 'entries.ref']),
  'pfblockerng.dnsFeeds': new Set(['catalogFeed', 'credential', 'script']),
  'pfblockerng.users': new Set(),
  'pfblockerng.userGroups': new Set(['users', 'aliases']),
  'pfblockerng.policies': new Set(['', 'userGroups', 'dnsLists', 'schedule']),
  'pfblockerng.hooks': new Set(['']),
  'pfblockerng.ipSettings': new Set(),
  'pfblockerng.dnsSettings': new Set(),
};

// Countries by their codes, which the browser names. An AS number, which a list's entry can be too, stays as it is.
const countryPaths: Record<string, string> = { 'pfblockerng.ipLists': 'entries.ref', 'pfblockerng.ipSettings': 'reputation.excludedCountries' };

// resolveReferences replaces known object IDs only at schema-defined reference paths for the given collection.
export function resolveReferences(value: unknown, names: Map<string, string>, collection: string, path = ''): unknown {
  const allowed = referencePaths[collection];
  if (!allowed) return value;
  // Only an add-on's manifest says which of its settings refer to something, so there an ID that is known counts.
  if (typeof value === 'string') {
    // The order of a list's entries is that of what they refer to.
    const at = path === 'entries' ? 'entries.ref' : path;
    return (allowed.has(at) || (collection === 'addons' && at.startsWith('settings.')) ? names.get(value) : undefined) 
      ?? (countryPaths[collection] === at ? countryName(value) : collection === 'pfblockerng.dnsLists' && at === 'entries.ref' ? categoryName(value) : value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => resolveReferences(item, names, collection, path));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [entryKey, entryValue] of Object.entries(value as Record<string, unknown>)) {
      const nextPath = path ? `${path}.${entryKey}` : entryKey;
      out[entryKey] = resolveReferences(entryValue, names, collection, nextPath);
    }
    return out;
  }
  return value;
}
