import { useCallback, useRef, useSyncExternalStore } from 'react';
import type { ApiClient } from './api';
import { engineText, t } from './i18n';
import { formatTime } from './timezone';
import { firewallZone, type Applies, type Apply } from './types';

// ChangeState is what the shell follows: every apply, and the saved head's version.
export interface ChangeState {
  applies: Applies;
  head: string;
  // Nothing is saved yet but what the installer or a factory reset saved (the management network, as version 1),
  // so the setup assistant is offered.
  setup?: boolean;
}

export async function loadChangeState(api: ApiClient): Promise<ChangeState> {
  const [applies, history] = await Promise.all([api.listApplies(), api.versions(1)]);
  const head = history.items[0];
  const seeded = head?.id === '1' && head.actor === 'system.root';
  return { applies, head: head?.id ?? '0', setup: !head || head.id === '0' || seeded };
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

export interface ObjectDifference {
  collection: string;
  id: string;
  label: string;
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
    const before = objectAt(live, collection, id);
    const after = objectAt(head, collection, id);
    if (JSON.stringify(before) === JSON.stringify(after)) continue;
    const named = (after ?? before) as { name?: unknown } | undefined;
    const label = id === collection ? (Array.isArray(after ?? before) ? t('changes.collectionOrder', { collection }) : collection) : typeof named?.name === 'string' ? named.name : id;
    result.push({ collection, id, label, kind: before === undefined ? 'created' : after === undefined ? 'deleted' : 'changed', before, after });
  }
  return result;
}

// useCountdown is display only: the server owns the deadline and the rollback. The clock is an
// external store: its time is taken when a deadline appears and on each tick, so the first render
// is already right and every snapshot read between ticks returns the same value. Seconds left
// round down, so a countdown never shows time that is not left.
export function useCountdown(deadline: string | undefined) {
  const clock = useRef({ deadline: '', now: 0 });
  const subscribe = useCallback((tick: () => void) => {
    if (!deadline) return () => {};
    const timer = setInterval(() => {
      clock.current = { deadline, now: Date.now() };
      tick();
    }, 1000);
    return () => clearInterval(timer);
  }, [deadline]);
  const snapshot = () => {
    if (!deadline) return 0;
    if (clock.current.deadline !== deadline) clock.current = { deadline, now: Date.now() };
    return clock.current.now;
  };
  const now = useSyncExternalStore(subscribe, snapshot);
  if (!deadline) return '';
  const seconds = Math.max(0, Math.floor((Date.parse(deadline) - now) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

// fieldChanges lists the top-level fields that differ between two versions of one object, for display only.
// A value that is not an object (a list order, a missing side) is one field with an empty name.
export function fieldChanges(before: unknown, after: unknown): Array<{ field: string; before: unknown; after: unknown }> {
  const record = (value: unknown) => (value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined);
  const a = record(before);
  const b = record(after);
  if (!a || !b) return [{ field: '', before, after }];
  const fields = [...new Set([...Object.keys(a), ...Object.keys(b)])]
    .filter((field) => JSON.stringify(a[field]) !== JSON.stringify(b[field]))
    .map((field) => ({ field, before: a[field], after: b[field] }));
  // The caller found the two differ; if no field does (key order), show them whole rather than an empty table.
  return fields.length ? fields : [{ field: '', before, after }];
}

const namedCollections = [
  'links',
  'segments',
  'zones',
  'roles',
  'rules',
  'aliases.addresses',
  'aliases.ports',
  'nat.portForwards',
  'nat.oneToOne',
];

function collectionItems(declaration: Declaration, path: string): Array<{ id?: unknown; name?: unknown }> {
  let node: unknown = declaration;
  for (const key of path.split('.')) node = node && typeof node === 'object' ? (node as Declaration)[key] : undefined;
  return Array.isArray(node) ? (node as Array<{ id?: unknown; name?: unknown }>) : [];
}

// referenceNames maps internal object IDs from live and saved declarations to human-readable names for diff display.
// Head names win over live names when an object was renamed; if two distinct IDs share a name, each keeps its ID suffix.
export function referenceNames(live: Declaration, head: Declaration): Map<string, string> {
  const names = new Map<string, string>([[firewallZone, t('common.thisFirewall')]]);
  for (const source of [live, head]) {
    for (const path of namedCollections) {
      for (const item of collectionItems(source, path)) {
        if (item && typeof item === 'object' && typeof item.id === 'string' && item.id && item.id !== firewallZone && typeof item.name === 'string' && item.name) {
          names.set(item.id, item.name);
        }
      }
    }
  }
  const counts = new Map<string, number>();
  for (const name of names.values()) counts.set(name, (counts.get(name) ?? 0) + 1);
  for (const [id, name] of names) {
    if ((counts.get(name) ?? 0) > 1) names.set(id, `${name} (${id})`);
  }
  return names;
}

// Schema-defined reference paths per collection, relative to one object (empty string = root list order).
const referencePaths: Record<string, Set<string>> = {
  links: new Set(['parent', 'members']),
  segments: new Set(['link', 'zone', 'addressing.ipv6.from']),
  'aliases.addresses': new Set(['members']),
  'aliases.ports': new Set(['members']),
  rules: new Set(['', 'from.zones', 'from.addresses', 'to.zones', 'to.addresses', 'ports']),
  management: new Set(['segment', 'allowedSources']),
  virtualAddresses: new Set(['segment', 'hostSegment']),
  'nat.portForwards': new Set(['', 'ingressZones', 'from', 'to.address', 'ports']),
  'nat.oneToOne': new Set(['', 'zone', 'destination']),
};

// resolveReferences replaces known object IDs only at schema-defined reference paths for the given collection.
export function resolveReferences(value: unknown, names: Map<string, string>, collection: string, path = ''): unknown {
  const allowed = referencePaths[collection];
  if (!allowed) return value;
  if (typeof value === 'string') return allowed.has(path) ? names.get(value) ?? value : value;
  if (Array.isArray(value)) {
    if (!allowed.has(path)) return value;
    return value.map((item) => (typeof item === 'string' ? names.get(item) ?? item : item));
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
