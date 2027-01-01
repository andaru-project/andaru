import { listDraftOf, type PfbCredentials, type PfbEntry, type PfbEvery, type PfbFamily, type PfbFeed, type PfbIPList, type PfbListDraft, pfbEvery } from './pfblockerng';
import type { SavedObject } from './types';

// pfBlockerNG's catalog of known feeds, as GET /api/v1/pfblockerng/catalog serves it, with its texts in the page's
// language (ApiClient.pfbCatalog).

export interface PfbCatalogInfo { text: string; warning?: boolean }
export interface PfbCatalogVariant {
  // The ID of the feed made of it.
  id: string;
  name: string;
  source: string;
  info?: PfbCatalogInfo[];
  script?: string;
  credential?: string;
  userField?: string;
  passwordField?: string;
  headers?: Array<{ name: string; value: string }>;
}
export interface PfbCatalogFeed { provider: string; website?: string; discontinued?: boolean; variants: PfbCatalogVariant[] }
export interface PfbCatalogGroup { name: string; description: string; info?: PfbCatalogInfo[]; action: 'deny' | 'permit'; every?: string; discontinued?: boolean; feeds: PfbCatalogFeed[] }
export interface PfbCatalogCredentials { label: string; register?: string; fields: Array<{ id: string; label: string }> }
export interface PfbCatalog { ipv4: PfbCatalogGroup[]; ipv6: PfbCatalogGroup[]; credentials: Record<string, PfbCatalogCredentials> }

// catalogVariant is the variant with an ID.
export function catalogVariant(catalog: PfbCatalog | undefined, family: PfbFamily, id: string) {
  return catalog?.[family]?.flatMap((group) => group.feeds.flatMap((feed) => feed.variants)).find((v) => v.id === id);
}

// feedTitle is what the user calls a feed: a predefined one by the catalog's long name, unless another feed has that too or
// the user named it, and any other by its own name.
export function feedTitle(catalog: PfbCatalog | undefined, { id, name, family }: PfbFeed) {
  const all = catalog?.[family].flatMap((group) => group.feeds) ?? [];
  const title = all.find(({ variants: [v] }) => v.id === id && v.name === name)?.provider;
  return title && all.every((f) => f.provider !== title || f.variants[0].id === id) ? title : name;
}

// storedCredentials are the credentials saved under the catalog's name of the provider's set, as pfSense keeps them by it.
export const storedCredentials = (id: string | undefined, credentials: Array<SavedObject<PfbCredentials>>) => (id ? credentials.find((c) => c.value.name === id) : undefined);

// The fields of credentials a variant signs in with: those in its source and headers, and its user and password.
const signInFields = (v: PfbCatalogVariant) => [v.source, ...(v.headers ?? []).map((h) => h.value)].flatMap((text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))
  .concat(v.userField ?? [], v.passwordField ?? []).filter(Boolean);

// Why a variant of feed cannot be added: the provider stopped it, or its credentials are not saved yet, or saved without a
// field it signs in with, so that it could not download.
export type PfbHeld = { why: 'discontinued' | 'credentials' } | { why: 'fields'; credentials: string; fields: string[] };

export function heldBack(feed: PfbCatalogFeed, v: PfbCatalogVariant, credentials: Array<SavedObject<PfbCredentials>>): PfbHeld | undefined {
  if (feed.discontinued) return { why: 'discontinued' };
  if (!v.credential) return undefined;
  const stored = storedCredentials(v.credential, credentials);
  if (!stored) return { why: 'credentials' };
  const fields = signInFields(v).filter((f) => !Object.hasOwn(stored.value.secrets ?? {}, f));
  return fields.length > 0 ? { why: 'fields', credentials: stored.value.name, fields } : undefined;
}

// followCatalog is a feed with what the catalog has for it: its source, how it signs in, and its script. A source that is to
// hold a person's own key is no source before it does: a feed that has one keeps it, with how it signs in.
export function followCatalog(feed: PfbFeed, v: PfbCatalogVariant, credentials: Array<SavedObject<PfbCredentials>>): PfbFeed {
  const script = v.script || undefined;
  if (feed.source && v.source.includes('_API_KEY_')) return { ...feed, script };
  const credential = storedCredentials(v.credential, credentials)?.value.id;
  return {
    ...feed, source: v.source, script, credential,
    userField: credential && v.userField, passwordField: credential && v.passwordField, headers: credential ? v.headers : undefined,
  };
}

// freeName is name, or the first of name_2, name_3 and so on that no feed of the family has, no longer than a name may be.
export function freeName(name: string, family: PfbFamily, feeds: PfbFeed[]): string {
  let free = name;
  for (let n = 2; feeds.some((f) => f.family === family && f.name === free); n++) free = `${name.slice(0, 127 - String(n).length)}_${n}`;
  return free;
}

// feedOfCatalog is the feed made of a variant, updated as often as its group says.
export function feedOfCatalog(group: PfbCatalogGroup, v: PfbCatalogVariant, family: PfbFamily, feeds: PfbFeed[], credentials: Array<SavedObject<PfbCredentials>>): PfbFeed {
  const every = pfbEvery.includes(group.every as PfbEvery) ? group.every as PfbEvery : 'daily';
  return followCatalog({ id: v.id, name: freeName(v.name, family, feeds), family, kind: 'download', state: 'enabled', update: { every }, format: 'auto' }, v, credentials);
}

// groupDraft is a new list of variants of the group, with the feeds to add with it, those that are not there yet. The list
// has the group's name when that is free in the family. A Deny list blocks what arrives; the catalog's Permit lists are
// destinations, such as DNS servers, so theirs lets out.
export function groupDraft(group: PfbCatalogGroup, family: PfbFamily, variants: PfbCatalogVariant[], lists: PfbIPList[], feeds: PfbFeed[], credentials: Array<SavedObject<PfbCredentials>>): { draft: PfbListDraft; added: PfbFeed[] } {
  const d = listDraftOf(undefined, family);
  const taken = lists.some((l) => l.family === family && l.name === group.name);
  const added: PfbFeed[] = [];
  for (const v of variants) {
    if (!feeds.some((f) => f.id === v.id)) added.push(feedOfCatalog(group, v, family, [...feeds, ...added], credentials));
  }
  const draft: PfbListDraft = {
    ...d, name: taken ? '' : group.name, action: group.action, inbound: { ...d.inbound, on: group.action === 'deny' }, outbound: { ...d.outbound, on: group.action === 'permit' },
    entries: variants.map((v): PfbEntry => ({ kind: 'feed', ref: v.id, enabled: true })),
  };
  return { draft, added };
}
