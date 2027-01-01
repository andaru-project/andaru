import { feedEntry, listDraftOf, placeFeed, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeed, type PfbKind, type PfbListDraft, pfbEvery } from './pfblockerng';
import type { SavedObject } from './types';

// pfBlockerNG's catalog of known feeds, as GET /api/v1/pfblockerng/catalog serves it, with its texts in the page's
// language (ApiClient.pfbCatalog).

export interface PfbCatalogInfo { text: string; warning?: boolean }
export interface PfbCatalogCategory { id: string; label: string; description: string }
// A feed of the catalog, or an alternative of one. What is known of it is in the catalog's words, and absent when unknown.
export interface PfbCatalogFeed {
  // The ID of the feed made of it.
  id: string;
  name: string;
  // The name that a feed made of it gets, and that the logs have.
  shortName: string;
  alternativeOf?: string;
  categories: string[];
  // It lists what to allow.
  permit?: boolean;
  discontinued?: boolean;
  experimental?: boolean;
  every?: string;
  website?: string;
  info?: PfbCatalogInfo[];
  // The feeds that hold all of its entries.
  includedIn?: string[];
  method?: string;
  firstPublished?: string;
  firstPublishedUrl?: string;
  updateFrequency?: string;
  license?: string;
  licenseUrl?: string;
  commercialUse?: string;
  languages?: string[];
  source: string;
  // Tried in order when source fails.
  mirrors?: string[];
  script?: string;
  credential?: string;
  userField?: string;
  passwordField?: string;
  headers?: Array<{ name: string; value: string }>;
}
export interface PfbCatalogCredentials { label: string; register?: string; fields: Array<{ id: string; label: string }> }
export interface PfbCatalog {
  // The version of a newer catalog, which is used once it is accepted.
  waiting?: string;
  categories: { ip: PfbCatalogCategory[]; dnsbl: PfbCatalogCategory[] };
  ipv4: PfbCatalogFeed[]; ipv6: PfbCatalogFeed[]; dnsbl: PfbCatalogFeed[];
  credentials: Record<string, PfbCatalogCredentials>;
}

// catalogFeeds are the feeds of a kind.
export const catalogFeeds = (catalog: PfbCatalog | undefined, family: PfbKind): PfbCatalogFeed[] => catalog?.[family === 'dns' ? 'dnsbl' : family] ?? [];

// catalogFeed is the feed with an ID.
export const catalogFeed = (catalog: PfbCatalog | undefined, family: PfbKind, id: string | undefined) => catalogFeeds(catalog, family).find((f) => f.id === id);

// feedTitle is what the user calls a feed: a predefined one by the catalog's long name, unless the user named it or
// another feed has that too that is not just another version of it, and any other by its own name.
export function feedTitle(catalog: PfbCatalog | undefined, { id, name, family }: PfbFeed) {
  const known = catalogFeed(catalog, family, id);
  return known?.shortName === name && catalogFeeds(catalog, family).every((f) => f.name !== known.name || f.id === id || f.alternativeOf === id) ? known.name : name;
}

// knownAs is the feed of the catalog that a saved feed is, also as a version of the user's own with the same address, mirrors
// and script. Any other version is another list, of which the catalog says nothing.
export function knownAs(catalog: PfbCatalog | undefined, feed: PfbFeed): PfbCatalogFeed | undefined {
  const origin = catalogFeed(catalog, feed.family, feed.catalogFeed);
  const same = origin && origin.source === feed.source && (origin.mirrors ?? []).join('\n') === (feed.mirrors ?? []).join('\n') && (origin.script ?? '') === (feed.script ?? '');
  return catalogFeed(catalog, feed.family, feed.id) ?? (same ? origin : undefined);
}

// letsThrough says whether the catalog has the feed for names or addresses to let through: also of a version of the user's own
// with another address, which has the same purpose.
export const letsThrough = (catalog: PfbCatalog | undefined, feed: PfbFeed) => Boolean((catalogFeed(catalog, feed.family, feed.id) ?? catalogFeed(catalog, feed.family, feed.catalogFeed))?.permit);

// storedCredentials are the credentials saved under the catalog's name of the provider's set, as pfSense keeps them by it.
export const storedCredentials = (id: string | undefined, credentials: Array<SavedObject<PfbCredentials>>) => (id ? credentials.find((c) => c.value.name === id) : undefined);

// The fields of credentials a feed signs in with: those in its source and headers, and its user and password.
const signInFields = (v: PfbCatalogFeed) => [v.source, ...(v.headers ?? []).map((h) => h.value)].flatMap((text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))
  .concat(v.userField ?? [], v.passwordField ?? []).filter(Boolean);

// Why a feed cannot be added: the provider stopped it, or its credentials are not saved yet, or saved without a field it
// signs in with, so that it could not download.
export type PfbHeld = { why: 'discontinued' | 'credentials' } | { why: 'fields'; credentials: string; fields: string[] };

export function heldBack(feed: PfbCatalogFeed, credentials: Array<SavedObject<PfbCredentials>>): PfbHeld | undefined {
  if (feed.discontinued) return { why: 'discontinued' };
  if (!feed.credential) return undefined;
  const stored = storedCredentials(feed.credential, credentials);
  if (!stored) return { why: 'credentials' };
  const fields = signInFields(feed).filter((f) => !Object.hasOwn(stored.value.secrets ?? {}, f));
  return fields.length > 0 ? { why: 'fields', credentials: stored.value.name, fields } : undefined;
}

// followCatalog is a feed with what the catalog has for it: its source, its mirrors, how it signs in, and its script. A source that is to
// hold a person's own key is no source before it does: a feed that has one keeps it, with its mirrors and how it signs in.
export function followCatalog(feed: PfbFeed, v: PfbCatalogFeed, credentials: Array<SavedObject<PfbCredentials>>): PfbFeed {
  const script = v.script || undefined;
  if (feed.source && v.source.includes('_API_KEY_')) return { ...feed, script };
  const credential = storedCredentials(v.credential, credentials)?.value.id;
  return {
    ...feed, source: v.source, mirrors: v.mirrors, script, credential,
    userField: credential && v.userField, passwordField: credential && v.passwordField, headers: credential ? v.headers : undefined,
  };
}

// numbered is name, or the first of name_2, name_3 and so on that is not taken, no longer than max.
function numbered(name: string, taken: string[], max: number) {
  let free = name.slice(0, max);
  for (let n = 2; taken.includes(free); n++) free = `${name.slice(0, max - 1 - String(n).length)}_${n}`;
  return free;
}

// freeName is name, or a numbered one that no feed of the family has.
export const freeName = (name: string, family: PfbKind, feeds: PfbFeed[]) => numbered(name, feeds.filter((f) => f.family === family).map((f) => f.name), family === 'dns' ? 117 : 128);

// feedOfCatalog is the feed made of one of the catalog, updated as often as the catalog says.
export function feedOfCatalog(known: PfbCatalogFeed, family: PfbKind, feeds: PfbFeed[], credentials: Array<SavedObject<PfbCredentials>>): PfbFeed {
  const every = pfbEvery.includes(known.every as PfbEvery) ? known.every as PfbEvery : 'daily';
  return followCatalog({ id: known.id, name: freeName(known.shortName, family, feeds), family, kind: 'download', state: 'enabled', update: { every }, format: 'auto' }, known, credentials);
}

// categoryGroupName is the name of a new group for the feeds of a category, such as File_sharing for cat.ip.file-sharing: the
// same in every language, and numbered when it is taken.
export function categoryGroupName(category: string, taken: string[]) {
  const name = category.replace(/^.*\./, '').replace(/\W/g, '_');
  return numbered(name.charAt(0).toUpperCase() + name.slice(1), taken, 24);
}

// Devices of the network ask for what is in these categories, and the others come from outside. As on pfSense.
const outboundCategories = ['cat.ip.malware', 'cat.ip.bypass', 'cat.ip.file-sharing'];

// The place of a feed of the catalog in the editor of a list: the list as it is to be, and the feed to add with it when it is
// not there yet.
export interface PfbAddition { draft: PfbListDraft; added: PfbFeed[] }

// addToList is a list with a feed of the catalog, unsaved.
export function addToList(draft: PfbListDraft, known: PfbCatalogFeed, feeds: PfbFeed[], credentials: Array<SavedObject<PfbCredentials>>): PfbAddition {
  return {
    draft: { ...draft, entries: placeFeed(draft.entries, known.id, '', feedEntry(known.id)) },
    added: feeds.some((f) => f.id === known.id) ? [] : [feedOfCatalog(known, draft.family, feeds, credentials)],
  };
}

// categoryDraft is a new list, unsaved, named for the category. What a feed of good addresses may reach is for the user to
// decide, so such a list starts off.
export function categoryDraft(known: PfbCatalogFeed, category: PfbCatalogCategory, name: string, family: PfbFamily): PfbListDraft {
  const d = listDraftOf(undefined, family);
  const outbound = Boolean(known.permit) || outboundCategories.includes(category.id);
  return {
    ...d, name, description: category.description, enabled: !known.permit, action: known.permit ? 'permit' : 'deny',
    inbound: { ...d.inbound, on: !outbound }, outbound: { ...d.outbound, on: outbound },
  };
}
