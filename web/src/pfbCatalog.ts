import { listDraftOf, newFeedDraft, newHeaderDraft, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeedDraft, type PfbIPList, type PfbListDraft, pfbEvery } from './pfblockerng';
import type { SavedObject } from './types';

// pfBlockerNG's catalog of known feeds, as GET /api/v1/pfblockerng/catalog serves it, with its texts in the page's
// language (ApiClient.pfbCatalog).

export interface PfbCatalogInfo { text: string; warning?: boolean }
export interface PfbCatalogVariant {
  name: string;
  source: string;
  info?: PfbCatalogInfo[];
  pastSources?: string[];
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

// The part of a source after its scheme, with the place of each value of credentials open: {field}, or pfBlockerNG's older
// _API_KEY_. Where the source has a value, as typed before credentials were chosen, the feed is the same.
function sourcePattern(source: string): RegExp {
  const escaped = source.replace(/^https?:\/\//, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\{\w+\\\}|_API_KEY_/g, '.+');
  return new RegExp(`^(https?://)(?:[^/?#]*@)?${escaped}$`);
}

// sameSource says how a list's feed's source is the variant's, as pfBlockerNG's Feeds page on pfSense compares them: the
// same, or the same but for http and https; a past address of the variant is the variant.
export function sameSource(source: string, v: PfbCatalogVariant): 'same' | 'scheme' | '' {
  const given = source.trim();
  if (v.pastSources?.includes(given)) return 'same';
  const scheme = sourcePattern(v.source).exec(given)?.[1];
  return !scheme ? '' : v.source.startsWith(scheme) ? 'same' : 'scheme';
}

// Where a variant is in the lists of a family: the list, its feed, and whether it differs in http and https.
export interface PfbFound { list: PfbIPList; feed: number; scheme: boolean }

export function foundIn(v: PfbCatalogVariant, lists: PfbIPList[], family: PfbFamily): PfbFound[] {
  return lists.filter((l) => l.family === family).flatMap((list) => (list.feeds ?? []).flatMap((f, feed) => {
    const same = sameSource(f.source ?? '', v);
    return same ? [{ list, feed, scheme: same === 'scheme' }] : [];
  }));
}

// storedCredentials are the credentials saved under the catalog's name of the provider's set, as pfSense keeps them by it.
export const storedCredentials = (id: string | undefined, credentials: Array<SavedObject<PfbCredentials>>) => (id ? credentials.find((c) => c.value.name === id) : undefined);

// The fields of credentials a variant signs in with: those in its source and headers, and its user and password.
const signInFields = (v: PfbCatalogVariant) => [v.source, ...(v.headers ?? []).map((h) => h.value)].flatMap((text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))
  .concat(v.userField ?? [], v.passwordField ?? []).filter(Boolean);

// Why a variant of feed cannot join a list of family: the provider stopped it, a list has it (by its source, or by its
// name, which is unique in a family), or its credentials are not saved yet, or saved without a field it signs in with,
// so that it could not download.
export type PfbHeld = { why: 'discontinued' | 'credentials' } | { why: 'found' | 'taken'; list: string } | { why: 'fields'; credentials: string; fields: string[] };

export function heldBack(feed: PfbCatalogFeed, v: PfbCatalogVariant, family: PfbFamily, lists: PfbIPList[], credentials: Array<SavedObject<PfbCredentials>>): PfbHeld | undefined {
  if (feed.discontinued) return { why: 'discontinued' };
  const found = foundIn(v, lists, family)[0];
  if (found) return { why: 'found', list: found.list.name };
  const taken = lists.find((l) => l.family === family && l.feeds?.some((f) => f.name === v.name));
  if (taken) return { why: 'taken', list: taken.name };
  if (!v.credential) return undefined;
  const stored = storedCredentials(v.credential, credentials);
  if (!stored) return { why: 'credentials' };
  const fields = signInFields(v).filter((f) => !Object.hasOwn(stored.value.secrets ?? {}, f));
  return fields.length > 0 ? { why: 'fields', credentials: stored.value.name, fields } : undefined;
}

// fits says whether list can take v: a list has one script, which reads all its feeds, its countries and its own entries.
export const fits = (list: PfbIPList, v: PfbCatalogVariant) => (!list.feeds?.length && !list.countries?.length && !list.entries?.trim()) || (list.script ?? '') === (v.script ?? '');

// catalogFeedDraft is a list's feed made of a variant, signed in with the credentials saved for its provider.
function catalogFeedDraft(v: PfbCatalogVariant, credentials: Array<SavedObject<PfbCredentials>>): PfbFeedDraft {
  return {
    ...newFeedDraft(), name: v.name, source: v.source, signIn: Boolean(v.credential), credential: storedCredentials(v.credential, credentials)?.value.id ?? '',
    userField: v.userField ?? '', passwordField: v.passwordField ?? '',
    headers: (v.headers ?? []).map((h) => ({ ...newHeaderDraft(), name: h.name, value: h.value })),
  };
}

// A new list of the group's, named as the group when that name is free in the family. A Deny list blocks what arrives;
// the catalog's Permit lists are destinations, such as DNS servers, so theirs lets out.
function catalogList(group: PfbCatalogGroup, family: PfbFamily, lists: PfbIPList[]): PfbListDraft {
  const d = listDraftOf(undefined, family);
  const taken = lists.some((l) => l.family === family && l.name === group.name);
  const every = pfbEvery.includes(group.every as PfbEvery) ? group.every as PfbEvery : 'daily';
  return { ...d, name: taken ? '' : group.name, action: group.action, every, inbound: { ...d.inbound, on: group.action === 'deny' }, outbound: { ...d.outbound, on: group.action === 'permit' } };
}

// groupDraft is a new list of the group's feeds as chosen, but those held back, which left names by why: a discontinued
// feed goes without saying.
export function groupDraft(group: PfbCatalogGroup, family: PfbFamily, chosen: (feed: number) => PfbCatalogVariant, lists: PfbIPList[], credentials: Array<SavedObject<PfbCredentials>>) {
  const left = { credentials: [] as string[], taken: [] as string[] };
  const variants = group.feeds.flatMap((f, i) => {
    const v = chosen(i);
    const held = heldBack(f, v, family, lists, credentials);
    if (held?.why === 'credentials' || held?.why === 'fields') left.credentials.push(v.name);
    if (held?.why === 'found' || held?.why === 'taken') left.taken.push(v.name);
    return held ? [] : [v];
  });
  // shortcut: feeds that need different scripts get none, and fail; no group of the catalog mixes them.
  const scripts = new Set(variants.map((v) => v.script ?? ''));
  const draft: PfbListDraft = { ...catalogList(group, family, lists), script: scripts.size === 1 ? [...scripts][0] : '', feeds: variants.map((v) => catalogFeedDraft(v, credentials)) };
  return { draft, left };
}

// feedDraft is list with the variant added, or a new list of the group with it. A list without feeds,
// countries or entries takes its script.
export function feedDraft(group: PfbCatalogGroup, family: PfbFamily, v: PfbCatalogVariant, list: PfbIPList | undefined, lists: PfbIPList[], credentials: Array<SavedObject<PfbCredentials>>): PfbListDraft {
  const d = list ? listDraftOf(list, family) : catalogList(group, family, lists);
  return { ...d, script: d.feeds.length > 0 || d.countries.length > 0 || d.entries.trim() ? d.script : v.script ?? '', feeds: [...d.feeds, catalogFeedDraft(v, credentials)] };
}
