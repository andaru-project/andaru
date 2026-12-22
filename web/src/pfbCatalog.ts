import { addonTexts, type AddonCatalogs } from './i18n';
import { listDraftOf, newFeedDraft, newHeaderDraft, type PfbAction, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeedDraft, type PfbIPList, type PfbListDraft, pfbEvery } from './pfblockerng';
import type { SavedObject } from './types';

// pfBlockerNG's catalog of known feeds, as GET /api/v1/pfblockerng/catalog serves it.

export interface PfbCatalogVariant {
  name: string;
  source: string;
  pastSources?: string[];
  script?: string;
  credential?: string;
  userField?: string;
  passwordField?: string;
  headers?: Array<{ name: string; value: string }>;
}
export interface PfbCatalogFeed { provider: string; website?: string; discontinued?: boolean; variants: PfbCatalogVariant[] }
export interface PfbCatalogGroup { name: string; action: 'deny' | 'permit'; every?: string; discontinued?: boolean; feeds: PfbCatalogFeed[] }
interface CatalogText { i18n: string }
export interface PfbCatalogCredentials { label: CatalogText; register?: string; fields: Array<{ id: string; label: CatalogText }> }
export interface PfbCatalog {
  ipv4: PfbCatalogGroup[];
  ipv6: PfbCatalogGroup[];
  credentials: Record<string, PfbCatalogCredentials>;
  i18n: AddonCatalogs;
}

// catalogText is a text of the catalog in the page's language, from pfBlockerNG's own catalogs of texts.
export const catalogText = (text: CatalogText | undefined, catalog: PfbCatalog) => (text ? addonTexts(text, catalog.i18n ?? {}) as unknown as string : '');

// The part of a source after its scheme, with the place of each value of credentials open: {field}, or pfBlockerNG's older
// _API_KEY_. Where the source has a value, as typed before credentials were chosen, the feed is the same.
function sourcePattern(source: string): RegExp | undefined {
  const rest = source.split('://')[1];
  if (!rest) return undefined;
  const escaped = rest.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\{\w+\\\}|_API_KEY_/g, '.+');
  return new RegExp(`^(https?://)(?:[^/?#]*@)?${escaped}$`);
}

// sameSource says how a list's feed's source is the variant's, as pfBlockerNG's Feeds page on pfSense compares them: the
// same, or the same but for http and https; a past address of the variant is the variant.
export function sameSource(source: string, v: PfbCatalogVariant): 'same' | 'scheme' | '' {
  let given = source.trim();
  if (v.pastSources?.includes(given)) given = v.source;
  const pattern = sourcePattern(v.source);
  const m = pattern?.exec(given);
  if (m) given = m[1] + v.source.split('://')[1];
  if (given === v.source) return 'same';
  const swapped = given.replace(/^https?:/, (s) => (s === 'http:' ? 'https:' : 'http:'));
  return swapped === v.source ? 'scheme' : '';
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

// catalogFeedDraft is a list's feed made of a variant, signed in with the credentials saved for its provider, if any.
export function catalogFeedDraft(v: PfbCatalogVariant, credentials: Array<SavedObject<PfbCredentials>>): PfbFeedDraft {
  const stored = storedCredentials(v.credential, credentials);
  return {
    ...newFeedDraft(), name: v.name, source: v.source, signIn: Boolean(v.credential), credential: stored?.value.id ?? '',
    userField: v.userField ?? '', passwordField: v.passwordField ?? '',
    headers: (v.headers ?? []).map((h) => ({ ...newHeaderDraft(), name: h.name, value: h.value })),
  };
}

const every = (e: string | undefined): PfbEvery => (pfbEvery.includes(e as PfbEvery) ? e as PfbEvery : 'daily');

// A list of the catalog's: a Deny list blocks what arrives; the catalog's Permit lists are destinations, such as DNS
// servers, so theirs lets out.
function catalogList(group: PfbCatalogGroup, family: PfbFamily, name: string): PfbListDraft {
  const d = listDraftOf(undefined, family);
  const action: PfbAction = group.action === 'permit' ? 'permit' : 'deny';
  return { ...d, name, action, every: every(group.every), inbound: { ...d.inbound, on: action === 'deny' }, outbound: { ...d.outbound, on: action === 'permit' } };
}

// groupDraft is a new list of the whole group: its feeds that a provider still serves, as chosen, each that needs
// credentials not saved yet off, and the script its feeds need when they need the same one.
export function groupDraft(group: PfbCatalogGroup, family: PfbFamily, chosen: (feed: number) => PfbCatalogVariant, lists: PfbIPList[], credentials: Array<SavedObject<PfbCredentials>>): PfbListDraft {
  const taken = lists.some((l) => l.family === family && l.name === group.name);
  const variants = group.feeds.flatMap((f, i) => (f.discontinued ? [] : [chosen(i)]));
  const scripts = new Set(variants.flatMap((v) => (v.script ? [v.script] : [])));
  return {
    ...catalogList(group, family, taken ? '' : group.name),
    script: scripts.size === 1 ? [...scripts][0] : '',
    feeds: variants.map((v) => {
      const f = catalogFeedDraft(v, credentials);
      return v.credential && !f.credential ? { ...f, state: 'disabled' } : f;
    }),
  };
}

// feedDraft is a list with the variant added: list, or a new one named as the group when that name is free. A list keeps
// its own script.
export function feedDraft(group: PfbCatalogGroup, family: PfbFamily, v: PfbCatalogVariant, list: PfbIPList | undefined, lists: PfbIPList[], credentials: Array<SavedObject<PfbCredentials>>): PfbListDraft {
  const taken = lists.some((l) => l.family === family && l.name === group.name);
  const d = list ? listDraftOf(list, family) : catalogList(group, family, taken ? '' : group.name);
  return { ...d, script: d.script || (v.script ?? ''), feeds: [...d.feeds, catalogFeedDraft(v, credentials)] };
}
