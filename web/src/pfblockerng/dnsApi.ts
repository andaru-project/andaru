import type { ApiClient } from '../api';
import type { EngineMessage } from '../i18n';
import { pfbErrors, type KeepOrSet, type PfbContent, type PfbEvery, type PfbFeed, type PfbGroup } from '../pfblockerng';
import type { ConfigBatchOperation, OrderedList, SavedList, SavedObject, SecretView } from '../types';

// What the pages about DNS blocking read and save. A group or feed of names has no family there, and the pages give it dns.

export type PfbResponse = 'null' | 'nxdomain' | 'nodata';
export const responses: PfbResponse[] = ['null', 'nxdomain', 'nodata'];
export type PfbDNSAction = 'deny' | 'permit' | 'noAaaa';
// ref is the ID of a feed, or a category such as ut1/adult.
export interface PfbDNSEntry { kind: 'feed' | 'category'; ref: string; enabled: boolean; action: PfbDNSAction }
export interface PfbDNSList extends PfbGroup {
  family: 'dns';
  entries?: PfbDNSEntry[];
  // Its own answer to a blocked name; left out, that of the settings.
  response?: PfbResponse;
  // Whether it leaves the most visited domains alone.
  top1m?: boolean;
  // Whether it blocks only for the clients of the policies that name it.
  policyOnly?: boolean;
}

// dnsFeedEntry is a feed as a new entry of a group.
export const dnsFeedEntry = (ref: string, action: PfbDNSAction = 'deny'): PfbDNSEntry => ({ kind: 'feed', ref, enabled: true, action });

const path = '/api/v1/config/pfblockerng';
const ifMatch = (id: string, version: string) => ({ 'If-Match': `"${id}.${version}"` });
const withFamily = <T extends { id: string }>(items: Array<SavedObject<T>> | undefined) => (items ?? []).map((i) => ({ ...i, value: { ...i.value, family: 'dns' as const } }));

// The server knows no family of these, and JSON leaves out what is undefined.
const listOperation = (list: Omit<PfbDNSList, 'id'>, saved?: SavedObject<PfbDNSList>): ConfigBatchOperation => {
  const value = { ...list, id: undefined, family: undefined };
  return saved ? { op: 'replace', collection: 'pfblockerng.dnsLists', id: saved.value.id, expectedVersion: saved.version, value } : { op: 'create', collection: 'pfblockerng.dnsLists', value };
};

export async function readDnsLists(api: ApiClient): Promise<OrderedList<PfbDNSList>> {
  const read = await api.request<OrderedList<Omit<PfbDNSList, 'family'>>>(`${path}/dnsLists`);
  return { ...read, items: withFamily(read.items) };
}

export async function readDnsFeeds(api: ApiClient): Promise<Array<SavedObject<PfbFeed>>> {
  return withFamily((await api.request<SavedList<PfbFeed>>(`${path}/dnsFeeds`)).items);
}

// saveDnsList saves a group, with the feeds of the catalog that are added with it, all or nothing.
export const saveDnsList = (api: ApiClient, list: Omit<PfbDNSList, 'id'>, saved: SavedObject<PfbDNSList> | undefined, added: PfbFeed[] = []) => api.applyConfigChanges([
  ...added.map((feed): ConfigBatchOperation => ({ op: 'create', collection: 'pfblockerng.dnsFeeds', value: { ...feed, family: undefined } })), listOperation(list, saved)]);

// saveDnsFeed saves a feed with the groups that take or leave it, all or nothing.
export const saveDnsFeed = (api: ApiClient, { id, ...feed }: PfbFeed, saved: SavedObject<PfbFeed> | undefined, lists: Array<SavedObject<PfbDNSList>>) => api.applyConfigChanges([
  saved ? { op: 'replace', collection: 'pfblockerng.dnsFeeds', id, expectedVersion: saved.version, value: { ...feed, family: undefined } } : { op: 'create', collection: 'pfblockerng.dnsFeeds', value: { ...feed, id, family: undefined } },
  ...lists.map((l) => listOperation(l.value, l))]);

export const deleteDnsList = (api: ApiClient, id: string, version: string) => api.request(`${path}/dnsLists/${encodeURIComponent(id)}`, { method: 'DELETE', headers: ifMatch(id, version) }, true);

export const deleteDnsFeed = (api: ApiClient, id: string, version: string) => api.request(`${path}/dnsFeeds/${encodeURIComponent(id)}`, { method: 'DELETE', headers: ifMatch(id, version) }, true);

export const orderDnsLists = (api: ApiClient, ids: string[], version: string) => api.request(`${path}/dnsLists/order`, { method: 'PUT', headers: ifMatch('order', version), body: JSON.stringify(ids) }, true);

export type PfbParsing = 'strict' | 'ports' | 'lenient';
// What an entry of a feed does that is a suffix under which many owners have names.
export type PfbAtSuffix = 'honor' | 'apex' | 'ignore';
export type PfbTop1mSource = 'tranco' | 'cisco' | 'openpagerank' | 'majestic' | 'cloudflare';
interface SettingsFields {
  response: PfbResponse;
  wildcard: boolean; wildcardExclusions?: string[];
  tldAllow: boolean; tlds?: string[];
  top1m: boolean; top1mSource: PfbTop1mSource; top1mCount: number; top1mTlds?: string[];
  idn: 'off' | 'confusable' | 'all'; idnMalicious: boolean; idnSuspicious: boolean;
  cnameValidation: boolean;
  safeSearch: boolean; youtube: 'off' | 'moderate' | 'strict';
  blockDoh: boolean; dohServers?: string[];
  parsing: PfbParsing; shortRegex: boolean;
  sharedSuffixes: boolean; allowSharedSuffixes: boolean; feedsAtPublicSuffixes: PfbAtSuffix; feedsAtSharedSuffixes: PfbAtSuffix;
  categories: PfbEvery;
}
export interface PfbDNSSettings extends SettingsFields { cloudflareToken?: SecretView }
export interface PfbDNSSettingsWrite extends SettingsFields { cloudflareToken?: KeepOrSet }

// As the engine has them while nothing is saved.
export const dnsDefaults: PfbDNSSettings = {
  response: 'null', wildcard: false, tldAllow: false, top1m: false, top1mSource: 'tranco', top1mCount: 1000, idn: 'off', idnMalicious: true, idnSuspicious: false, cnameValidation: false,
  safeSearch: false, youtube: 'off', blockDoh: false, parsing: 'ports', shortRegex: false, sharedSuffixes: true, allowSharedSuffixes: false, feedsAtPublicSuffixes: 'honor', feedsAtSharedSuffixes: 'honor', categories: 'daily',
};

export const readDnsSettings = (api: ApiClient) => api.singleton<PfbDNSSettings>(`${path}/dnsSettings`);

// readDohServers are the DNS over HTTPS servers that pfBlockerNG knows.
export const readDohServers = async (api: ApiClient) => (await api.request<{ servers?: string[] }>('/api/v1/pfblockerng/doh-servers')).servers ?? [];

// saveDnsSettings writes the settings as they were, but for the changes. The token goes with its source.
export function saveDnsSettings(api: ApiClient, base: PfbDNSSettings | null, changes: Partial<PfbDNSSettingsWrite>, version: string) {
  const { cloudflareToken, ...rest } = base ?? dnsDefaults;
  const value = { ...rest, ...(cloudflareToken ? { cloudflareToken: {} } : {}), ...changes };
  return api.request<SavedObject<PfbDNSSettings>>(`${path}/dnsSettings`, { method: 'PUT', headers: ifMatch('pfblockerng.dnsSettings', version), body: JSON.stringify(value) }, true);
}

const settingsField = new RegExp(`^(${[...Object.keys(dnsDefaults), 'wildcardExclusions', 'tlds', 'top1mTlds', 'cloudflareToken', 'dohServers'].sort((a, b) => b.length - a.length).join('|')})(?:/|$)`);
export const dnsSettingsErrors = (error: unknown) => pfbErrors(error, 'dnsSettings', -1, settingsField);

// maxCheckedText is the longest text, in bytes, that the engine checks without a save.
export const maxCheckedText = 256 * 1024;
export interface PfbWrongLine { line: number; reason: EngineMessage | null }

// checkText are the lines of a Custom List that a save would refuse, when the saved groups given hold it.
export const checkText = async (api: ApiClient, body: { id: string; family: PfbFeed['family']; content?: PfbContent; text: string; lists: string[] }, signal?: AbortSignal) =>
  (await api.request<{ lines?: PfbWrongLine[] }>('/api/v1/pfblockerng/text-check', { method: 'POST', body: JSON.stringify(body), signal }, true)).lines ?? [];
