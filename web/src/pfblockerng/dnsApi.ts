import type { ApiClient } from '../api';
import type { PfbFeed, PfbGroup } from '../pfblockerng';
import type { ConfigBatchOperation, OrderedList, SavedList, SavedObject } from '../types';

// What the pages about DNS blocking read and save. A group or feed of names has no family there, and the pages give it dns.

export type PfbResponse = 'null' | 'nxdomain' | 'nodata';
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

export const orderDnsLists = (api: ApiClient, ids: string[], version: string) => api.request(`${path}/dnsLists/order`, { method: 'PUT', headers: ifMatch('order', version), body: JSON.stringify(ids) }, true);
