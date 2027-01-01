import { describe, expect, it } from 'vitest';
import { addToList, catalogFeed, categoryDraft, categoryGroupName, feedOfCatalog, feedTitle, followCatalog, freeName, heldBack, knownAs, letsThrough, storedCredentials, type PfbCatalog, type PfbCatalogFeed } from './pfbCatalog';
import { feedDraftOf, feedPayload, listDraftOf, listPayload, type PfbCredentials, type PfbFeed, type PfbIPList } from './pfblockerng';
import type { SavedObject } from './types';

const known = (id: string, name: string, shortName: string, source: string, more: Partial<PfbCatalogFeed> = {}): PfbCatalogFeed => ({ id, name, shortName, source, categories: [], ...more });
const isc = known('id-isc', 'Internet Storm Center', 'ISC_Block', 'https://isc.sans.edu/block.txt', { every: '1h' });
const gone = known('id-gone', 'Gone', 'Gone', 'https://gone.example/list.txt', { discontinued: true });
const qfeeds = known('id-qfeeds', 'Q-Feeds', 'QFeeds_Malware_IP', 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', { credential: 'qfeeds' });
const bambenek = known('id-c2', 'Bambenek', 'BBC_C2', 'https://faf.example.com/c2.txt', { credential: 'bambenek', userField: 'username', passwordField: 'password' });
const honeypot = known('id-honey', 'Project Honey Pot', 'HoneyPot_IPs', 'https://www.projecthoneypot.org/list_of_ips.php?rss=1', { every: '1h', script: 'ip_pre_pfB_ProjectHoneyPot.star' });
const catalog: PfbCatalog = { categories: { ip: [], dnsbl: [] }, ipv4: [isc, gone], ipv6: [], dnsbl: [], credentials: {} };

const list = (over: Partial<PfbIPList>): PfbIPList => ({ id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, ...over });
const own = (over: Partial<PfbFeed>): PfbFeed => ({ id: 'id-own', name: 'own', family: 'ipv4', kind: 'download', source: 'https://example.com/own.txt', ...over });
const field = { secret: 'pfb_credential_1', isSet: true, version: '1' };
const creds = (name: string, ...fields: string[]): SavedObject<PfbCredentials> => ({ version: '1', value: { id: `fcr_${name}`, name, secrets: Object.fromEntries(fields.map((f) => [f, field])) } });

describe('pfBlockerNG catalog', () => {
  it('knows a feed by its ID and family alone', () => {
    expect(catalogFeed(catalog, 'ipv4', 'id-isc')).toBe(isc);
    expect(catalogFeed(catalog, 'ipv6', 'id-isc')).toBeUndefined();
    expect(catalogFeed(undefined, 'ipv4', 'id-isc')).toBeUndefined();
  });

  it('holds back a feed the provider stopped, and one without the saved credentials or fields it signs in with', () => {
    expect(heldBack(isc, [])).toBeUndefined();
    expect(heldBack(gone, [])).toEqual({ why: 'discontinued' });
    expect(heldBack(qfeeds, [])).toEqual({ why: 'credentials' });
    expect(heldBack(qfeeds, [creds('qfeeds', 'api_token')])).toBeUndefined();
    expect(heldBack(qfeeds, [creds('qfeeds', 'key')])).toEqual({ why: 'fields', credentials: 'qfeeds', fields: ['api_token'] });
    expect(heldBack(bambenek, [creds('bambenek', 'username')])).toEqual({ why: 'fields', credentials: 'bambenek', fields: ['password'] });
  });

  it('makes a feed of the catalog with its ID, source, script and credentials, and a name that is free', () => {
    const written = (feed: PfbFeed) => feedPayload(feedDraftOf(feed, 'ipv4'));
    expect(written(feedOfCatalog(honeypot, 'ipv4', [], []))).toEqual({
      id: 'id-honey', name: 'HoneyPot_IPs', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: '1h' }, source: honeypot.source, format: 'auto', script: honeypot.script,
    });
    expect(written(feedOfCatalog(bambenek, 'ipv4', [], [creds('bambenek')]))).toMatchObject({ credential: 'fcr_bambenek', userField: 'username', passwordField: 'password' });
    expect(feedOfCatalog(isc, 'ipv4', [own({ name: 'ISC_Block' })], []).name).toBe('ISC_Block_2');
    // An unknown frequency is the editor's own default.
    expect(feedOfCatalog({ ...isc, every: 'fortnightly' }, 'ipv4', [], []).update).toEqual({ every: 'daily' });
  });

  it('shows a saved feed as the catalog has it now, with what is the person\'s own kept', () => {
    const saved = own({ id: 'id-isc', name: 'Storm', state: 'hold', update: { every: '4h' }, source: 'https://old.example/', script: 'old.star', credential: 'fcr_old', mirrors: ['https://gone.example/'] });
    expect(feedPayload(feedDraftOf(followCatalog(saved, isc, []), 'ipv4'))).toEqual({ id: 'id-isc', name: 'Storm', family: 'ipv4', kind: 'download', state: 'hold', update: { every: '4h' }, source: isc.source, format: 'auto' });
  });

  it('keeps the address and sign-in of a saved feed whose key is part of the address', () => {
    const keyed = known('id-shun', 'Shun', 'Shun', 'https://shun.example/?api_key=_API_KEY_&format=csv', { script: 'ip_pre_shun.star' });
    const mine = own({ id: 'id-shun', source: 'https://shun.example/?api_key={key}&format=csv', credential: 'fcr_mine', userField: 'user', headers: [{ name: 'X-Key', value: '{key}' }], script: 'old.star', mirrors: ['https://mine.example/'] });
    expect(followCatalog(mine, keyed, [])).toEqual({ ...mine, script: 'ip_pre_shun.star' });
    expect(feedOfCatalog(keyed, 'ipv4', [], []).source).toBe(keyed.source);
  });

  it('finds a free name in the family', () => {
    const feeds = [own({ name: 'a' }), own({ name: 'a_2' }), own({ name: 'b', family: 'ipv6' })];
    expect(freeName('a', 'ipv4', feeds)).toBe('a_3');
    expect(freeName('b', 'ipv4', feeds)).toBe('b');
    // As long as a name may be, it gives way to its number.
    expect(freeName('n'.repeat(128), 'ipv4', [own({ name: 'n'.repeat(128) })])).toBe(`${'n'.repeat(126)}_2`);
  });

  it('calls a feed by its long name, unless another one has that too or the user named it', () => {
    const saved = own({ id: 'id-isc', name: 'ISC_Block' });
    expect(feedTitle(catalog, saved)).toBe('Internet Storm Center');
    expect(feedTitle(undefined, saved)).toBe('ISC_Block');
    // Another version of it with the same long name has its own name, and a feed that is not one leaves neither the long name.
    const twin = (more: object) => ({ ...catalog, ipv4: [...catalog.ipv4, { ...catalogFeed(catalog, 'ipv4', saved.id)!, id: 'id-twin', shortName: 'ISC_Twin', ...more }] });
    expect(feedTitle(twin({ alternativeOf: saved.id }), saved)).toBe('Internet Storm Center');
    expect(feedTitle(twin({ alternativeOf: saved.id }), { ...saved, id: 'id-twin', name: 'ISC_Twin' })).toBe('ISC_Twin');
    expect(feedTitle(twin({}), saved)).toBe('ISC_Block');
    expect(feedTitle(catalog, { ...saved, name: 'Storm' })).toBe('Storm');
    expect(feedTitle(catalog, { ...saved, id: 'id-own' })).toBe('ISC_Block');
    expect(feedTitle({ ...catalog, ipv4: [isc, { ...gone, name: isc.name }] }, saved)).toBe('ISC_Block');
  });

  it('knows a version of your own as the feed only while it is the same list', () => {
    const version = own({ catalogFeed: 'id-isc', source: isc.source });
    expect(knownAs(catalog, own({ id: 'id-isc' }))).toBe(isc);
    expect(knownAs(catalog, version)).toBe(isc);
    expect(knownAs(catalog, { ...version, source: 'https://mirror.example/block.txt' })).toBeUndefined();
    expect(knownAs(catalog, { ...version, script: 'ip_pre_mine.star' })).toBeUndefined();
    expect(knownAs(catalog, { ...version, mirrors: ['https://mirror.example/block.txt'] })).toBeUndefined();
    const mirrored = { ...isc, mirrors: ['https://mirror.example/block.txt'] };
    expect(knownAs({ ...catalog, ipv4: [mirrored] }, { ...version, mirrors: [...mirrored.mirrors] })).toBe(mirrored);
    expect(knownAs(catalog, own({}))).toBeUndefined();
  });

  it('knows a list that lets through also by a version of your own with another address', () => {
    const allows = { ...catalog, ipv4: [{ ...isc, permit: true }] };
    for (const feed of [own({ id: 'id-isc' }), own({ catalogFeed: 'id-isc', source: 'https://mirror.example/ok.txt' })]) {
      expect(letsThrough(allows, feed)).toBe(true);
      expect(letsThrough(catalog, feed)).toBe(false);
    }
    expect(letsThrough(allows, own({}))).toBe(false);
  });

  it('puts a feed in a list, and adds it only when it is not there yet', () => {
    const mine = listDraftOf(list({ entries: [{ kind: 'feed', ref: 'id-own', enabled: false }] }), 'ipv4');
    const { draft, added } = addToList(mine, isc, [own({ name: 'ISC_Block' })], []);
    expect(listPayload(draft).entries).toEqual([{ kind: 'feed', ref: 'id-own', enabled: false }, { kind: 'feed', ref: 'id-isc', enabled: true }]);
    expect(added.map((f) => [f.id, f.name])).toEqual([['id-isc', 'ISC_Block_2']]);
    expect(addToList(mine, isc, [own({ id: 'id-isc', name: 'Storm' })], []).added).toEqual([]);
  });

  it('makes a new list of the action and the direction that a category asks for', () => {
    const of = (id: string, permit?: boolean) => listPayload(categoryDraft({ ...isc, permit }, { id, label: 'L', description: 'What it is.' }, 'New', 'ipv4'));
    expect(of('cat.ip.attackers')).toEqual({ name: 'New', description: 'What it is.', enabled: true, family: 'ipv4', action: 'deny', inbound: {} });
    expect(of('cat.ip.bypass')).toEqual({ name: 'New', description: 'What it is.', enabled: true, family: 'ipv4', action: 'deny', outbound: {} });
    expect(of('cat.ip.file-sharing')).toHaveProperty('outbound');
    expect(of('cat.ip.file-sharing')).not.toHaveProperty('inbound');
    // What good addresses may reach is for the user to decide first.
    expect(of('cat.ip.allow', true)).toEqual({ name: 'New', description: 'What it is.', enabled: false, family: 'ipv4', action: 'permit', outbound: {} });
  });

  it('names a new list for the category, with a number when that is taken', () => {
    expect(categoryGroupName('cat.ip.file-sharing', [])).toBe('File_sharing');
    expect(categoryGroupName('cat.ip.file-sharing', ['File_sharing', 'File_sharing_2'])).toBe('File_sharing_3');
    expect(categoryGroupName('cat.ip.a-category-of-a-long-name', [])).toBe('A_category_of_a_long_nam');
  });

  it('knows a provider\'s saved credentials by the catalog\'s name of them', () => {
    expect(storedCredentials('qfeeds', [creds('Q-Feeds'), creds('qfeeds')])?.value.id).toBe('fcr_qfeeds');
    expect(storedCredentials(undefined, [creds('qfeeds')])).toBeUndefined();
  });
});
