import { describe, expect, it } from 'vitest';
import { catalogVariant, feedOfCatalog, feedTitle, followCatalog, freeName, groupDraft, heldBack, storedCredentials, type PfbCatalog, type PfbCatalogGroup } from './pfbCatalog';
import { feedDraftOf, feedPayload, listPayload, type PfbCredentials, type PfbFeed, type PfbIPList } from './pfblockerng';
import type { SavedObject } from './types';

const isc = { id: 'id-isc', name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt' };
const qfeeds = { id: 'id-qfeeds', name: 'QFeeds_Malware_IP', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds' };
const bambenek = { id: 'id-c2', name: 'BBC_C2', source: 'https://faf.example.com/c2.txt', credential: 'bambenek', userField: 'username', passwordField: 'password' };
const honeypot = { id: 'id-honey', name: 'HoneyPot_IPs', source: 'https://www.projecthoneypot.org/list_of_ips.php?rss=1', script: 'ip_pre_pfB_ProjectHoneyPot.star' };

const group: PfbCatalogGroup = {
  name: 'PRI1', description: '', action: 'deny', every: '1h', feeds: [
    { provider: 'Internet Storm Center', variants: [isc] },
    { provider: 'Gone', discontinued: true, variants: [{ id: 'id-gone', name: 'Gone', source: 'https://gone.example/list.txt' }] },
    { provider: 'Q-Feeds', variants: [qfeeds] },
  ],
};

const list = (over: Partial<PfbIPList>): PfbIPList => ({ id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, ...over });
const own = (over: Partial<PfbFeed>): PfbFeed => ({ id: 'id-own', name: 'own', family: 'ipv4', kind: 'download', source: 'https://example.com/own.txt', ...over });
const field = { secret: 'pfb_credential_1', isSet: true, version: '1' };
const creds = (name: string, ...fields: string[]): SavedObject<PfbCredentials> => ({ version: '1', value: { id: `fcr_${name}`, name, secrets: Object.fromEntries(fields.map((f) => [f, field])) } });

describe('pfBlockerNG catalog', () => {
  it('knows a feed by its ID and family alone', () => {
    const catalog = { ipv4: [group], ipv6: [], credentials: {} } as unknown as PfbCatalog;
    expect(catalogVariant(catalog, 'ipv4', 'id-isc')).toBe(isc);
    expect(catalogVariant(catalog, 'ipv6', 'id-isc')).toBeUndefined();
    expect(catalogVariant(undefined, 'ipv4', 'id-isc')).toBeUndefined();
  });

  it('holds back a feed the provider stopped, and one without the saved credentials or fields it signs in with', () => {
    expect(heldBack(group.feeds[0], isc, [])).toBeUndefined();
    expect(heldBack(group.feeds[1], group.feeds[1].variants[0], [])).toEqual({ why: 'discontinued' });
    expect(heldBack(group.feeds[2], qfeeds, [])).toEqual({ why: 'credentials' });
    expect(heldBack(group.feeds[2], qfeeds, [creds('qfeeds', 'api_token')])).toBeUndefined();
    expect(heldBack(group.feeds[2], qfeeds, [creds('qfeeds', 'key')])).toEqual({ why: 'fields', credentials: 'qfeeds', fields: ['api_token'] });
    expect(heldBack({ provider: 'Bambenek', variants: [bambenek] }, bambenek, [creds('bambenek', 'username')])).toEqual({ why: 'fields', credentials: 'bambenek', fields: ['password'] });
  });

  it('makes a feed of the catalog with its ID, source, script and credentials, and a name that is free', () => {
    const written = (feed: PfbFeed) => feedPayload(feedDraftOf(feed, 'ipv4'));
    expect(written(feedOfCatalog(group, honeypot, 'ipv4', [], []))).toEqual({
      id: 'id-honey', name: 'HoneyPot_IPs', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: '1h' }, source: honeypot.source, format: 'auto', script: honeypot.script,
    });
    expect(written(feedOfCatalog(group, bambenek, 'ipv4', [], [creds('bambenek')]))).toMatchObject({ credential: 'fcr_bambenek', userField: 'username', passwordField: 'password' });
    expect(feedOfCatalog(group, isc, 'ipv4', [own({ name: 'ISC_Block' })], []).name).toBe('ISC_Block_2');
    // An unknown frequency is the editor's own default.
    expect(feedOfCatalog({ ...group, every: 'fortnightly' }, isc, 'ipv4', [], []).update).toEqual({ every: 'daily' });
  });

  it('shows a saved feed as the catalog has it now, with what is the person\'s own kept', () => {
    const saved = own({ id: 'id-isc', name: 'Storm', state: 'hold', update: { every: '4h' }, source: 'https://old.example/', script: 'old.star', credential: 'fcr_old' });
    expect(feedPayload(feedDraftOf(followCatalog(saved, isc, []), 'ipv4'))).toEqual({ id: 'id-isc', name: 'Storm', family: 'ipv4', kind: 'download', state: 'hold', update: { every: '4h' }, source: isc.source, format: 'auto' });
  });

  it('keeps the address and sign-in of a saved feed whose key is part of the address', () => {
    const keyed = { id: 'id-shun', name: 'Shun', source: 'https://shun.example/?api_key=_API_KEY_&format=csv', script: 'ip_pre_shun.star' };
    const mine = own({ id: 'id-shun', source: 'https://shun.example/?api_key={key}&format=csv', credential: 'fcr_mine', userField: 'user', headers: [{ name: 'X-Key', value: '{key}' }], script: 'old.star' });
    expect(followCatalog(mine, keyed, [])).toEqual({ ...mine, script: 'ip_pre_shun.star' });
    expect(feedOfCatalog(group, keyed, 'ipv4', [], []).source).toBe(keyed.source);
  });

  it('finds a free name in the family', () => {
    const feeds = [own({ name: 'a' }), own({ name: 'a_2' }), own({ name: 'b', family: 'ipv6' })];
    expect(freeName('a', 'ipv4', feeds)).toBe('a_3');
    expect(freeName('b', 'ipv4', feeds)).toBe('b');
    // As long as a name may be, it gives way to its number.
    expect(freeName('n'.repeat(128), 'ipv4', [own({ name: 'n'.repeat(128) })])).toBe(`${'n'.repeat(126)}_2`);
  });

  it('makes feeds of a group a new list, and adds only those that are not there yet', () => {
    const { draft, added } = groupDraft(group, 'ipv4', [isc, honeypot], [], [own({ id: 'id-isc', name: 'Storm' })], []);
    expect(listPayload(draft)).toEqual({ name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: [{ kind: 'feed', ref: 'id-isc', enabled: true }, { kind: 'feed', ref: 'id-honey', enabled: true }] });
    expect(added.map((f) => f.id)).toEqual(['id-honey']);
    // A name that is taken in the family is left to the person.
    expect(groupDraft(group, 'ipv4', [isc], [list({ name: 'PRI1' })], [], []).draft.name).toBe('');
    expect(groupDraft(group, 'ipv6', [isc], [list({ name: 'PRI1' })], [], []).draft.name).toBe('PRI1');
    // A Permit group lets out.
    const permit = listPayload(groupDraft({ ...group, action: 'permit' }, 'ipv4', [isc], [], [], []).draft);
    expect(permit).toMatchObject({ action: 'permit', outbound: {} });
    expect(permit.inbound).toBeUndefined();
  });

  it('knows a provider\'s saved credentials by the catalog\'s name of them', () => {
    expect(storedCredentials('qfeeds', [creds('Q-Feeds'), creds('qfeeds')])?.value.id).toBe('fcr_qfeeds');
    expect(storedCredentials(undefined, [creds('qfeeds')])).toBeUndefined();
  });
});

it('calls a predefined feed by its long name, unless another feed has it or the user named it', () => {
  const feeds = (...of: Array<[string, string, ...string[]]>) => of.map(([provider, ...names]) => ({ provider, variants: names.map((name) => ({ id: `id-${name}`, name, source: '' })) }));
  const catalog: PfbCatalog = { credentials: {}, ipv6: [], ipv4: [{ ...group, feeds: feeds(['Storm Center', 'ISC', 'ISC_7d'], ['Spamhaus', 'Drop'], ['Spamhaus', 'EDrop']) }, { ...group, feeds: feeds(['Storm Center', 'ISC']) }] };
  const title = (name: string, more: Partial<PfbFeed> = {}) => feedTitle(catalog, { id: `id-${name}`, name, family: 'ipv4', kind: 'download', ...more } as PfbFeed);
  expect(title('ISC')).toBe('Storm Center');
  expect(title('ISC_7d')).toBe('ISC_7d'); // an alternative has no long name of its own
  expect(title('Drop')).toBe('Drop');
  expect(title('Mine', { id: 'id-ISC' })).toBe('Mine');
  expect(title('ISC', { id: 'f_1' })).toBe('ISC');
  expect(title('ISC', { family: 'ipv6' })).toBe('ISC');
});
