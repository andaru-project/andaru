import { describe, expect, it } from 'vitest';
import { feedDraft, fits, foundIn, groupDraft, heldBack, sameSource, storedCredentials, type PfbCatalogGroup } from './pfbCatalog';
import { listPayload, type PfbCredentials, type PfbIPList } from './pfblockerng';
import type { SavedObject } from './types';

const isc = { name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt', pastSources: ['https://isc.sans.edu/api/sources/attacks/1000/1?text'] };
const qfeeds = { name: 'QFeeds_Malware_IP', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds' };
const bambenek = { name: 'BBC_C2', source: 'https://faf.example.com/c2.txt', credential: 'bambenek', userField: 'username', passwordField: 'password' };
const honeypot = { name: 'HoneyPot_IPs', source: 'https://www.projecthoneypot.org/list_of_ips.php?rss=1', script: 'ip_pre_pfB_ProjectHoneyPot.star' };

const group: PfbCatalogGroup = {
  name: 'PRI1', description: '', action: 'deny', every: '1h', feeds: [
    { provider: 'Internet Storm Center', variants: [isc] },
    { provider: 'Gone', discontinued: true, variants: [{ name: 'Gone', source: 'https://gone.example/list.txt' }] },
    { provider: 'Q-Feeds', variants: [qfeeds] },
    { provider: 'Abuse', variants: [{ name: 'Abuse', source: 'https://abuse.example/a.txt' }, { name: 'Abuse_med', source: 'https://abuse.example/med.txt' }] },
  ],
};

const list = (over: Partial<PfbIPList>): PfbIPList => ({ id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: 'daily' }, ...over });
const field = { secret: 'pfb_credential_1', isSet: true, version: '1' };
const creds = (name: string, ...fields: string[]): SavedObject<PfbCredentials> => ({ version: '1', value: { id: `fcr_${name}`, name, secrets: Object.fromEntries(fields.map((f) => [f, field])) } });

describe('pfBlockerNG catalog', () => {
  it('finds a feed by its source as pfSense does', () => {
    expect(sameSource('https://isc.sans.edu/block.txt', isc)).toBe('same');
    expect(sameSource(' https://isc.sans.edu/block.txt ', isc)).toBe('same');
    // An address the feed had before is the feed; http and https apart are the feed, said so.
    expect(sameSource('https://isc.sans.edu/api/sources/attacks/1000/1?text', isc)).toBe('same');
    expect(sameSource('http://isc.sans.edu/block.txt', isc)).toBe('scheme');
    expect(sameSource('https://isc.sans.edu/block.txt?x', isc)).toBe('');
    // Credentials: the field, a value typed in its place, and a sign-in in the address.
    expect(sameSource(qfeeds.source, qfeeds)).toBe('same');
    expect(sameSource('https://api.qfeeds.com/api?feed_type=malware_ip&api_token=s3cret', qfeeds)).toBe('same');
    expect(sameSource('https://user:pw@api.qfeeds.com/api?feed_type=malware_ip&api_token=s3cret', qfeeds)).toBe('same');
    expect(sameSource('https://api.qfeeds.com/api?feed_type=other&api_token=s3cret', qfeeds)).toBe('');
    // The source is text, not a pattern.
    expect(sameSource('https://iscXsans.edu/block.txt', isc)).toBe('');
  });

  it('names the lists of the family that have a variant', () => {
    const lists = [
      list({ feeds: [{ name: 'a', source: 'http://isc.sans.edu/block.txt', format: 'auto', state: 'disabled' }] }),
      list({ id: 'ipl_6', family: 'ipv6', feeds: [{ name: 'a', source: 'https://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' }] }),
    ];
    expect(foundIn(isc, lists, 'ipv4')).toEqual([{ list: lists[0], feed: 0, scheme: true }]);
    expect(foundIn(isc, lists, 'ipv6').map((f) => f.list.id)).toEqual(['ipl_6']);
  });

  it('holds back a feed a list has, by its source or its name, one the provider stopped, and one without saved credentials', () => {
    const lists = [list({ feeds: [{ name: 'a', source: 'http://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' }, { name: 'QFeeds_Malware_IP', source: 'https://other.example/q.txt', format: 'auto', state: 'enabled' }] })];
    expect(heldBack(group.feeds[0], isc, 'ipv4', lists, [])).toEqual({ why: 'found', list: 'Mine' });
    expect(heldBack(group.feeds[1], group.feeds[1].variants[0], 'ipv4', [], [])).toEqual({ why: 'discontinued' });
    expect(heldBack(group.feeds[2], qfeeds, 'ipv4', lists, [creds('qfeeds')])).toEqual({ why: 'taken', list: 'Mine' });
    expect(heldBack(group.feeds[2], qfeeds, 'ipv4', [], [])).toEqual({ why: 'credentials' });
    expect(heldBack(group.feeds[2], qfeeds, 'ipv4', [], [creds('qfeeds', 'api_token')])).toBeUndefined();
    // Saved under the provider's name without a field the feed signs in with, they could not sign in either.
    expect(heldBack(group.feeds[2], qfeeds, 'ipv4', [], [creds('qfeeds', 'key')])).toEqual({ why: 'fields', credentials: 'qfeeds', fields: ['api_token'] });
    expect(heldBack({ provider: 'Bambenek', variants: [bambenek] }, bambenek, 'ipv4', [], [creds('bambenek', 'username')])).toEqual({ why: 'fields', credentials: 'bambenek', fields: ['password'] });
    expect(heldBack(group.feeds[0], isc, 'ipv6', lists, [])).toBeUndefined();
  });

  it('offers a feed only to a list whose script reads it, or one without feeds', () => {
    const own = { name: 'own', source: 'https://example.com/own.txt', format: 'auto' as const, state: 'enabled' as const };
    expect(fits(list({ feeds: [own] }), isc)).toBe(true);
    expect(fits(list({ feeds: [own] }), honeypot)).toBe(false);
    expect(fits(list({ script: honeypot.script, feeds: [own] }), honeypot)).toBe(true);
    expect(fits(list({ script: 'lsc_1', feeds: [own] }), isc)).toBe(false);
    expect(fits(list({ script: 'lsc_1' }), honeypot)).toBe(true);
    // A list's script reads its own entries too: a list that has some keeps its script.
    expect(fits(list({ entries: '192.0.2.1\n' }), honeypot)).toBe(false);
    expect(fits(list({ script: honeypot.script, entries: '192.0.2.1\n' }), honeypot)).toBe(true);
    expect(fits(list({ entries: ' \n' }), honeypot)).toBe(true);
    // And its countries.
    expect(fits(list({ countries: ['DE'] }), honeypot)).toBe(false);
    expect(fits(list({ countries: ['DE'] }), isc)).toBe(true);
    expect(fits(list({ countries: [] }), honeypot)).toBe(true);
  });

  it('makes a whole group a list of the feeds that can join it, and names those left out', () => {
    const { draft, left } = groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[i === 3 ? 1 : 0], [], []);
    const p = listPayload(draft);
    expect(p).toMatchObject({ name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: '1h' } });
    expect(p.outbound).toBeUndefined();
    expect(p.feeds).toEqual([
      { name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' },
      { name: 'Abuse_med', source: 'https://abuse.example/med.txt', format: 'auto', state: 'enabled' },
    ]);
    expect(left).toEqual({ credentials: ['QFeeds_Malware_IP'], taken: [] });
    // With the provider's credentials saved under its name, the feed signs in with them.
    const signed = groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[0], [], [creds('other'), creds('qfeeds', 'api_token')]);
    expect(listPayload(signed.draft).feeds?.[1]).toEqual({ name: 'QFeeds_Malware_IP', source: qfeeds.source, format: 'auto', state: 'enabled', credential: 'fcr_qfeeds' });
    // A feed a list has stays out; a list name that is taken in the family is left to the person.
    const taken = groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[0], [list({ name: 'PRI1', feeds: [{ name: 'Abuse', source: 'https://elsewhere.example/a.txt', format: 'auto', state: 'enabled' }] })], [creds('qfeeds', 'api_token')]);
    expect(taken.draft.name).toBe('');
    expect(taken.left.taken).toEqual(['Abuse']);
    expect(groupDraft(group, 'ipv6', (i) => group.feeds[i].variants[0], [list({ name: 'PRI1' })], []).draft.name).toBe('PRI1');
    // Nothing that can join: no feeds.
    const gone: PfbCatalogGroup = { ...group, discontinued: true, feeds: [{ ...group.feeds[0], discontinued: true }] };
    expect(groupDraft(gone, 'ipv4', () => isc, [], []).draft.feeds).toEqual([]);
  });

  it('lets a Permit group out, and takes the script its feeds need', () => {
    const dns: PfbCatalogGroup = { name: 'AWS_4', description: '', action: 'permit', every: 'weekly', feeds: [{ provider: 'AWS', variants: [honeypot] }] };
    const p = listPayload(groupDraft(dns, 'ipv4', () => honeypot, [], []).draft);
    expect(p).toMatchObject({ action: 'permit', outbound: {}, update: { every: 'weekly' }, script: 'ip_pre_pfB_ProjectHoneyPot.star' });
    expect(p.inbound).toBeUndefined();
    // Feeds that need different scripts, or a script and none: no one script reads them all.
    const two: PfbCatalogGroup = { ...dns, feeds: [{ provider: 'A', variants: [honeypot] }, { provider: 'B', variants: [isc] }] };
    expect(groupDraft(two, 'ipv4', (i) => two.feeds[i].variants[0], [], []).draft.script).toBe('');
    // An unknown frequency is the editor's own default.
    expect(groupDraft({ ...dns, every: 'fortnightly' }, 'ipv4', () => honeypot, [], []).draft.every).toBe('daily');
  });

  it('adds one feed to a new list or to a list, which keeps its own script', () => {
    const fresh = listPayload(feedDraft(group, 'ipv4', bambenek, undefined, [], [creds('bambenek')]));
    expect(fresh).toMatchObject({ name: 'PRI1', action: 'deny', update: { every: '1h' } });
    expect(fresh.feeds).toEqual([{ name: 'BBC_C2', source: bambenek.source, format: 'auto', state: 'enabled', credential: 'fcr_bambenek', userField: 'username', passwordField: 'password' }]);
    const mine = list({ script: honeypot.script, feeds: [{ name: 'own', source: 'https://example.com/own.txt', format: 'auto', state: 'enabled' }] });
    const added = listPayload(feedDraft(group, 'ipv4', honeypot, mine, [mine], []));
    expect(added).toMatchObject({ name: 'Mine', script: honeypot.script });
    expect(added.feeds?.map((f) => f.name)).toEqual(['own', 'HoneyPot_IPs']);
    // A list without feeds takes the feed's script, or none.
    expect(listPayload(feedDraft(group, 'ipv4', honeypot, list({ script: 'lsc_1' }), [], [])).script).toBe(honeypot.script);
    expect(listPayload(feedDraft(group, 'ipv4', isc, list({ script: 'lsc_1' }), [], [])).script).toBeUndefined();
    // A list with countries alone keeps its script, or none.
    expect(listPayload(feedDraft(group, 'ipv4', honeypot, list({ countries: ['DE'] }), [], [])).script).toBeUndefined();
    expect(listPayload(feedDraft(group, 'ipv4', isc, list({ countries: ['DE'], script: 'lsc_1' }), [], [])).script).toBe('lsc_1');
  });

  it('knows a provider\'s saved credentials by the catalog\'s name of them', () => {
    expect(storedCredentials('qfeeds', [creds('Q-Feeds'), creds('qfeeds')])?.value.id).toBe('fcr_qfeeds');
    expect(storedCredentials(undefined, [creds('qfeeds')])).toBeUndefined();
  });
});
