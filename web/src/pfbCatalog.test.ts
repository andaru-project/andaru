import { describe, expect, it } from 'vitest';
import { feedDraft, foundIn, groupDraft, sameSource, storedCredentials, type PfbCatalogGroup } from './pfbCatalog';
import { listPayload, type PfbCredentials, type PfbIPList } from './pfblockerng';
import type { SavedObject } from './types';

const isc = { name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt', pastSources: ['https://isc.sans.edu/api/sources/attacks/1000/1?text'] };
const qfeeds = { name: 'QFeeds_Malware_IP', source: 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}', credential: 'qfeeds' };
const bambenek = { name: 'BBC_C2', source: 'https://faf.example.com/c2.txt', credential: 'bambenek', userField: 'username', passwordField: 'password' };
const honeypot = { name: 'HoneyPot_IPs', source: 'https://www.projecthoneypot.org/list_of_ips.php?rss=1', script: 'ip_pre_pfB_ProjectHoneyPot.star' };

const group: PfbCatalogGroup = {
  name: 'PRI1', action: 'deny', every: '1h', feeds: [
    { provider: 'Internet Storm Center', variants: [isc] },
    { provider: 'Gone', discontinued: true, variants: [{ name: 'Gone', source: 'https://gone.example/list.txt' }] },
    { provider: 'Q-Feeds', variants: [qfeeds] },
    { provider: 'Abuse', variants: [{ name: 'Abuse', source: 'https://abuse.example/a.txt' }, { name: 'Abuse_med', source: 'https://abuse.example/med.txt' }] },
  ],
};

const list = (over: Partial<PfbIPList>): PfbIPList => ({ id: 'ipl_1', name: 'Mine', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: 'daily' }, ...over });
const creds = (name: string): SavedObject<PfbCredentials> => ({ version: '1', value: { id: `fcr_${name}`, name, secrets: {} } });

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

  it('makes a whole group a list: live feeds as chosen, those without saved credentials off', () => {
    const d = groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[i === 3 ? 1 : 0], [], []);
    const p = listPayload(d);
    expect(p).toMatchObject({ name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, update: { every: '1h' } });
    expect(p.feeds).toEqual([
      { name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt', format: 'auto', state: 'enabled' },
      { name: 'QFeeds_Malware_IP', source: qfeeds.source, format: 'auto', state: 'disabled' },
      { name: 'Abuse_med', source: 'https://abuse.example/med.txt', format: 'auto', state: 'enabled' },
    ]);
    // With the provider's credentials saved under its name, the feed signs in with them and is on.
    const signed = listPayload(groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[0], [], [creds('other'), creds('qfeeds')]));
    expect(signed.feeds?.[1]).toEqual({ name: 'QFeeds_Malware_IP', source: qfeeds.source, format: 'auto', state: 'enabled', credential: 'fcr_qfeeds' });
    // A name that is taken in the family is left to the person.
    expect(groupDraft(group, 'ipv4', (i) => group.feeds[i].variants[0], [list({ name: 'PRI1' })], []).name).toBe('');
    expect(groupDraft(group, 'ipv6', (i) => group.feeds[i].variants[0], [list({ name: 'PRI1' })], []).name).toBe('PRI1');
  });

  it('lets a Permit group out, and takes the script its feeds need', () => {
    const dns: PfbCatalogGroup = { name: 'AWS_4', action: 'permit', every: 'weekly', feeds: [{ provider: 'AWS', variants: [honeypot] }] };
    const p = listPayload(groupDraft(dns, 'ipv4', () => honeypot, [], []));
    expect(p).toMatchObject({ action: 'permit', outbound: {}, update: { every: 'weekly' }, script: 'ip_pre_pfB_ProjectHoneyPot.star' });
    expect(p.inbound).toBeUndefined();
    // Two scripts: neither reads the other's feeds, so the person chooses.
    const two: PfbCatalogGroup = { ...dns, feeds: [{ provider: 'A', variants: [honeypot] }, { provider: 'B', variants: [{ ...isc, script: 'ip_pre_pfB_AWS_ALL_REGIONS.star' }] }] };
    expect(groupDraft(two, 'ipv4', (i) => two.feeds[i].variants[0], [], []).script).toBe('');
    // An unknown frequency is the editor's own default.
    expect(groupDraft({ ...dns, every: 'fortnightly' }, 'ipv4', () => honeypot, [], []).every).toBe('daily');
  });

  it('adds one feed to a new list or to a list, which keeps its own script', () => {
    const fresh = listPayload(feedDraft(group, 'ipv4', bambenek, undefined, [], [creds('bambenek')]));
    expect(fresh).toMatchObject({ name: 'PRI1', action: 'deny', update: { every: '1h' } });
    expect(fresh.feeds).toEqual([{ name: 'BBC_C2', source: bambenek.source, format: 'auto', state: 'enabled', credential: 'fcr_bambenek', userField: 'username', passwordField: 'password' }]);
    const mine = list({ script: 'lsc_1', feeds: [{ name: 'own', source: 'https://example.com/own.txt', format: 'auto', state: 'enabled' }] });
    const added = listPayload(feedDraft(group, 'ipv4', honeypot, mine, [mine], []));
    expect(added).toMatchObject({ name: 'Mine', script: 'lsc_1' });
    expect(added.feeds?.map((f) => f.name)).toEqual(['own', 'HoneyPot_IPs']);
    expect(listPayload(feedDraft(group, 'ipv4', honeypot, { ...mine, script: undefined }, [mine], [])).script).toBe('ip_pre_pfB_ProjectHoneyPot.star');
  });

  it('knows a provider\'s saved credentials by the catalog\'s name of them', () => {
    expect(storedCredentials('qfeeds', [creds('Q-Feeds'), creds('qfeeds')])?.value.id).toBe('fcr_qfeeds');
    expect(storedCredentials(undefined, [creds('qfeeds')])).toBeUndefined();
  });
});
