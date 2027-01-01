import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import {
  asNumber, countryDataFailure, directions, pfbDefaultSettings, checkFeed, checkList, combinedEntries, dropRowErrors, feedCheck, feedDraftOf, feedErrors, feedPayload, holdsNames, latestCheck, listFailures, listFigures,
  listDraftOf, listErrors, listPayload, feedEntry, placeFeed, secretPayload, settingsErrors, settingsPayload, slotLabel, type PfbEntry, type PfbFailure, type PfbFeed, type PfbIPList, type PfbIPSettings, type PfbStatus,
  missingCountryAccess,
} from './pfblockerng';

const stored = { secret: 'pfb_proxy_0a1b', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '3' };

const list: PfbIPList = {
  id: 'ipl_1', name: 'Spamhaus', description: 'DROP', enabled: true, family: 'ipv4', action: 'deny',
  inbound: { zones: ['zon_wan'] }, outbound: {}, entries: [{ kind: 'feed', ref: 'id-drop', enabled: true }, { kind: 'country', ref: 'BR', enabled: false }, { kind: 'asn', ref: 'AS64496', enabled: true }],
};
const feed: PfbFeed = {
  id: 'id-drop', name: 'drop', description: 'DROP', family: 'ipv4', kind: 'download', catalogFeed: 'id-catalog', state: 'enabled', update: { every: 'weekly', at: { weekday: 2, hour: 3, minute: 15 } }, downloadFrom: '192.0.2.1',
  source: 'https://example.com/drop.txt', format: 'auto', credential: 'fcr_1', userField: 'user', passwordField: 'pass', headers: [{ name: 'X-Key', value: '{key}' }], script: 'lsc_1',
};

const refusal = (...paths: string[]) => new ApiError(422, 'VALIDATION_FAILED', 'refused', paths.map((path) => ({ path, message: `bad ${path}` })));

describe('pfblockerng', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('round-trips a saved list and a saved feed', () => {
    // toEqual takes an undefined id as none: the write carries no id.
    expect(listPayload(listDraftOf(list, 'ipv6'))).toEqual({ ...list, id: undefined });
    expect(feedPayload(feedDraftOf(feed, 'ipv6'))).toEqual(feed);
  });

  it('refuses a shipped script without its file name', () => {
    const d = feedDraftOf(feed, 'ipv4');
    expect([...checkFeed({ ...d, script: '', shipped: true }).keys()]).toEqual(['script']);
    expect(checkFeed({ ...d, script: '' }).size).toBe(0);
  });

  it('takes any entry that is on, and writes none as none', () => {
    const d = { ...listDraftOf(undefined, 'ipv6'), name: 'Abroad', entries: [{ kind: 'country', ref: 'BR', enabled: true }] as PfbEntry[] };
    expect(checkList(d).size).toBe(0);
    expect(listPayload(d)).toEqual({ name: 'Abroad', enabled: true, family: 'ipv6', action: 'deny', inbound: {}, entries: d.entries });
    expect([...checkList({ ...d, entries: [{ ...d.entries[0], enabled: false }] }).keys()]).toEqual(['entries']);
    expect(checkList({ ...d, enabled: false, entries: [] }).size).toBe(0);
    expect(listPayload({ ...d, entries: [] })).not.toHaveProperty('entries');
  });

  it('keeps the access to country data on a write, and knows access without a key as none', () => {
    const settings = { ...pfbDefaultSettings, maxmind: { account: '42', licenseKey: stored } } as PfbIPSettings;
    expect(settingsPayload(settings, {})).toMatchObject({ maxmind: { account: '42', licenseKey: {} } });
    expect(settingsPayload(settings, { maxmind: undefined }).maxmind).toBeUndefined();
    const withCrowdSec = { ...pfbDefaultSettings, crowdsec: { enabled: true, url: 'http://c.example', key: stored } } as PfbIPSettings;
    expect(settingsPayload(withCrowdSec, {}).crowdsec).toEqual({ enabled: true, url: 'http://c.example', key: {} });
    expect([...settingsErrors(refusal('/pfblockerng/ipSettings/crowdsec/url')).keys()]).toEqual(['crowdsec/url']);
    expect([...settingsErrors(refusal('/pfblockerng/ipSettings/crowdsec/key')).keys()]).toEqual(['crowdsec/key']);
    // The switch for CrowdSec's log is kept by a save of another tab, and is no field while it is off.
    expect(settingsPayload({ ...withCrowdSec, crowdsec: { ...withCrowdSec.crowdsec!, log: true } }, {}).crowdsec).toEqual({ enabled: true, url: 'http://c.example', key: {}, log: true });
    expect(settingsPayload({ ...withCrowdSec, crowdsec: { ...withCrowdSec.crowdsec!, log: false } }, {}).crowdsec).toEqual({ enabled: true, url: 'http://c.example', key: {} });
    expect([...settingsErrors(refusal('/pfblockerng/ipSettings/crowdsec/log')).keys()]).toEqual(['crowdsec/log']);
    expect(missingCountryAccess(settings)).toBeUndefined();
    expect(missingCountryAccess({ maxmind: { account: '42', licenseKey: { ...stored, isSet: false } } })).toBe('MaxMind');
    expect(missingCountryAccess(null)).toBe('MaxMind');
    // Only the access of the chosen source counts.
    expect(missingCountryAccess({ ...settings, countrySource: 'ip2location' })).toBe('IP2Location');
    expect(missingCountryAccess({ countrySource: 'ip2location', ip2locationToken: stored })).toBeUndefined();
    expect(missingCountryAccess({ countrySource: 'ipinfo', ipinfoToken: { ...stored, isSet: false } })).toBe('IPinfo');
    const refused = settingsErrors(refusal('/pfblockerng/ipSettings/countrySource', '/pfblockerng/ipSettings/asnSource', '/pfblockerng/ipSettings/ip2locationToken', '/pfblockerng/ipSettings/maxmind/licenseKey', '/pfblockerng/ipSettings/reputation/dMaxLimit', '/pfblockerng/ipSettings/reputation/excludedCountries/0'));
    expect([...refused.keys()]).toEqual(['countrySource', 'asnSource', 'ip2locationToken', 'maxmind/licenseKey', 'reputation/dMaxLimit', 'reputation/excludedCountries']);
  });

  it('keeps AppSec and the CAPTCHA secret when saving another IP settings tab', () => {
    const appsec = { url: 'http://c.example:7422', timeout: '500ms', failureAction: 'deny' } as const;
    const captcha = { provider: 'turnstile', siteKey: 'site-key', secret: stored } as const;
    const crowdsec = { enabled: true, url: 'http://c.example', key: stored, appsec, captcha };
    const settings = { ...pfbDefaultSettings, crowdsec };
    expect(settingsPayload(settings, { haproxy: false }).crowdsec).toEqual({ ...crowdsec, key: {}, captcha: { ...captcha, secret: {} } });
    expect([...settingsErrors(refusal('/pfblockerng/ipSettings/crowdsec/appsec/timeout', '/pfblockerng/ipSettings/crowdsec/captcha/secret')).keys()])
      .toEqual(['crowdsec/appsec/timeout', 'crowdsec/captcha/secret']);
  });

  it('knows a failure of the country data from those of lists and feeds', () => {
    const f = (over: Partial<PfbFailure>, key: string): PfbFailure => ({ kind: 'shared', id: '', name: '', family: '', since: null, reason: { message: '', key }, ...over });
    const others = [
      f({ kind: 'country', family: 'ipv4', refs: ['DE', 'BR'] }, 'pfblockerng.failed.countryNoData'), f({ kind: 'feed', id: 'id-drop', name: 'drop', family: 'ipv4' }, 'pfblockerng.failed.httpStatus'),
      f({ kind: 'combined', name: 'deny', family: 'ipv4' }, 'pfblockerng.failed.countryData'), f({}, 'pfblockerng.failed.diskFull'), { ...f({}, ''), reason: null },
    ];
    const data = f({}, 'pfblockerng.failed.countryStatus');
    const status = (failures: PfbStatus['failures']) => ({ failures } as PfbStatus);
    expect(countryDataFailure(status(others))).toBeUndefined();
    expect(countryDataFailure(status([...others, data]))).toBe(data);
    expect(countryDataFailure(undefined)).toBeUndefined();
    // A list has the failures of its feeds, and of its own countries that are on; BR is off in it.
    expect(listFailures(status(others), list)).toEqual([others[1]]);
    expect(listFailures(status(others), { ...list, entries: [{ kind: 'country', ref: 'BR', enabled: true }] })).toEqual([{ ...others[0], refs: ['BR'] }]);
    expect(listFailures(status(others), { ...list, family: 'ipv6', entries: [{ kind: 'country', ref: 'BR', enabled: true }] })).toEqual([]);
    expect(listFailures({ failures: null } as unknown as PfbStatus, list)).toEqual([]);
  });

  it('leaves out what does not apply: rules of an alias list, and what a Custom List has no use for', () => {
    const d = listDraftOf(list, 'ipv4');
    const alias = listPayload({ ...d, action: 'alias', contents: 'deny' });
    expect(alias.inbound).toBeUndefined();
    expect(alias.outbound).toBeUndefined();
    expect(alias.contents).toBe('deny');
    // Not says nothing without addresses.
    expect(listPayload({ ...d, inbound: { ...d.inbound, not: true, addresses: [] } }).inbound).toEqual({ zones: ['zon_wan'] });
    const f = feedDraftOf(feed, 'ipv4');
    expect(feedPayload({ ...f, every: 'never' }).update).toEqual({ every: 'never' });
    const base = { id: 'id-drop', name: 'drop', description: 'DROP', family: 'ipv4', kind: 'custom', script: 'lsc_1' };
    expect(feedPayload({ ...f, kind: 'custom', text: '192.0.2.1' })).toEqual({ ...base, text: '192.0.2.1' });
    // Only a domain name is looked up again.
    expect(feedPayload({ ...f, kind: 'custom', text: 'example.com' })).toEqual({ ...base, text: 'example.com', update: feed.update });
  });

  it('knows a domain name from the other lines of a Custom List', () => {
    for (const text of ['', '192.0.2.1', '192.0.2.0/24 # example.com', '2001:db8::/32', 'fe80::1', '# example.com', 'AS64496']) expect(holdsNames(text), text).toBe(false);
    for (const text of ['example.com', '192.0.2.1\n  example.com # x', 'bücher.example']) expect(holdsNames(text), text).toBe(true);
  });

  it('reads an AS number with and without AS, and nothing else', () => {
    expect(['64496', 'as64496', ' AS4294967295 '].map(asNumber)).toEqual(['AS64496', 'AS64496', 'AS4294967295']);
    expect(['', '0', 'AS0', 'AS01', 'AS4294967296', 'example', '64496 x'].map(asNumber)).toEqual(['', '', '', '', '', '', '']);
  });

  it('puts a feed at the end of a list once, or in the place of the one it takes over from', () => {
    const a: PfbEntry = { kind: 'feed', ref: 'a', enabled: false };
    const b: PfbEntry = { kind: 'feed', ref: 'b', enabled: true };
    expect(placeFeed([a], 'b', '', feedEntry('b'))).toEqual([a, b]);
    expect(placeFeed([a, b], 'b', '', feedEntry('b'))).toEqual([a, b]);
    expect(placeFeed([a, b], 'c', 'a', feedEntry('c'))).toEqual([{ ...a, ref: 'c' }, b]);
  });

  it('signs in only where the feed does: not from a local file, and not once sign-in is off', () => {
    const d = feedDraftOf({ ...feed, mirrors: ['https://mirror.example/a.txt'] }, 'ipv4');
    for (const written of [feedPayload({ ...d, source: 'FILE:///var/lib/andaru/pfblockerng/feeds/a.txt' }), feedPayload({ ...d, format: 'rsync' }), feedPayload({ ...d, signIn: false })]) {
      for (const key of ['credential', 'userField', 'passwordField', 'headers']) expect(written).not.toHaveProperty(key);
      expect(written.mirrors).toEqual(['https://mirror.example/a.txt']);
    }
  });

  it('keeps the refusals of the other entries at their own entry when one is removed', () => {
    const errors = new Map([['name', 'n'], ['entries/0', 'a'], ['entries/1', 'b'], ['entries/2', 'c'], ['entries', 'all']]);
    expect([...dropRowErrors(errors, 1)]).toEqual([['name', 'n'], ['entries/0', 'a'], ['entries/1', 'c'], ['entries', 'all']]);
  });

  it('starts a new feed daily with an ID of its own, and a new Custom List weekly', () => {
    vi.stubGlobal('crypto', { randomUUID: () => 'id-new' });
    expect(feedPayload({ ...feedDraftOf(undefined, 'ipv6'), name: 'x', source: ' https://example.com/6.txt ' })).toEqual({ id: 'id-new', name: 'x', family: 'ipv6', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://example.com/6.txt', format: 'auto' });
    expect(feedDraftOf(undefined, 'ipv6', 'custom')).toMatchObject({ id: 'id-new', kind: 'custom', every: 'weekly' });
    // Never is no frequency of a Custom List, also when one arrives with it.
    expect(feedDraftOf({ id: 'id-c', name: 'c', family: 'ipv4', kind: 'custom', text: 'example.com', update: { every: 'never' } }, 'ipv4').every).toBe('weekly');
  });

  it('checks a list and a feed before saving', () => {
    const d = { ...listDraftOf(undefined, 'ipv4'), name: 'bad name', inbound: { ...listDraftOf(undefined, 'ipv4').inbound, on: false } };
    expect([...checkList(d).keys()]).toEqual(['name', 'action', 'entries']);
    const f = { ...feedDraftOf({ ...feed, credential: undefined }, 'ipv4'), signIn: true };
    // Sign-in on without credentials is refused at them; from a local file it does not count.
    expect([...checkFeed(f).keys()]).toEqual(['credential']);
    expect(checkFeed({ ...f, source: 'file:///var/lib/andaru/pfblockerng/feeds/a.txt' }).size).toBe(0);
    expect([...checkFeed({ ...f, signIn: false, name: 'a b', source: ' ' }).keys()]).toEqual(['name', 'source']);
    expect([...checkFeed({ ...f, kind: 'custom', source: '' }).keys()]).toEqual(['text']);
  });

  it('puts refusals at the fields of this list only', () => {
    const fields = listErrors(refusal('/pfblockerng/ipLists/2/entries/0/ref', '/pfblockerng/ipLists/0/name', '/pfblockerng/credentials/0/secrets/key', '/inbound/addresses/0'), 2, [], []);
    expect(fields.get('entries/0')).toBe('bad /pfblockerng/ipLists/2/entries/0/ref');
    expect(fields.get('inbound/addresses')).toBe('bad /inbound/addresses/0');
    expect(fields.get('')).toBe('bad /pfblockerng/ipLists/0/name bad /pfblockerng/credentials/0/secrets/key');
    expect(settingsErrors(refusal('/pfblockerng/ipSettings/proxy/url', '/maxFailures')).get('proxy/url')).toBe('bad /pfblockerng/ipSettings/proxy/url');
  });

  it('puts refusals of feeds added with a list at their entries, and those of a feed\'s own save at its fields', () => {
    const entries: PfbEntry[] = [{ kind: 'country', ref: 'BR', enabled: true }, { kind: 'feed', ref: 'id-drop', enabled: true }];
    const fields = listErrors(refusal('/operations/0/value/source', '/operations/1/value/name'), 0, entries, [feed]);
    expect([...fields.keys()]).toEqual(['entries/1', 'name']);
    expect([...feedErrors(refusal('/operations/0/value/headers/0/value', '/operations/0/value/update/at', '/operations/1/value/entries/0'), () => true).keys()]).toEqual(['headers/0/value', 'update/at', 'lists']);
  });

  it('keeps a list\'s own limit and Kill States off, and maps their refusals and those of the settings', () => {
    const d = listDraftOf({ ...list, family: 'ipv4', action: 'deny', inbound: {}, cidrLimit: 16, killStates: false }, 'ipv4');
    expect(listPayload(d)).toMatchObject({ cidrLimit: 16, killStates: false });
    expect(listPayload({ ...d, action: 'match' })).toMatchObject({ cidrLimit: 16, killStates: false });
    expect(listPayload({ ...d, killStates: true, cidrLimit: 0 })).not.toHaveProperty('killStates');
    expect(listPayload({ ...d, family: 'ipv6' })).not.toHaveProperty('cidrLimit');
    // It logs unless it says no. An alias keeps that for the day it is another action's, and the engine takes none of an Exempt group.
    expect(d.log).toBe(true);
    expect(listPayload(d)).not.toHaveProperty('log');
    const silent = { ...d, log: false };
    expect(listDraftOf({ ...list, log: false }, 'ipv4').log).toBe(false);
    expect(listPayload(silent)).toMatchObject({ log: false });
    expect(listPayload({ ...silent, action: 'alias' })).toMatchObject({ log: false });
    expect(listPayload({ ...silent, action: 'exempt' })).not.toHaveProperty('log');
    expect(listErrors(refusal('/pfblockerng/ipLists/0/log'), 0, [], []).get('log')).toBe('bad /pfblockerng/ipLists/0/log');
    expect(listErrors(refusal('/pfblockerng/ipLists/0/cidrLimit'), 0, [], []).get('cidrLimit')).toBe('bad /pfblockerng/ipLists/0/cidrLimit');
    const fields = settingsErrors(refusal('/pfblockerng/ipSettings/reservedFilter', '/pfblockerng/ipSettings/reputation/pMaxLimit', '/pfblockerng/ipSettings/cidrLimitV6'));
    expect([...fields.keys()]).toEqual(['reservedFilter', 'reputation/pMaxLimit', 'cidrLimitV6']);
  });

  it('writes an Exempt list without a rule, a combined list, a limit or Kill States, and asks for no direction', () => {
    const d = { ...listDraftOf({ ...list, family: 'ipv4', action: 'deny', inbound: {}, cidrLimit: 16, killStates: false, entries: [{ kind: 'country', ref: 'BR', enabled: true }] }, 'ipv4'), contents: 'deny' as const, action: 'exempt' as const };
    const payload = listPayload(d);
    expect(payload).toMatchObject({ action: 'exempt', enabled: true });
    expect(Object.keys(payload).filter((k) => ['inbound', 'outbound', 'contents', 'cidrLimit', 'killStates'].includes(k))).toEqual([]);
    const off = { ...d, inbound: { ...d.inbound, on: false }, outbound: { ...d.outbound, on: false } };
    expect(checkList(off).size).toBe(0);
    expect(checkList({ ...off, action: 'deny' }).size).toBe(1);
    expect(directions({ action: 'exempt' })).toBe('No rule');
  });

  it('writes the saved settings back with their secrets kept, and a change over them', () => {
    const saved: PfbIPSettings = { place: 'ownFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, reservedFilter: true,
      allowedHosts: ['192.0.2.1'], proxy: { url: 'http://proxy:3128', username: 'u', password: stored }, ipinfoToken: { ...stored, secret: 'pfb_ipinfo_1' }, ip2locationToken: stored };
    expect(settingsPayload(saved, { scheduledUpdates: false, allowedHosts: undefined })).toEqual({
      place: 'ownFirst', scheduledUpdates: false, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, reservedFilter: true,
      proxy: { url: 'http://proxy:3128', username: 'u', password: {} }, ipinfoToken: {}, ip2locationToken: {},
    });
    const lost = { ...stored, isSet: false, unresolved: true };
    expect(settingsPayload({ ...saved, proxy: { url: 'http://proxy:3128', password: lost }, ipinfoToken: lost }, {})).toMatchObject({ proxy: { url: 'http://proxy:3128', password: {} }, ipinfoToken: {} });
    // Without saved settings, Core's defaults are written, with pfSense's limits of a fresh install.
    expect(settingsPayload(null, {})).toEqual({ place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, reservedFilter: true, cidrLimitV4: 8, cidrLimitV6: 32 });
  });

  it('sets a secret without the white space around it, keeps one stored, and leaves out one never stored', () => {
    expect(secretPayload(' s3cret ', stored, 'pfb_proxy')).toEqual({ secret: 'pfb_proxy_0a1b', set: 's3cret', expectedVersion: '3' });
    // A reference whose value was not restored is kept too: leaving it out would remove it.
    const lost = { ...stored, isSet: false, unresolved: true };
    expect(secretPayload('  ', stored, 'pfb_proxy')).toMatchObject({ set: '' });
    expect(secretPayload('', lost, 'pfb_proxy')).toEqual({});
    expect(secretPayload('', stored, 'pfb_proxy')).toEqual({});
    expect(secretPayload('', undefined, 'pfb_proxy')).toBeUndefined();
    expect(secretPayload('new', undefined, 'pfb_proxy')).toMatchObject({ secret: expect.stringMatching(/^pfb_proxy_[0-9a-f]{12}$/), set: 'new', expectedVersion: '0' });
  });

  it('reads the latest check of a list and of a feed, and odd status as none', () => {
    const status = { feeds: [{ id: 'id-drop', checkedAt: '2026-12-20T10:00:00Z' }, { id: 'id-b', checkedAt: '2026-12-21T10:00:00Z' }, { id: 'id-c', checkedAt: null }] } as PfbStatus;
    const of = (...refs: string[]): PfbIPList => ({ ...list, entries: refs.map((ref) => ({ kind: 'feed', ref, enabled: true })) });
    expect(latestCheck(status, of('id-drop', 'id-b', 'id-c'))).toBe('2026-12-21T10:00:00Z');
    expect(latestCheck(status, of('id-c'))).toBe('');
    expect(latestCheck(status, { ...list, entries: [{ kind: 'feed', ref: 'id-drop', enabled: true }, { kind: 'feed', ref: 'id-b', enabled: false }] })).toBe('2026-12-20T10:00:00Z');
    expect(latestCheck({ feeds: null } as unknown as PfbStatus, list)).toBe('');
    expect(latestCheck(undefined, list)).toBe('');
    expect(feedCheck(status, 'id-drop')).toBe('2026-12-20T10:00:00Z');
    expect(feedCheck(status, 'id-c')).toBe('');
  });

  it('names a quarter hour of the week, and an odd one as the default', () => {
    expect(slotLabel({ weekday: 1, hour: 3, minute: 15 })).toBe('Monday at 03:15');
    expect(slotLabel({ weekday: 9, hour: 3, minute: 15 })).toBe('Sunday at 00:00');
  });

  it('reads a list\'s entries and hits from the firewall\'s counters, and says what is not known', () => {
    const counters = {
      // A rule's totals are kept by its list's ID: a list renamed keeps them, and one that takes a deleted list's name has its own.
      rules: { 'list:ipl_1': { packets: 4, bytes: 240 }, 'list:pfB_Spamhaus_v4': { packets: 99, bytes: 9900 } }, policies: {}, totals: { blocked: { packets: 0, bytes: 0 }, allowed: { packets: 0, bytes: 0 } },
      sets: {
        pfB_Spamhaus_v4: { list: 'ipl_1', entries: 1200, packets: 9, bytes: 900 },
        pfB_Seen_v4: { list: 'ipl_2', entries: null, packets: 3, bytes: 180 },
        pfB_Deny_Aggregated_v6: { list: 'combined:deny', entries: 7, packets: 0, bytes: 0 },
        pfB_Deny_Aggregated_v4: { list: 'combined:deny', entries: -1, packets: 0, bytes: 0 },
      },
    };
    expect(listFigures(undefined, list)).toBeUndefined();
    // Deny and Permit: the rule's totals, none while it matched nothing.
    expect(listFigures(counters, list)).toEqual({ held: true, entries: 1200, hits: { packets: 4, bytes: 240 }, sinceLoad: false });
    expect(listFigures(counters, { id: 'ipl_2', action: 'permit' })).toEqual({ held: true, entries: null, hits: { packets: 0, bytes: 0 }, sinceLoad: false });
    // Match: the set's own counter since the last load. Alias: no rule.
    expect(listFigures(counters, { id: 'ipl_2', action: 'match' })?.hits).toEqual({ packets: 3, bytes: 180 });
    expect(listFigures(counters, { id: 'ipl_2', action: 'alias' })?.hits).toBeNull();
    // Not in the loaded rules: not applied yet, or off.
    expect(listFigures(counters, { id: 'ipl_9', action: 'deny' })).toEqual({ held: false, entries: null, hits: null, sinceLoad: false });
    expect(combinedEntries(counters, 'deny')).toEqual([{ family: 'ipv4', entries: null }, { family: 'ipv6', entries: 7 }]);
    expect(combinedEntries(counters, 'permit')).toEqual([]);
  });
});
