import { describe, expect, it } from 'vitest';
import { ApiError } from './api';
import {
  countryDataFailure, hasCountryAccess, pfbDefaultSettings, checkList, combinedEntries, dropRowErrors, latestCheck, listFigures, listDraftOf, listErrors, listPayload, newFeedDraft, secretPayload, settingsErrors, settingsPayload, slotLabel,
  type PfbIPList, type PfbIPSettings, type PfbStatus,
} from './pfblockerng';

const stored = { secret: 'pfb_proxy_0a1b', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '3' };

const list: PfbIPList = {
  id: 'ipl_1', name: 'Spamhaus', description: 'DROP', enabled: true, family: 'ipv4', action: 'deny',
  inbound: { zones: ['zon_wan'] }, outbound: {}, update: { every: 'weekly', at: { weekday: 2, hour: 3, minute: 15 } },
  downloadFrom: '192.0.2.1', entries: '198.51.100.0/24\n', resolveEntries: true,
  feeds: [{ name: 'drop', source: 'https://example.com/drop.txt', format: 'auto', state: 'enabled', credential: 'fcr_1', userField: 'user', passwordField: 'pass', headers: [{ name: 'X-Key', value: '{key}' }], script: 'lsc_1' }],
};

const refusal = (...paths: string[]) => new ApiError(422, 'VALIDATION_FAILED', 'refused', paths.map((path) => ({ path, message: `bad ${path}` })));

describe('pfblockerng', () => {
  it('round-trips a saved list', () => {
    // toEqual takes an undefined id as none: the write carries no id.
    expect(listPayload(listDraftOf(list, 'ipv6'))).toEqual({ ...list, id: undefined });
  });

  it('refuses a shipped script without its file name, and keeps a refusal at the script of its feed', () => {
    const d = listDraftOf(list, 'ipv4');
    expect([...checkList({ ...d, feeds: [{ ...d.feeds[0], script: '', shipped: true }] }).keys()]).toEqual(['feeds/0/script']);
    expect(checkList({ ...d, feeds: [{ ...d.feeds[0], script: '' }] }).size).toBe(0);
    expect([...listErrors(refusal('/pfblockerng/ipLists/0/feeds/0/script'), 0).keys()]).toEqual(['feeds/0/script']);
  });

  it('holds countries alone, writes none as none, and keeps a refusal at them', () => {
    const d = { ...listDraftOf(undefined, 'ipv6'), name: 'Abroad', countries: ['BR', 'DE'] };
    expect(checkList(d).size).toBe(0);
    expect(listPayload(d)).toMatchObject({ family: 'ipv6', countries: ['BR', 'DE'] });
    expect(listPayload({ ...d, countries: [] })).not.toHaveProperty('countries');
    expect(checkList({ ...d, countries: [] }).size).toBe(1);
    expect(listErrors(refusal('/pfblockerng/ipLists/0/countries/1'), 0).has('countries')).toBe(true);
  });

  it('keeps the access to country data on a write, and knows access without a key as none', () => {
    const settings = { ...pfbDefaultSettings, maxmind: { account: '42', licenseKey: stored } } as PfbIPSettings;
    expect(settingsPayload(settings, {})).toMatchObject({ maxmind: { account: '42', licenseKey: {} } });
    expect(settingsPayload(settings, { maxmind: undefined }).maxmind).toBeUndefined();
    expect(hasCountryAccess(settings)).toBe(true);
    expect(hasCountryAccess({ maxmind: { account: '42', licenseKey: { ...stored, isSet: false } } })).toBe(false);
    expect(hasCountryAccess(null)).toBe(false);
    const refused = settingsErrors(refusal('/pfblockerng/ipSettings/maxmind/licenseKey', '/pfblockerng/ipSettings/reputation/dMaxLimit', '/pfblockerng/ipSettings/reputation/excludedCountries/0'));
    expect([...refused.keys()]).toEqual(['maxmind/licenseKey', 'reputation/dMaxLimit', 'reputation/excludedCountries']);
  });

  it('knows a failure of the country data from those of lists and feeds', () => {
    const f = (over: object, key: string) => ({ id: '', name: '', family: '' as const, feed: '', since: null, reason: { message: '', key }, oldSource: false, ...over });
    const others = [
      f({ id: 'ipl_1', name: 'A', family: 'ipv4', countries: ['DE'] }, 'pfblockerng.failed.countryNoData'), f({ id: 'ipl_1', name: 'A', family: 'ipv4', feed: 'a' }, 'pfblockerng.failed.httpStatus'),
      f({ name: 'deny', family: 'ipv4' }, 'pfblockerng.failed.countryData'), f({}, 'pfblockerng.failed.diskFull'), { ...f({}, ''), reason: null },
    ];
    const data = f({}, 'pfblockerng.failed.countryStatus');
    const status = (failures: PfbStatus['failures']) => ({ failures } as PfbStatus);
    expect(countryDataFailure(status(others))).toBeUndefined();
    expect(countryDataFailure(status([...others, data]))).toBe(data);
    expect(countryDataFailure(undefined)).toBeUndefined();
  });

  it('leaves out what does not apply: rules of an alias list, credentials of a whois feed', () => {
    const d = listDraftOf(list, 'ipv4');
    const alias = listPayload({ ...d, action: 'alias', contents: 'deny', feeds: [{ ...d.feeds[0], format: 'whois' }] });
    expect(alias.inbound).toBeUndefined();
    expect(alias.outbound).toBeUndefined();
    expect(alias.contents).toBe('deny');
    expect(alias.feeds?.[0]).toEqual({ name: 'drop', source: 'https://example.com/drop.txt', format: 'whois', state: 'enabled', script: 'lsc_1' });
    // Not says nothing without addresses. An own time stays while the list is never updated, for when it is again.
    const plain = listPayload({ ...d, inbound: { ...d.inbound, not: true, addresses: [] }, every: 'never' });
    expect(plain.inbound).toEqual({ zones: ['zon_wan'] });
    expect(plain.update).toEqual({ every: 'never', at: { weekday: 2, hour: 3, minute: 15 } });
    // Looking up names is kept whatever the own entries hold, as the engine keeps it.
    expect(listPayload({ ...d, entries: '' }).resolveEntries).toBe(true);
  });

  it('signs in only where the feed does: not from a local file, and not once sign-in is off', () => {
    const d = listDraftOf(list, 'ipv4');
    const local = listPayload({ ...d, feeds: [{ ...d.feeds[0], source: 'FILE:///var/lib/pfblockerng/feeds/a.txt' }] });
    expect(local.feeds?.[0]).toEqual({ name: 'drop', source: 'FILE:///var/lib/pfblockerng/feeds/a.txt', format: 'auto', state: 'enabled', script: 'lsc_1' });
    const off = listPayload({ ...d, feeds: [{ ...d.feeds[0], signIn: false }] });
    expect(off.feeds?.[0]).not.toHaveProperty('credential');
    expect(off.feeds?.[0]).not.toHaveProperty('headers');
  });

  it('keeps the refusals of the other feeds at their own feed when one is removed', () => {
    const errors = new Map([['name', 'n'], ['feeds/0/source', 'a'], ['feeds/1/source', 'b'], ['feeds/2/headers', 'c'], ['feeds', 'all']]);
    expect([...dropRowErrors(errors, 1)]).toEqual([['name', 'n'], ['feeds/0/source', 'a'], ['feeds/1/headers', 'c'], ['feeds', 'all']]);
  });

  it('starts a new list as a daily Deny list that blocks what arrives', () => {
    const payload = listPayload({ ...listDraftOf(undefined, 'ipv6'), name: 'x', entries: '2001:db8::/32' });
    expect(payload).toEqual({ name: 'x', enabled: true, family: 'ipv6', action: 'deny', inbound: {}, update: { every: 'daily' }, entries: '2001:db8::/32' });
  });

  it('checks the name, a direction, feeds and an empty list before saving', () => {
    const d = { ...listDraftOf(undefined, 'ipv4'), name: 'bad name', inbound: { ...listDraftOf(undefined, 'ipv4').inbound, on: false }, feeds: [newFeedDraft()] };
    expect([...checkList(d).keys()]).toEqual(['name', 'action', 'feeds/0/name', 'feeds/0/source']);
    expect([...checkList({ ...d, name: 'ok', action: 'alias', feeds: [] }).keys()]).toEqual(['feeds']);
    expect(checkList({ ...d, name: 'ok', action: 'alias', feeds: [], enabled: false }).size).toBe(0);
    // Sign-in on without credentials is refused at them; from a local file it does not count.
    const feed = { ...newFeedDraft(), name: 'f', source: 'https://example.com/a.txt', signIn: true };
    expect([...checkList({ ...d, name: 'ok', action: 'alias', feeds: [feed] }).keys()]).toEqual(['feeds/0/credential']);
    expect(checkList({ ...d, name: 'ok', action: 'alias', feeds: [{ ...feed, source: 'file:///var/lib/pfblockerng/feeds/a.txt' }] }).size).toBe(0);
  });

  it('puts refusals at the fields of this list only', () => {
    const fields = listErrors(refusal('/pfblockerng/ipLists/2/feeds/0/source', '/feeds/1/headers/0/value', '/pfblockerng/ipLists/0/name', '/pfblockerng/credentials/0/secrets/key', '/inbound/addresses/0'), 2);
    expect(fields.get('feeds/0/source')).toBe('bad /pfblockerng/ipLists/2/feeds/0/source');
    expect(fields.get('feeds/1/headers/0/value')).toBe('bad /feeds/1/headers/0/value');
    expect(fields.get('inbound/addresses')).toBe('bad /inbound/addresses/0');
    expect(fields.get('')).toBe('bad /pfblockerng/ipLists/0/name bad /pfblockerng/credentials/0/secrets/key');
    expect(settingsErrors(refusal('/pfblockerng/ipSettings/proxy/url', '/maxFailures')).get('proxy/url')).toBe('bad /pfblockerng/ipSettings/proxy/url');
  });

  it('keeps a list\'s own limit and Kill States off, and maps their refusals and those of suppressed addresses', () => {
    const d = listDraftOf({ ...list, family: 'ipv4', action: 'deny', inbound: {}, suppressionLimit: 16, killStates: false }, 'ipv4');
    expect(listPayload(d)).toMatchObject({ suppressionLimit: 16, killStates: false });
    expect(listPayload({ ...d, action: 'match' })).toMatchObject({ suppressionLimit: 16, killStates: false });
    expect(listPayload({ ...d, killStates: true, suppressionLimit: 0 })).not.toHaveProperty('killStates');
    expect(listPayload({ ...d, family: 'ipv6' })).not.toHaveProperty('suppressionLimit');
    expect(listErrors(refusal('/pfblockerng/ipLists/0/suppressionLimit'), 0).get('suppressionLimit')).toBe('bad /pfblockerng/ipLists/0/suppressionLimit');
    const fields = settingsErrors(refusal('/pfblockerng/ipSettings/suppressed/2/address', '/pfblockerng/ipSettings/reputation/pMaxLimit', '/pfblockerng/ipSettings/suppressionLimitV6'));
    expect([...fields.keys()]).toEqual(['suppressed/2/address', 'reputation/pMaxLimit', 'suppressionLimitV6']);
    expect([...dropRowErrors(new Map([['suppressed/0/address', 'a'], ['suppressed/2', 'c'], ['killStates', 'k']]), 0, 'suppressed')]).toEqual([['suppressed/1', 'c'], ['killStates', 'k']]);
  });

  it('writes the saved settings back with their secrets kept, and a change over them', () => {
    const saved: PfbIPSettings = { place: 'ownFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, suppression: true,
      allowedHosts: ['192.0.2.1'], proxy: { url: 'http://proxy:3128', username: 'u', password: stored }, ipinfoToken: { ...stored, secret: 'pfb_ipinfo_1' } };
    expect(settingsPayload(saved, { scheduledUpdates: false, allowedHosts: undefined })).toEqual({
      place: 'ownFirst', scheduledUpdates: false, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, suppression: true,
      proxy: { url: 'http://proxy:3128', username: 'u', password: {} }, ipinfoToken: {},
    });
    const lost = { ...stored, isSet: false, unresolved: true };
    expect(settingsPayload({ ...saved, proxy: { url: 'http://proxy:3128', password: lost }, ipinfoToken: lost }, {})).toMatchObject({ proxy: { url: 'http://proxy:3128', password: {} }, ipinfoToken: {} });
    // Without saved settings, Core's defaults are written, with pfSense's limits of a fresh install.
    expect(settingsPayload(null, {})).toEqual({ place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, suppression: true, suppressionLimitV4: 8, suppressionLimitV6: 32 });
  });

  it('sets a secret as typed, keeps one stored, and leaves out one never stored', () => {
    expect(secretPayload(' s3cret ', stored, 'pfb_proxy')).toEqual({ secret: 'pfb_proxy_0a1b', set: ' s3cret ', expectedVersion: '3' });
    // A reference whose value was not restored is kept too: leaving it out would remove it.
    const lost = { ...stored, isSet: false, unresolved: true };
    expect(secretPayload('', lost, 'pfb_proxy')).toEqual({});
    expect(secretPayload('', stored, 'pfb_proxy')).toEqual({});
    expect(secretPayload('', undefined, 'pfb_proxy')).toBeUndefined();
    expect(secretPayload('new', undefined, 'pfb_proxy')).toMatchObject({ secret: expect.stringMatching(/^pfb_proxy_[0-9a-f]{12}$/), set: 'new', expectedVersion: '0' });
  });

  it('reads the latest check of a list, and odd status as none', () => {
    const status = { lists: [{ id: 'ipl_1', feeds: [{ name: 'a', checkedAt: '2026-12-20T10:00:00Z' }, { name: 'b', checkedAt: '2026-12-21T10:00:00Z' }, { name: 'c', checkedAt: null }] }] } as PfbStatus;
    expect(latestCheck(status, 'ipl_1')).toBe('2026-12-21T10:00:00Z');
    expect(latestCheck(status, 'ipl_2')).toBe('');
    expect(latestCheck({ lists: null } as unknown as PfbStatus, 'ipl_1')).toBe('');
    expect(latestCheck(undefined, 'ipl_1')).toBe('');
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
