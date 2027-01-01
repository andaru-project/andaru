import { describe, expect, it } from 'vitest';
import { describe as describeApply, differences, fieldChanges, objectAt, referenceNames, resolveReferences } from './changes';
import { apply } from './test/fixtures';

const rule = (id: string, name: string) => ({ id, name, enabled: true, action: 'accept' });

it('reads a list order as its IDs and a singleton as its value', () => {
  const declaration = { rules: [rule('rul_a', 'A'), rule('rul_b', 'B')], management: { segment: 'seg_lan' } };
  expect(objectAt(declaration, 'rules', 'rules')).toEqual(['rul_a', 'rul_b']);
  expect(objectAt(declaration, 'rules', 'rul_b')).toEqual(rule('rul_b', 'B'));
  expect(objectAt(declaration, 'management', 'management')).toEqual({ segment: 'seg_lan' });
  expect(objectAt({ aliases: { addresses: [{ id: 'adr_a', name: 'Printer' }], ports: [] } }, 'aliases.addresses', 'adr_a')).toEqual({ id: 'adr_a', name: 'Printer' });
});

it('shows a reorder as the order before and after', () => {
  const live = { rules: [rule('rul_a', 'A'), rule('rul_b', 'B')] };
  const head = { rules: [rule('rul_b', 'B'), rule('rul_a', 'A')] };
  expect(differences(live, head, [{ collection: 'rules', id: 'rules' }])).toEqual([
    { collection: 'rules', id: 'rules', label: 'Order of the rules', type: '', kind: 'changed', before: ['rul_a', 'rul_b'], after: ['rul_b', 'rul_a'] },
  ]);
});

it('skips objects that end where they started and lists a repeated change once', () => {
  const live = { zones: [{ id: 'zon_a', name: 'LAN' }, { id: 'zon_b', name: 'Guest' }] };
  const head = { zones: [{ id: 'zon_a', name: 'Inside' }, { id: 'zon_b', name: 'Guest' }] };
  const result = differences(live, head, [
    { collection: 'zones', id: 'zon_a' },
    { collection: 'zones', id: 'zon_b' },
    { collection: 'zones', id: 'zon_a' },
    { collection: 'zones', id: 'zon_gone' },
  ]);
  expect(result.map((item) => [item.label, item.kind])).toEqual([['Inside', 'changed']]);
});

describe('fieldChanges', () => {
  it('lists only the fields that differ, with unset sides', () => {
    expect(fieldChanges({ id: 'z', name: 'lan', tags: ['a'] }, { id: 'z', name: 'home', tags: ['a'], description: 'x' })).toEqual([
      { field: 'name', place: ['name'], before: 'lan', after: 'home' },
      { field: 'description', place: ['description'], before: undefined, after: 'x' },
    ]);
  });
  it('goes into a field that comes or goes, but not into a secret or a list without a key', () => {
    const secret = { secret: 'sec_1', isSet: true, version: '1' };
    expect(fieldChanges({ from: { zones: ['a'] }, entries: [{ rate: 1 }] }, { email: { host: 'a', password: secret }, entries: [{ rate: 2 }] })).toEqual([
      { field: 'from.zones', place: ['from', 'zones'], before: ['a'], after: undefined },
      { field: 'entries', place: ['entries'], before: [{ rate: 1 }], after: [{ rate: 2 }] },
      { field: 'email.host', place: ['email', 'host'], before: undefined, after: 'a' },
      { field: 'email.password', place: ['email', 'password'], before: undefined, after: secret },
    ]);
  });
  it('goes into a list by what tells its entries apart', () => {
    const list = (key: string, on: boolean) => ({ list: [{ [key]: 'a', on: true }, { [key]: 'b', on }] });
    for (const key of ['id', 'username', 'name', 'mac', 'duid', 'commonName', 'serial', 'ref', 'group', 'code', 'first', 'address']) expect(fieldChanges(list(key, true), list(key, false))).toEqual([{ field: 'list.on', place: ['list', 'b', 'on'], before: true, after: false }]);
    const twice = { list: [{ name: 'a', on: true }, { name: 'a' }] };
    expect(fieldChanges(twice, { list: [{ name: 'a' }] })).toEqual([{ field: 'list', place: ['list'], before: twice.list, after: [{ name: 'a' }] }]);
  });
  it('shows two values whole when they differ only in key order', () => {
    expect(fieldChanges({ a: 1, b: 2 }, { b: 2, a: 1 })).toEqual([{ field: '', place: [], before: { a: 1, b: 2 }, after: { b: 2, a: 1 } }]);
  });
  it('treats a list order or a missing side as one value', () => {
    expect(fieldChanges(['a', 'b'], ['b', 'a'])).toEqual([{ field: '', place: [], before: ['a', 'b'], after: ['b', 'a'] }]);
  });
});

describe('referenceNames and resolveReferences', () => {
  it('resolves known IDs to names, keeps own id fields intact, and disambiguates duplicate names', () => {
    const live = {
      zones: [{ id: 'zon_lan', name: 'LAN' }],
      aliases: { addresses: [{ id: 'adr_nas', name: 'NAS' }], ports: [{ id: 'svc_web', name: 'HTTPS' }] },
      rules: [rule('rul_1', 'Allow'), rule('rul_2', 'Allow')],
    };
    const head = {
      zones: [{ id: 'zon_lan', name: 'Trusted' }],
      aliases: { addresses: [{ id: 'adr_nas', name: 'NAS' }], ports: [{ id: 'svc_web', name: 'HTTPS' }] },
      rules: [rule('rul_2', 'Allow'), rule('rul_1', 'Allow')],
    };
    const names = referenceNames(live, head);
    expect(resolveReferences({ id: 'rul_1', from: { zones: ['zon_lan'], addresses: ['adr_nas'] }, to: { zones: ['zon_firewall'] }, ports: ['svc_web'] }, names, 'rules')).toEqual({
      id: 'rul_1',
      from: { zones: ['Trusted'], addresses: ['NAS'] },
      to: { zones: ['This firewall'] },
      ports: ['HTTPS'],
    });
    expect(resolveReferences({ name: 'DE', entries: [{ kind: 'country', ref: 'DE', enabled: true }, { kind: 'asn', ref: 'AS64496', enabled: true }] }, names, 'pfblockerng.ipLists'))
      .toEqual({ name: 'DE', entries: [{ kind: 'country', ref: 'Germany', enabled: true }, { kind: 'asn', ref: 'AS64496', enabled: true }] });
    expect(resolveReferences({ name: 'ut1/adult', entries: [{ kind: 'category', ref: 'ut1/adult' }, { kind: 'feed', ref: 'gone' }] }, names, 'pfblockerng.dnsLists')).toEqual({ name: 'ut1/adult', entries: [{ kind: 'category', ref: 'Adult' }, { kind: 'feed', ref: 'gone' }] });
    expect(resolveReferences({ reputation: { excludedCountries: ['FR'] } }, names, 'pfblockerng.ipSettings')).toEqual({ reputation: { excludedCountries: ['France'] } });
    // A mapping's group is the provider's text, even when it reads as an ID.
    expect(resolveReferences({ roles: [{ group: 'rol_ops', role: 'rol_ops' }] }, new Map([['rol_ops', 'Operator']]), 'oidc')).toEqual({ roles: [{ group: 'rol_ops', role: 'Operator' }] });
    // The review of a changed field passes the field's value and its path.
    expect(resolveReferences([{ group: 'rol_ops', role: 'rol_ops' }], new Map([['rol_ops', 'Operator']]), 'oidc', 'roles')).toEqual([{ group: 'rol_ops', role: 'Operator' }]);
    expect(resolveReferences(['rul_1', 'rul_2'], names, 'rules')).toEqual(['Allow (rul_1)', 'Allow (rul_2)']);
    // Non-reference fields (such as PPPoE username or free-text name/description) are never substituted even when matching an ID.
    expect(resolveReferences({ id: 'lnk_1', name: 'zon_lan', username: 'zon_firewall', parent: 'zon_lan' }, names, 'links')).toEqual({
      id: 'lnk_1', name: 'zon_lan', username: 'zon_firewall', parent: 'Trusted',
    });
    expect(resolveReferences({ id: 'vip_1', name: 'Proxy', kind: 'proxyArp', segment: 'seg_wan', address: '203.0.113.50' }, new Map([['seg_wan', 'WAN']]), 'virtualAddresses')).toEqual({
      id: 'vip_1', name: 'Proxy', kind: 'proxyArp', segment: 'WAN', address: '203.0.113.50',
    });
    expect(resolveReferences(
      { segment: 'seg_lan', recoverySegments: ['seg_dmz'], zones: ['zon_vpn'], ssh: { enabled: true, keys: ['seg_wan'], segments: ['seg_wan'] } },
      new Map([['seg_wan', 'WAN'], ['seg_lan', 'LAN'], ['seg_dmz', 'DMZ'], ['zon_vpn', 'VPN']]),
      'management',
    )).toEqual({ segment: 'LAN', recoverySegments: ['DMZ'], zones: ['VPN'], ssh: { enabled: true, keys: ['seg_wan'], segments: ['WAN'] } });
    expect(resolveReferences(
      { id: 'vip_2', name: 'Host v6', kind: 'proxyNdp', segment: 'seg_wan', hostSegment: 'seg_lan', address: '2001:db8:1::50' },
      new Map([['seg_wan', 'WAN'], ['seg_lan', 'LAN']]),
      'virtualAddresses',
    )).toEqual({
      id: 'vip_2', name: 'Host v6', kind: 'proxyNdp', segment: 'WAN', hostSegment: 'LAN', address: '2001:db8:1::50',
    });
  });
});

describe('describe', () => {
  it('adds a reason only when its text is not empty', () => {
    const empty = apply({ id: '2', state: 'failed', reason: { message: '', key: 'common.detail', params: { detail: '' } } });
    expect(describeApply(empty)).toBe('Apply 2: Failed.');
    expect(describeApply({ ...empty, reason: { message: 'fallback', key: 'generation.requested' } })).toBe('Apply 2: Failed. The apply was rolled back on request.');
  });
});

it('names pfBlockerNG lists and credentials, and what a list refers to', () => {
  const before = { zones: [{ id: 'zon_wan', name: 'WAN' }], aliases: { addresses: [{ id: 'adr_web', name: 'Web' }], ports: [{ id: 'svc_web', name: 'HTTPS' }] }, pfblockerng: {
    ipLists: [{ id: 'ipl_4', name: 'Abuse', family: 'ipv4' }, { id: 'ipl_6', name: 'Abuse', family: 'ipv6' }], ipFeeds: [{ id: 'id-a', name: 'drop', family: 'ipv4' }, { id: 'id-6', name: 'drop', family: 'ipv6' }], credentials: [{ id: 'fcr_a', name: 'account' }] } };
  const after = { ...before, pfblockerng: { ipLists: [{ id: 'ipl_4', name: 'Abuse', family: 'ipv4' }], credentials: [{ id: 'fcr_a', name: 'renamed' }], scripts: [{ id: 'lsc_a', name: 'ip_pre_a.star' }], hooks: [{ id: 'hok_a', name: 'hook_pre_a.star' }, { id: 'hok_b', name: 'hook_post_b.star' }],
    dnsLists: [{ id: 'dnl_a', name: 'Ads' }, { id: 'dnl_b', name: 'Phones' }], dnsFeeds: [{ id: 'id-n', name: 'names' }],
    users: [{ id: 'pus_a', name: 'Ana' }], userGroups: [{ id: 'pug_a', name: 'Children' }], policies: [{ id: 'pol_a', name: 'School' }, { id: 'pol_b', name: 'Guests' }] }, schedules: [{ id: 'sch_a', name: 'Night' }] };
  expect(differences(before, after, [{ collection: 'pfblockerng.ipLists', id: 'ipl_6' }, { collection: 'pfblockerng.credentials', id: 'fcr_a' }]).map(({ label, kind }) => [label, kind])).toEqual([['Abuse', 'deleted'], ['renamed', 'changed']]);
  const names = referenceNames(before, after);
  const shown = (value: unknown, collection: string, path = '') => resolveReferences(value, names, collection, path);
  expect(shown({ inbound: { zones: ['zon_wan'], addresses: ['adr_web'], ports: ['svc_web'] }, entries: [{ kind: 'feed', ref: 'id-a' }, { kind: 'feed', ref: 'id-6' }] }, 'pfblockerng.ipLists'))
    .toEqual({ inbound: { zones: ['WAN'], addresses: ['Web'], ports: ['HTTPS'] }, entries: [{ kind: 'feed', ref: 'drop (pfBlockerNG IPv4 feed)' }, { kind: 'feed', ref: 'drop (pfBlockerNG IPv6 feed)' }] });
  expect(shown({ name: 'fcr_a', script: 'lsc_a', credential: 'fcr_a', catalogFeed: 'id-a' }, 'pfblockerng.ipFeeds')).toEqual({ name: 'fcr_a', script: 'ip_pre_a.star', credential: 'renamed', catalogFeed: 'drop (pfBlockerNG IPv4 feed)' });
  expect(shown(['hok_b', 'hok_a'], 'pfblockerng.hooks')).toEqual(['hook_post_b.star', 'hook_pre_a.star']);
  expect(shown({ name: 'dnl_a', entries: [{ kind: 'feed', ref: 'id-n', action: 'deny' }] }, 'pfblockerng.dnsLists')).toEqual({ name: 'dnl_a', entries: [{ kind: 'feed', ref: 'names', action: 'deny' }] });
  expect(shown({ script: 'lsc_a', credential: 'fcr_a' }, 'pfblockerng.dnsFeeds')).toEqual({ script: 'ip_pre_a.star', credential: 'renamed' });
  expect(shown(['dnl_b', 'dnl_a'], 'pfblockerng.dnsLists')).toEqual(['Phones', 'Ads']);
  expect(shown({ users: ['pus_a'], aliases: ['adr_web'] }, 'pfblockerng.userGroups')).toEqual({ users: ['Ana'], aliases: ['Web'] });
  expect(shown({ userGroups: ['pug_a'], dnsLists: ['dnl_a'], schedule: 'sch_a' }, 'pfblockerng.policies')).toEqual({ userGroups: ['Children'], dnsLists: ['Ads'], schedule: 'Night' });
  expect(shown(['pol_b', 'pol_a'], 'pfblockerng.policies')).toEqual(['Guests', 'School']);
  expect(shown(['ipl_4', 'ipl_6'], 'pfblockerng.ipLists')).toEqual(['Abuse (pfBlockerNG IPv4 group)', 'Abuse (pfBlockerNG IPv6 group)']);
  expect(shown(['ipl_6', 'combined:deny'], 'rules', 'from.addresses')).toEqual(['Abuse (pfBlockerNG IPv6 group)', 'All Deny groups of pfBlockerNG']);
});
