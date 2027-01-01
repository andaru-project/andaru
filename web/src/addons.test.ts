import { expect, it } from 'vitest';
import { ApiError, type ApiClient } from './api';
import type { AddonDetailResponse } from './types';
import {
  buildSettingsPayload,
  versionLabel,
  deprecationLabel,
  errorsFollowingRows,
  followRenamedRows,
  holdsUnresolved,
  isNewErrors,
  initialPropertyDraft,
  installAddon,
  newRowDraft,
  propertyVisible,
  referenceOptions,
  settingsErrorPointer,
  type AddonRowDraft,
  type AddonRowSecret,
} from './addons';
import type { AddonProperty } from './types';
import { listProperties, listSettings } from './test/addonLists';

const rowsOf = (values: Record<string, unknown>, name: string) => values[name] as AddonRowDraft[];
const items = (name: string) => listProperties.find((p) => p.name === name)?.items ?? [];

it('sends saved lists, references, text and nested rows back unchanged', () => {
  const draft = initialPropertyDraft(listProperties, structuredClone(listSettings));
  const { settings, clientErrors } = buildSettingsPayload(listProperties, draft, true);
  expect(clientErrors.size).toBe(0);
  expect(settings).toEqual(listSettings);
});

it('gives a new row its defaults, and leaves out an empty list', () => {
  const draft = initialPropertyDraft(listProperties, undefined);
  expect(rowsOf(draft.values, 'frontends')).toEqual([]);
  draft.values.frontends = [newRowDraft(items('frontends'))];
  const row = rowsOf(draft.values, 'frontends')[0];
  expect(row.values).toMatchObject({ name: '', type: ['http'], shared: false, binds: [] });
  row.values.name = 'web';
  const { settings } = buildSettingsPayload(listProperties, draft, true);
  expect(settings).toEqual({ frontends: [{ name: 'web', type: ['http'], shared: false }], timeoutClient: 30 });
});

it('drops a value that its condition hides, and keeps it in the draft', () => {
  const draft = initialPropertyDraft(listProperties, structuredClone(listSettings));
  const web = rowsOf(draft.values, 'frontends')[0];
  web.values.shared = true;
  const { settings } = buildSettingsPayload(listProperties, draft, true);
  const sent = (settings!.frontends as Array<Record<string, unknown>>)[0];
  expect(sent).not.toHaveProperty('hsts');
  expect(sent).not.toHaveProperty('defaultBackend');
  expect(web.values.hsts).toBe(true);
});

it('holds visibleWhen against siblings: one condition, or all of a list', () => {
  const frontend = items('frontends');
  const hsts = frontend.find((p) => p.name === 'hsts')!;
  const backend = frontend.find((p) => p.name === 'defaultBackend')!;
  expect(propertyVisible(hsts, { type: ['https'], shared: false })).toBe(true);
  expect(propertyVisible(hsts, { type: ['https'], shared: true })).toBe(false);
  expect(propertyVisible(hsts, { type: ['http'], shared: false })).toBe(false);
  expect(propertyVisible(backend, {})).toBe(true);
  expect(propertyVisible(backend, { shared: true })).toBe(false);
});

it('reports a bad number inside a nested row at its JSON Pointer', () => {
  const draft = initialPropertyDraft(listProperties, structuredClone(listSettings));
  rowsOf(rowsOf(draft.values, 'backends')[0].values, 'servers')[1].values.port = '80x';
  const { clientErrors } = buildSettingsPayload(listProperties, draft, true);
  expect([...clientErrors.keys()]).toEqual(['/backends/0/servers/1/port']);
});

it('offers the keys of the referenced list, unsaved rows too, narrowed by where', () => {
  const draft = initialPropertyDraft(listProperties, structuredClone(listSettings));
  const added = newRowDraft(items('backends'));
  added.values.name = 'fresh';
  rowsOf(draft.values, 'backends').push(added);
  const frontendRef = items('frontends').find((p) => p.name === 'defaultBackend')!;
  expect(referenceOptions(frontendRef, listProperties, draft.values)).toEqual(['app', 'fresh']);
  const ruleRef = items('httpRules').find((p) => p.name === 'frontend')!;
  expect(referenceOptions(ruleRef, listProperties, draft.values)).toEqual(['web']);
});

it('reads a settings pointer out of an engine error path', () => {
  expect(settingsErrorPointer('/settings/backends/2/servers/0/port')).toBe('/backends/2/servers/0/port');
  expect(settingsErrorPointer('/addons/3/settings/logLevel')).toBe('/logLevel');
  expect(settingsErrorPointer('/interfaces/0/zone')).toBe('');
});

it('names a deprecated setting by titles, row keys and option titles', () => {
  expect(deprecationLabel(listProperties, listSettings, '/backends/0/balance/0')).toBe('Backends › app › Balance: Source address');
  expect(deprecationLabel(listProperties, listSettings, '/logLevel/0')).toBe('Log level: Debug');
  expect(deprecationLabel(listProperties, listSettings, '/oldTimeout')).toBe('Old timeout');
});

it('offers no row whose where field its own condition hides, as the engine sees it', () => {
  const props = [
    { name: 'pools', type: 'object-list' as const, title: 'Pools', key: 'name', items: [
      { name: 'name', type: 'string' as const, required: true, title: 'Name' },
      { name: 'tiered', type: 'boolean' as const, title: 'Tiered' },
      { name: 'role', type: 'enum' as const, maxItems: 1, title: 'Role', options: [{ value: 'primary', title: 'Primary' }], visibleWhen: { property: 'tiered', in: ['true'] } },
    ] },
    { name: 'pool', type: 'reference' as const, list: '/pools', where: { property: 'role', in: ['primary'] }, title: 'Pool' },
  ];
  const draft = initialPropertyDraft(props, { pools: [{ name: 'a', tiered: true, role: ['primary'] }, { name: 'b', tiered: false }] });
  rowsOf(draft.values, 'pools')[1].values.role = ['primary'];
  expect(referenceOptions(props[1], props, draft.values)).toEqual(['a']);
});

it('sends an emptied enum that has a default as empty, not left out for the engine to fill', () => {
  const props = [{ name: 'mode', type: 'enum' as const, maxItems: 1, minItems: 1, default: ['tls'], title: 'Mode', options: [{ value: 'tls', title: 'TLS' }] }];
  const draft = initialPropertyDraft(props, undefined);
  draft.values.mode = [];
  expect(buildSettingsPayload(props, draft, true).settings).toEqual({ mode: [] });
});

it('leaves out an empty required setting of a disabled add-on, which may lack it, and sends it empty once enabled', () => {
  const props = [
    { name: 'host', type: 'string' as const, required: true, format: 'hostname' as const, title: 'Host' },
    { name: 'names', type: 'string-list' as const, required: true, minItems: 1, title: 'Names' },
    { name: 'mode', type: 'enum' as const, required: true, minItems: 1, title: 'Mode', options: [{ value: 'a', title: 'A' }] },
  ];
  const draft = initialPropertyDraft(props, undefined);
  expect(buildSettingsPayload(props, draft, false).settings).toBeUndefined();
  expect(buildSettingsPayload(props, draft, true).settings).toEqual({ host: '', names: [], mode: [] });
});

it('moves the errors on rows with the rows, drops a deleted row\'s, and marks the result as not new', () => {
  const rows = [newRowDraft([]), newRowDraft([]), newRowDraft([])];
  const errors = new Map([['/b', 'list'], ['/b/0/name', 'zero'], ['/b/2/s/1/port', 'two'], ['/c/0', 'other']]);
  expect(isNewErrors(errors)).toBe(true);
  const moved = errorsFollowingRows(errors, '/b', rows, [rows[2], rows[1]]);
  expect([...moved]).toEqual([['/b/0/s/1/port', 'two'], ['/c/0', 'other']]);
  expect(isNewErrors(moved)).toBe(false);
  expect(errorsFollowingRows(errors, '/b', rows, [rows[1], rows[0], rows[2]]).get('/b')).toBe('list');
});

it('sends a reference key as the row has it, spaces and all', () => {
  const props = [
    { name: 'pools', type: 'object-list' as const, title: 'Pools', key: 'name', items: [{ name: 'name', type: 'string' as const, required: true, title: 'Name' }] },
    { name: 'pool', type: 'reference' as const, list: '/pools', title: 'Pool' },
  ];
  const saved = { pools: [{ name: ' app ' }], pool: ' app ' };
  expect(buildSettingsPayload(props, initialPropertyDraft(props, saved), true).settings).toEqual(saved);
});

it('offers no key of a list its condition hides, since the engine drops that list', () => {
  const props = [
    { name: 'pooled', type: 'boolean' as const, title: 'Pooled' },
    { name: 'pools', type: 'object-list' as const, title: 'Pools', key: 'name', visibleWhen: { property: 'pooled', in: ['true'] }, items: [{ name: 'name', type: 'string' as const, required: true, title: 'Name' }] },
    { name: 'pool', type: 'reference' as const, list: '/pools', title: 'Pool' },
  ];
  const draft = initialPropertyDraft(props, { pooled: true, pools: [{ name: 'a' }] });
  expect(referenceOptions(props[2], props, draft.values)).toEqual(['a']);
  draft.values.pooled = false;
  expect(referenceOptions(props[2], props, draft.values)).toEqual([]);
});

it('sends an emptied list that has a default as empty, not left out for the engine to fill', () => {
  const props = [{ name: 'ports', type: 'object-list' as const, key: 'name', default: [{ name: 'http' }], title: 'Ports', items: [{ name: 'name', type: 'string' as const, title: 'Name' }] }];
  const draft = initialPropertyDraft(props, { ports: [{ name: 'https' }] });
  draft.values.ports = [];
  expect(buildSettingsPayload(props, draft, true).settings).toEqual({ ports: [] });
});

it('moves every reference to a renamed row: in other lists, nested lists, unsaved rows, and where-filtered ones', () => {
  const props = structuredClone(listProperties);
  // A reference two levels down: a frontend's bind names a backend.
  props[0].items?.find((item) => item.name === 'binds')?.items?.push({ name: 'backend', type: 'reference', list: '/backends', title: 'Backend' });
  const settings = structuredClone(listSettings);
  (settings.frontends as Array<{ binds?: Array<Record<string, unknown>> }>)[0].binds![0].backend = 'app';
  const before = initialPropertyDraft(props, settings).values;
  // An unsaved rule that names the frontend about to be renamed.
  const unsaved = newRowDraft(props[1].items ?? []);
  unsaved.values = { ...unsaved.values, name: 'new', frontend: 'web' };
  before.httpRules = [...rowsOf(before, 'httpRules'), unsaved];

  const rename = (values: Record<string, unknown>, list: string, from: string, to: string) => {
    const rows = rowsOf(values, list);
    const index = rows.findIndex((row) => row.values.name === from);
    return { ...values, [list]: rows.with(index, { ...rows[index], values: { ...rows[index].values, name: to } }) };
  };
  let after = followRenamedRows(props, before, rename(before, 'backends', 'app', 'web-app'));
  after = followRenamedRows(props, after, rename(after, 'frontends', 'web', 'public'));
  const sent = buildSettingsPayload(props, { ...initialPropertyDraft(props, undefined), values: after }, true).settings!;
  const frontends = sent.frontends as Array<Record<string, unknown>>;
  expect(frontends[0]).toMatchObject({ name: 'public', defaultBackend: 'web-app', binds: [{ name: 'all', backend: 'web-app' }] });
  expect(sent.httpRules).toEqual([{ name: 'api', frontend: 'public', fetch: ['path_beg'] }, { name: 'new', frontend: 'public' }]);
});

it('leaves references alone when the old key stays on another row, the new key is another row\'s, or it is empty', () => {
  const before = initialPropertyDraft(listProperties, structuredClone(listSettings)).values;
  const backends = rowsOf(before, 'backends');
  const duplicate = { ...backends[1], values: { ...backends[1].values, name: 'app' } };
  const renamed = { ...before, backends: [{ ...backends[0], values: { ...backends[0].values, name: 'other' } }, duplicate] };
  const defaultBackend = (values: Record<string, unknown>) => rowsOf(values, 'frontends')[0].values.defaultBackend;
  expect(defaultBackend(followRenamedRows(listProperties, before, renamed))).toBe('app');
  const taken = { ...before, backends: [{ ...backends[0], values: { ...backends[0].values, name: 'pg' } }, backends[1]] };
  expect(defaultBackend(followRenamedRows(listProperties, before, taken))).toBe('app');
  const cleared = { ...before, backends: [{ ...backends[0], values: { ...backends[0].values, name: '' } }, backends[1]] };
  expect(defaultBackend(followRenamedRows(listProperties, before, cleared))).toBe('app');
  expect(followRenamedRows(listProperties, before, before)).toBe(before);
});

it('names the software in an add-on version only when the add-on has another name', () => {
  expect(versionLabel('HAProxy', { name: 'HAProxy', version: '3.2.28' }, '0.1.1')).toBe('3.2.28 (manifest 0.1.1)');
  expect(versionLabel('Sample Add-on', { name: 'SampleApp', version: '2.0.0' }, '1.0.0')).toBe('SampleApp 2.0.0 (manifest 1.0.0)');
});

it('installs with the manifest that the dialog showed named, and its grants confirmed', async () => {
  const calls: unknown[][] = [];
  const api = {
    createAddonConfig: async (...args: unknown[]) => { calls.push(args); },
    addonConfig: async () => ({ value: { id: 'org.example.a', enabled: false, installed: false }, version: '3' }),
    replaceAddonConfig: async (...args: unknown[]) => { calls.push(args); },
  } as unknown as ApiClient;
  const manifest = { journalAccess: { reasons: ['Ships the logs.'] }, pfblockerngAccess: {} };
  const addon = { id: 'org.example.a', slug: 'a', staged: { present: true, staging: false }, manifest, manifestDigest: 'd'.repeat(64) } as unknown as AddonDetailResponse;
  await installAddon(api, addon, false);
  await installAddon(api, { ...addon, settingsKept: true }, false);
  const entry = { id: 'org.example.a', enabled: false };
  expect(calls).toEqual([
    [entry, 'd'.repeat(64), ['journalAccess', 'pfblockerngAccess']],
    ['org.example.a', entry, '3', 'd'.repeat(64), ['journalAccess', 'pfblockerngAccess']],
  ]);
});

it('reinstalls kept settings without a refused row field, or a list one of whose values is refused', async () => {
  const properties = [
    { name: 'peers', type: 'object-list' as const, title: 'Peers', key: 'name', items: [
      { name: 'name', type: 'string' as const, title: 'Name' },
      { name: 'zone', type: 'zone-reference' as const, title: 'Zone' },
    ] },
    { name: 'routes', type: 'string-list' as const, title: 'Routes' },
    { name: 'host', type: 'string' as const, title: 'Host' },
  ];
  const kept = { peers: [{ name: 'a', zone: 'z1' }], routes: ['x', 'y'], host: 'h' };
  const puts: Array<Record<string, unknown> | undefined> = [];
  const api = {
    addonConfig: async () => ({ value: { id: 'org.example.a', enabled: false, installed: false, settings: kept }, version: '3' }),
    replaceAddonConfig: async (_id: string, entry: { settings?: Record<string, unknown> }) => {
      puts.push(entry.settings);
      if (puts.length === 1) {
        throw new ApiError(422, 'VALIDATION_FAILED', 'Invalid.', [
          { path: '/settings/peers/0/zone', message: 'unknown zone' },
          { path: '/settings/routes/1', message: 'bad route' },
        ]);
      }
      return { value: entry, version: '4' };
    },
  } as unknown as ApiClient;
  const addon = { id: 'org.example.a', slug: 'a', settingsKept: true, staged: { present: true, staging: false }, manifest: { properties } } as unknown as AddonDetailResponse;
  expect(await installAddon(api, addon, false)).toBe(true);
  expect(puts[1]).toEqual({ peers: [{ name: 'a' }], host: 'h' });
});

it('reinstalls kept settings without a reference to a row left out, and gives up when a try leaves nothing out', async () => {
  const properties = [
    { name: 'pools', type: 'object-list' as const, title: 'Pools', key: 'name', items: [{ name: 'name', type: 'string' as const, title: 'Name' }] },
    { name: 'pool', type: 'reference' as const, list: '/pools', title: 'Pool' },
  ];
  const refusals = [['/settings/pools/0/name'], ['/settings/pool'], ['/settings/unknown']];
  const puts: Array<Record<string, unknown> | undefined> = [];
  const api = {
    addonConfig: async () => ({ value: { id: 'org.example.a', enabled: false, installed: false, settings: { pools: [{ name: 'Bad Name' }], pool: 'Bad Name' } }, version: '3' }),
    replaceAddonConfig: async (_id: string, entry: { settings?: Record<string, unknown> }) => {
      puts.push(structuredClone(entry.settings));
      const paths = refusals[puts.length - 1];
      if (puts.length < 3 || paths[0] === '/settings/unknown') {
        throw new ApiError(422, 'VALIDATION_FAILED', 'Invalid.', paths.map((path) => ({ path, message: 'refused' })));
      }
      return { value: entry, version: '4' };
    },
  } as unknown as ApiClient;
  const addon = { id: 'org.example.a', slug: 'a', settingsKept: true, staged: { present: true, staging: false }, manifest: { properties } } as unknown as AddonDetailResponse;
  await expect(installAddon(api, addon, false)).rejects.toThrow(ApiError);
  expect(puts).toEqual([{ pools: [{ name: 'Bad Name' }], pool: 'Bad Name' }, { pools: [{}], pool: 'Bad Name' }, { pools: [{}] }]);
});

// Peers in a row, each with a password; a peer's keys are a nested list whose rows hold a secret too.
const peers: AddonProperty[] = [{
  name: 'peers', type: 'object-list', title: 'Peers', items: [
    { name: 'name', type: 'string', title: 'Name' },
    { name: 'password', type: 'secret-reference', title: 'Password' },
    { name: 'keys', type: 'object-list', title: 'Keys', items: [{ name: 'key', type: 'secret-reference', title: 'Key' }] },
  ],
}];

it('names a row secret saved without a name anew, and finds an unresolved secret in nested rows', () => {
  const draft = initialPropertyDraft(peers, { peers: [
    { name: 'a', password: { secret: ' ', isSet: true }, keys: [{ key: { secret: 'key_aaaaaaaaaaaa', isSet: false, unresolved: true } }] },
  ] });
  const [row] = rowsOf(draft.values, 'peers');
  const password = row.values.password as AddonRowSecret;
  expect(password.secret).toMatch(/^password_[0-9a-f]{12}$/);
  expect(password.existing).toBeUndefined();
  expect(holdsUnresolved(peers[0].items!, row.values)).toBe(true);
  // A new value replaces it.
  const [key] = rowsOf(row.values, 'keys');
  key.values.key = { ...(key.values.key as AddonRowSecret), input: 'new' };
  expect(holdsUnresolved(peers[0].items!, row.values)).toBe(false);
});
