// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { TargetConfig } from './api';
import { driverForms, driverValues, targetDraft, targetErrors, targetWrite, visibleFields, type TargetDraft } from './targets';

const second = 1e9;
const draftOf = (driver: string, endpoint: string, values: TargetDraft['values'] = {}): TargetDraft =>
  ({ ...targetDraft(), name: 'Device', driver, endpoint, values: { ...driverValues(driver), ...values } });
const keys = (draft: TargetDraft, saved?: TargetConfig) => visibleFields(draft, saved).map((field) => field.key);

const snmp: TargetConfig = { id: 'sw', name: 'Switch', driver: 'snmp', endpoint: '192.0.2.10', enabled: true, poll_interval: 60 * second, version: '4', settings: { version: '2c', note: 'kept' } };

describe('the fields a driver asks for', () => {
  it('follow the SNMP version and its protocols', () => {
    expect(keys(draftOf('snmp', ''))).toEqual(['version', 'community']);
    expect(keys(draftOf('snmp', '', { version: '3' }))).toEqual(['version', 'username', 'auth_protocol']);
    expect(keys(draftOf('snmp', '', { version: '3', auth_protocol: 'SHA', priv_protocol: 'AES' })))
      .toEqual(['version', 'username', 'auth_protocol', 'auth_passphrase', 'priv_protocol', 'priv_passphrase']);
  });

  it('offer the certificate choice over https and the unencrypted one over http', () => {
    expect(keys(draftOf('openwrt', 'https://192.0.2.1'))).toEqual(['username', 'password', 'insecure_skip_verify']);
    expect(keys(draftOf('openwrt', 'http://192.0.2.1'))).toEqual(['username', 'password', 'allow_insecure_http']);
  });

  it('leave out saved credentials until they are replaced or no longer fit', () => {
    expect(keys(targetDraft(snmp), snmp)).toEqual(['version']);
    expect(keys({ ...targetDraft(snmp), replaceSecrets: true }, snmp)).toEqual(['version', 'community']);
    const changed = targetDraft(snmp);
    changed.values = { ...changed.values, version: '3', auth_protocol: 'SHA' };
    expect(keys(changed, snmp)).toContain('auth_passphrase');
  });
});

it('keeps an SNMP user name that was saved as a secret', () => {
  const saved: TargetConfig = { ...snmp, settings: { version: '3' } };
  expect(targetErrors(targetDraft(saved), saved)).toEqual({});
  // Typed while replacing the credentials, which was then given up.
  const draft = targetDraft(saved);
  draft.values = { ...draft.values, username: 'typed' };
  expect(targetWrite(draft, saved).settings).toEqual({ version: '3' });
  expect(keys({ ...targetDraft(saved), replaceSecrets: true }, saved)).toContain('username');
});

describe('targetErrors', () => {
  it('names what is missing', () => {
    expect(Object.keys(targetErrors(targetDraft()))).toEqual(['name', 'driver']);
    expect(Object.keys(targetErrors(draftOf('opnsense', '')))).toEqual(['endpoint', 'api_key', 'api_secret']);
    expect(Object.keys(targetErrors(draftOf('opnsense', 'https://192.0.2.1', { api_key: ' ', api_secret: 's' })))).toEqual(['api_key']);
    expect(targetErrors(draftOf('opnsense', 'https://192.0.2.1', { api_key: 'k', api_secret: 's' }))).toEqual({});
  });

  it.each([
    ['openwrt', '192.0.2.1'],
    ['openwrt', 'unix:///run/x.sock'],
    ['openwrt', 'https:192.0.2.1'],
    ['openwrt', 'https://root:pass@192.0.2.1'],
    ['snmp', 'http://192.0.2.1'],
  ])('refuses the %s address %s', (driver, endpoint) => {
    expect(targetErrors(draftOf(driver, endpoint))).toHaveProperty('endpoint');
  });

  it('asks to allow credentials over http', () => {
    expect(Object.keys(targetErrors(draftOf('rtlplayground', 'http://192.0.2.1', { password: 'p' })))).toEqual(['allow_insecure_http']);
    expect(targetErrors(draftOf('rtlplayground', 'http://192.0.2.1', { password: 'p', allow_insecure_http: true }))).toEqual({});
    expect(targetErrors(draftOf('rtlplayground', 'http://192.0.2.1'))).toEqual({});
    const saved: TargetConfig = { ...snmp, driver: 'pfsense', endpoint: 'https://192.0.2.1', settings: {} };
    expect(Object.keys(targetErrors({ ...targetDraft(saved), endpoint: 'http://192.0.2.1' }, saved))).toEqual(['allow_insecure_http']);
  });

  it('takes a UniFi API key, or a user name and password', () => {
    const errors = (values: TargetDraft['values']) => targetErrors(draftOf('unifi', 'https://192.0.2.1', values));
    expect(errors({ username: 'reader' })).toHaveProperty('api_key');
    expect(errors({ username: 'reader', password: ' ' })).toHaveProperty('api_key');
    expect(errors({ username: 'reader', password: 'p' })).toEqual({});
    expect(errors({ api_key: 'k' })).toEqual({});
  });

  it('holds the poll interval to what the engine takes', () => {
    const errors = (driver: string, pollSeconds: string) => targetErrors({ ...draftOf(driver, '192.0.2.1', { community: 'c' }), pollSeconds });
    expect(errors('snmp', '5')).toEqual({});
    expect(errors('snmp', '4')).toHaveProperty('pollSeconds');
    expect(errors('snmp', '')).toHaveProperty('pollSeconds');
    expect(errors('snmp', '600')).toEqual({});
    expect(errors('snmp', '601')).toHaveProperty('pollSeconds');
    expect(errors('snmp', '30.5')).toHaveProperty('pollSeconds');
    const fleet = readFileSync(resolve(process.cwd(), '../internal/config/netplane.go'), 'utf8');
    expect(fleet).toContain('NetplaneMinPollInterval = 5 * time.Second');
    expect(fleet).toContain('NetplaneMaxPollInterval = 10 * time.Minute');
  });
});

describe('targetWrite', () => {
  it('sends the settings that differ from the defaults and the credentials asked for', () => {
    const draft = draftOf('unifi', ' https://192.0.2.1 ', { api_key: 'k', is_unifi_os: false, insecure_skip_verify: true });
    expect(targetWrite(draft)).toEqual({
      expected_version: '0',
      id: expect.stringMatching(/^dev-[0-9a-f]{16}$/) as string,
      name: 'Device',
      driver: 'unifi',
      endpoint: 'https://192.0.2.1',
      enabled: true,
      poll_interval: '30s',
      settings: { is_unifi_os: false, insecure_skip_verify: true },
      secrets: { api_key: 'k', username: '', password: '' },
    });
  });

  it('keeps the id of a new device when it is saved again', () => {
    const draft = draftOf('snmp', '192.0.2.1', { community: 'c' });
    expect(targetWrite(draft).id).toBe(targetWrite(draft).id);
  });

  it('keeps the sign-in of an SNMP v3 device whose version was saved with spaces, as the driver reads it', () => {
    const v3: TargetConfig = { ...snmp, settings: { version: ' 3 ', username: 'u', auth_protocol: 'SHA', priv_protocol: 'AES' } };
    const write = targetWrite({ ...targetDraft(v3), name: 'Renamed' }, v3);
    expect(write.settings).toEqual({ version: '3', username: 'u', auth_protocol: 'SHA', priv_protocol: 'AES' });
    expect(write.secrets).toBeUndefined();
  });

  it('keeps the credentials and the settings the form does not know when a saved device is edited', () => {
    const write = targetWrite({ ...targetDraft(snmp), name: 'Core switch' }, snmp);
    expect(write).toEqual({ expected_version: '4', id: 'sw', name: 'Core switch', driver: 'snmp', endpoint: '192.0.2.10', enabled: true, poll_interval: '60s', settings: { version: '2c', note: 'kept' } });
  });

  it('keeps a saved setting that shows neither before nor after an edit, and that the device is off', () => {
    const settings = { allow_insecure_http: true, insecure_skip_verify: true };
    const saved: TargetConfig = { ...snmp, driver: 'pfsense', endpoint: 'http://192.0.2.1', enabled: false, settings };
    expect(targetWrite({ ...targetDraft(saved), name: 'Renamed' }, saved)).toMatchObject({ enabled: false, settings });
  });

  it('drops the settings of the fields that no longer show, and of another driver', () => {
    const v3: TargetConfig = { ...snmp, settings: { version: '3', username: 'u', auth_protocol: 'SHA' } };
    const draft = targetDraft(v3);
    draft.values = { ...draft.values, version: '2c', community: 'public' };
    expect(targetWrite(draft, v3)).toMatchObject({ settings: { version: '2c' }, secrets: { community: 'public' } });
    const moved = { ...targetDraft(snmp), driver: 'openwrt', endpoint: 'https://192.0.2.1', values: { ...driverValues('openwrt'), username: 'root', password: 'p' } };
    expect(targetWrite(moved, snmp)).toMatchObject({ settings: {}, secrets: { username: 'root', password: 'p' } });
  });
});

it('has a form for every driver the engine registers', () => {
  const drivers = readFileSync(resolve(process.cwd(), '../internal/netplane/proxy/proxy.go'), 'utf8');
  const registered = [...drivers.matchAll(/^\t\t(?:&(\w+)\.Driver\{|(\w+)\.New\(\),)/gm)].map((match) => match[1] ?? match[2]);
  expect(registered).toContain('andaru');
  expect(Object.keys(driverForms).sort()).toEqual(registered.sort());
});

it('names each setting and secret as its driver reads it', () => {
  for (const [driver, form] of Object.entries(driverForms)) {
    const source = ['httpclient.go', `${driver}/${driver}.go`].map((file) => readFileSync(resolve(process.cwd(), '../internal/netplane/driver', file), 'utf8')).join('');
    for (const { key, secret } of form.fields) {
      expect(source, `${driver} ${key}`).toMatch(new RegExp(secret ? `(ResolvedSecrets|sec)\\["${key}"\\]` : `Setting\\("${key}"`));
    }
  }
});
