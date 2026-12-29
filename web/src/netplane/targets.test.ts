// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import type { TargetConfig } from './api';
import { driverForms, driverValues, targetDraft, targetErrors, targetWrite, visibleFields, type TargetDraft } from './targets';

const second = 1e9;
const draftOf = (driver: string, endpoint: string, values: TargetDraft['values'] = {}): TargetDraft =>
  ({ ...targetDraft(), name: 'Device', driver, endpoint, values: { ...driverValues(driver), ...values } });
const keys = (draft: TargetDraft, saved?: TargetConfig) => visibleFields(draft, saved).map((field) => field.key);

const snmp: TargetConfig = { id: 'sw', name: 'Switch', driver: 'snmp', endpoint: '192.0.2.10', enabled: true, poll_interval: 60 * second, settings: { version: '2c', note: 'kept' } };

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

describe('targetErrors', () => {
  it('names what is missing', () => {
    expect(Object.keys(targetErrors(targetDraft()))).toEqual(['name', 'driver']);
    expect(Object.keys(targetErrors(draftOf('opnsense', '')))).toEqual(['endpoint', 'api_key', 'api_secret']);
    expect(targetErrors(draftOf('opnsense', 'https://192.0.2.1', { api_key: 'k', api_secret: 's' }))).toEqual({});
  });

  it.each([
    ['openwrt', '192.0.2.1'],
    ['openwrt', 'unix:///run/x.sock'],
    ['openwrt', 'https://root:pass@192.0.2.1'],
    ['snmp', 'http://192.0.2.1'],
  ])('refuses the %s address %s', (driver, endpoint) => {
    expect(targetErrors(draftOf(driver, endpoint))).toHaveProperty('endpoint');
  });

  it('takes a UniFi API key, or a user name and password', () => {
    const errors = (values: TargetDraft['values']) => targetErrors(draftOf('unifi', 'https://192.0.2.1', values));
    expect(errors({ username: 'reader' })).toHaveProperty('api_key');
    expect(errors({ username: 'reader', password: 'p' })).toEqual({});
    expect(errors({ api_key: 'k' })).toEqual({});
  });

  it('holds the poll interval to the least the driver polls at', () => {
    const errors = (driver: string, pollSeconds: string) => targetErrors({ ...draftOf(driver, '192.0.2.1', { community: 'c' }), pollSeconds });
    expect(errors('snmp', '5')).toEqual({});
    expect(errors('snmp', '4')).toHaveProperty('pollSeconds');
    expect(errors('snmp', '')).toHaveProperty('pollSeconds');
    expect(errors('rtlplayground', '29')).toHaveProperty('pollSeconds');
  });
});

describe('targetWrite', () => {
  it('sends the settings that differ from the defaults and the credentials asked for', () => {
    const draft = draftOf('unifi', ' https://192.0.2.1 ', { api_key: 'k', is_unifi_os: false, insecure_skip_verify: true });
    expect(targetWrite(draft)).toEqual({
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

  it('keeps the credentials and the settings the form does not know when a saved device is edited', () => {
    const write = targetWrite({ ...targetDraft(snmp), name: 'Core switch' }, snmp);
    expect(write).toEqual({ id: 'sw', name: 'Core switch', driver: 'snmp', endpoint: '192.0.2.10', enabled: true, poll_interval: '60s', settings: { version: '2c', note: 'kept' } });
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

it('has a form for every driver', () => {
  // The drivers internal/engine/fleet.go registers.
  expect(Object.keys(driverForms).sort()).toEqual(['andaru', 'openwrt', 'opnsense', 'pfsense', 'rtlplayground', 'snmp', 'unifi']);
});
