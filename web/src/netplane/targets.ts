// SPDX-License-Identifier: AGPL-3.0-or-later
import { t } from '../i18n';
import { randomHex } from '../secrets';
import type { TargetConfig, TargetWrite } from './api';

/** The values of a driver's fields, by the name the engine knows each by. */
type Values = Record<string, string | boolean>;

export interface TargetField {
  key: string;
  label: string;
  description?: string;
  /** A secret is only ever sent: the engine never says what it holds. */
  secret?: boolean;
  /** masked hides what is typed. */
  masked?: boolean;
  required?: boolean;
  /** A switch is a yes or no setting, on by default when `on`. */
  toggle?: { on: boolean };
  /** The choices of a list, the first of them the default. */
  options?: { value: string; label: string }[];
  shown?(draft: TargetDraft): boolean;
}

interface DriverForm {
  name: string;
  endpointPlaceholder: string;
  /** The least seconds between two polls; the engine polls no faster, whatever is saved. */
  minPollSeconds?: number;
  fields: TargetField[];
}

export interface TargetDraft {
  name: string;
  driver: string;
  endpoint: string;
  enabled: boolean;
  pollSeconds: string;
  values: Values;
  /** Whether to send new credentials for a saved device, in place of those it has. */
  replaceSecrets: boolean;
}

const minPollSeconds = 5;
const defaultPollSeconds = 30;
const plainHttp = (draft: TargetDraft) => /^\s*http:/i.test(draft.endpoint);
const snmpV3 = (draft: TargetDraft) => draft.values.version === '3';

const skipVerify: TargetField = {
  key: 'insecure_skip_verify',
  label: t('netplane.targets.field.skipVerify'),
  description: t('netplane.targets.field.skipVerify.description'),
  toggle: { on: false },
  shown: (draft) => !plainHttp(draft),
};
const allowHttp: TargetField = {
  key: 'allow_insecure_http',
  label: t('netplane.targets.field.allowHttp'),
  description: t('netplane.targets.field.allowHttp.description'),
  toggle: { on: false },
  shown: plainHttp,
};
const username: TargetField = { key: 'username', label: t('netplane.targets.field.username'), secret: true, required: true };
const password: TargetField = { key: 'password', label: t('common.password'), secret: true, masked: true, required: true };
const apiKey: TargetField = { key: 'api_key', label: t('netplane.targets.field.apiKey'), secret: true, masked: true, required: true };

const none = { value: '', label: t('common.none') };
const same = (value: string) => ({ value, label: value });

/** What each driver the engine registers (internal/engine/fleet.go) reads from a target's settings and secrets. */
export const driverForms: Record<string, DriverForm> = {
  andaru: {
    name: 'Andaru',
    endpointPlaceholder: 'https://192.0.2.1:8443',
    fields: [
      { key: 'api_token', label: t('netplane.targets.field.apiToken'), description: t('netplane.targets.field.apiToken.description'), secret: true, masked: true, required: true },
      skipVerify, allowHttp,
    ],
  },
  openwrt: { name: 'OpenWrt', endpointPlaceholder: 'https://192.0.2.1', fields: [username, password, skipVerify, allowHttp] },
  opnsense: {
    name: 'OPNsense',
    endpointPlaceholder: 'https://192.0.2.1',
    fields: [apiKey, { key: 'api_secret', label: t('netplane.targets.field.apiSecret'), secret: true, masked: true, required: true }, skipVerify, allowHttp],
  },
  pfsense: {
    name: 'pfSense',
    endpointPlaceholder: 'https://192.0.2.1',
    fields: [{ ...apiKey, description: t('netplane.targets.field.pfsenseKey.description') }, skipVerify, allowHttp],
  },
  rtlplayground: {
    name: 'RTLPlayground',
    endpointPlaceholder: 'http://192.0.2.1',
    minPollSeconds: 30,
    fields: [
      { ...password, required: false, description: t('netplane.targets.field.switchPassword.description') },
      { key: 'metrics_url', label: t('netplane.targets.field.metricsUrl'), description: t('netplane.targets.field.metricsUrl.description') },
      allowHttp,
    ],
  },
  snmp: {
    name: 'SNMP',
    endpointPlaceholder: '192.0.2.1',
    fields: [
      { key: 'version', label: t('netplane.targets.field.snmpVersion'), options: ['2c', '3'].map(same) },
      { key: 'community', label: t('netplane.targets.field.community'), secret: true, masked: true, required: true, shown: (draft) => !snmpV3(draft) },
      { ...username, secret: false, shown: snmpV3 },
      { key: 'auth_protocol', label: t('netplane.targets.field.authProtocol'), options: [none, ...['MD5', 'SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512'].map(same)], shown: snmpV3 },
      { key: 'auth_passphrase', label: t('netplane.targets.field.authPassphrase'), secret: true, masked: true, required: true, shown: (draft) => snmpV3(draft) && draft.values.auth_protocol !== '' },
      { key: 'priv_protocol', label: t('netplane.targets.field.privProtocol'), options: [none, ...['DES', 'AES', 'AES192', 'AES256'].map(same)], shown: (draft) => snmpV3(draft) && draft.values.auth_protocol !== '' },
      { key: 'priv_passphrase', label: t('netplane.targets.field.privPassphrase'), secret: true, masked: true, required: true, shown: (draft) => snmpV3(draft) && draft.values.auth_protocol !== '' && draft.values.priv_protocol !== '' },
    ],
  },
  unifi: {
    name: 'UniFi',
    endpointPlaceholder: 'https://192.0.2.1',
    fields: [
      { ...apiKey, required: false, description: t('netplane.targets.field.unifiKey.description') },
      { ...username, required: false },
      { ...password, required: false },
      { key: 'is_unifi_os', label: t('netplane.targets.field.unifiOs'), description: t('netplane.targets.field.unifiOs.description'), toggle: { on: true } },
      { key: 'site', label: t('netplane.targets.field.unifiSite'), description: t('netplane.targets.field.unifiSite.description') },
      skipVerify, allowHttp,
    ],
  },
};

/** driverValues are a driver's fields as its form opens: the saved settings, else each field's default. */
export function driverValues(driver: string, settings: Record<string, unknown> = {}): Values {
  return Object.fromEntries((driverForms[driver]?.fields ?? []).map(({ key, secret, toggle, options }) => {
    const saved = secret ? undefined : settings[key];
    if (toggle) return [key, typeof saved === 'boolean' ? saved : toggle.on];
    return [key, typeof saved === 'string' ? saved : options?.[0].value ?? ''];
  }));
}

export function targetDraft(saved?: TargetConfig): TargetDraft {
  const driver = saved?.driver ?? '';
  return {
    name: saved?.name ?? '',
    driver,
    endpoint: saved?.endpoint ?? '',
    enabled: saved?.enabled ?? true,
    pollSeconds: String(saved ? saved.poll_interval / 1e9 : defaultPollSeconds), // the engine counts nanoseconds
    values: driverValues(driver, saved?.settings),
    replaceSecrets: !saved,
  };
}

const shownFields = (draft: TargetDraft) => (driverForms[draft.driver]?.fields ?? []).filter((field) => field.shown?.(draft) ?? true);
const secretKeys = (draft: TargetDraft) => shownFields(draft).filter((field) => field.secret).map((field) => field.key).join();

/** mustReplaceSecrets says the saved credentials do not fit the draft: another driver, or another way to sign in. */
export function mustReplaceSecrets(draft: TargetDraft, saved?: TargetConfig): boolean {
  return !saved || saved.driver !== draft.driver || secretKeys(targetDraft(saved)) !== secretKeys(draft);
}

/** visibleFields are the fields to ask for: a saved device's credentials only when they are replaced. */
export function visibleFields(draft: TargetDraft, saved?: TargetConfig): TargetField[] {
  const secrets = draft.replaceSecrets || mustReplaceSecrets(draft, saved);
  return shownFields(draft).filter((field) => secrets || !field.secret);
}

function endpointError(draft: TargetDraft): string | undefined {
  const endpoint = draft.endpoint.trim();
  if (!endpoint) return t('netplane.targets.error.endpointRequired');
  if (draft.driver === 'snmp') return /[/\s@]/.test(endpoint) ? t('netplane.targets.error.endpointHost') : undefined;
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return t('netplane.targets.error.endpointUrl');
  }
  if (!/^https?:$/.test(url.protocol)) return t('netplane.targets.error.endpointUrl');
  // The address is shown to whoever may read the configuration.
  return url.username || url.password ? t('netplane.targets.error.endpointCredentials') : undefined;
}

export const pollMinimum = (driver: string) => driverForms[driver]?.minPollSeconds ?? minPollSeconds;

/** targetErrors are what the draft lacks, by field. */
export function targetErrors(draft: TargetDraft, saved?: TargetConfig): Record<string, string> {
  const errors: Record<string, string> = {};
  if (!draft.name.trim()) errors.name = t('netplane.targets.error.nameRequired');
  if (!(draft.driver in driverForms)) return { ...errors, driver: t('netplane.targets.error.driverRequired') };
  const endpoint = endpointError(draft);
  if (endpoint) errors.endpoint = endpoint;
  const minimum = pollMinimum(draft.driver);
  if (!(Number(draft.pollSeconds) >= minimum)) errors.pollSeconds = t('netplane.targets.error.pollInterval', { minimum });
  const fields = visibleFields(draft, saved);
  for (const { key, required } of fields) {
    if (required && draft.values[key] === '') errors[key] = t('netplane.targets.error.required');
  }
  const { api_key: key, username: user, password: pass } = draft.values;
  if (draft.driver === 'unifi' && fields.some((field) => field.secret) && !key && !(user && pass)) {
    errors.api_key = t('netplane.targets.error.unifiCredentials');
  }
  return errors;
}

/** targetWrite is the draft as the engine takes it. Without `secrets` the engine keeps those it has. */
export function targetWrite(draft: TargetDraft, saved?: TargetConfig): TargetWrite {
  const form = driverForms[draft.driver];
  // Settings this form does not know, made through the API, stay.
  const settings: Record<string, unknown> = saved?.driver === draft.driver ? { ...saved.settings } : {};
  for (const { key } of form.fields) delete settings[key];
  const secrets: Record<string, string> = {};
  for (const { key, secret, toggle } of shownFields(draft)) {
    const value = draft.values[key];
    if (secret) secrets[key] = String(value);
    else if (toggle ? value !== toggle.on : value !== '') settings[key] = typeof value === 'string' ? value.trim() : value;
  }
  return {
    id: saved?.id ?? `dev-${randomHex(8)}`,
    name: draft.name.trim(),
    driver: draft.driver,
    endpoint: draft.endpoint.trim(),
    enabled: draft.enabled,
    poll_interval: `${Number(draft.pollSeconds)}s`,
    settings,
    ...(draft.replaceSecrets || mustReplaceSecrets(draft, saved) ? { secrets } : {}),
  };
}
