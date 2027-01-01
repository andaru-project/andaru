import { fieldErrors } from './api';
import { t } from './i18n';
import { newRowKey } from './dhcpEdit';
import { newSecretName } from './secrets';
import { isIpv6Uplink } from './networkHelpers';
import type { DdnsEntry, DdnsEntryWrite, DdnsFamily, DdnsProvider, DdnsSettings, DdnsSource, SavedLink, SecretView, SecretWrite, Segment } from './types';
import { ipv4Network, isUpnpExternal } from './upnpEdit';

type Links = Pick<SavedLink, 'id' | 'kind'>[];

export const ddnsProviders: Array<{ value: DdnsProvider; label: string }> = [
  { value: 'cloudflare', label: t('ddns.provider.cloudflare') },
  { value: 'hetzner', label: t('ddns.provider.hetzner') },
  { value: 'digitalocean', label: t('ddns.provider.digitalocean') },
  { value: 'porkbun', label: t('ddns.provider.porkbun') },
  { value: 'duckdns', label: t('ddns.provider.duckdns') },
  { value: 'rfc2136', label: t('ddns.provider.rfc2136') },
  { value: 'custom', label: t('ddns.provider.custom') },
];

export const ddnsProviderLabel = (provider: string) => ddnsProviders.find((p) => p.value === provider)?.label ?? provider;

// Each provider's secrets, as the engine names them; Custom's follow its authentication and templates.
const fixedSecrets: Record<Exclude<DdnsProvider, 'custom'>, string[]> = {
  cloudflare: ['apiToken'], hetzner: ['apiToken'], digitalocean: ['apiToken'], porkbun: ['apiKey', 'secretKey'], duckdns: ['token'], rfc2136: ['tsigKey'],
};

export const ddnsSecretLabels: Record<string, string> = {
  apiToken: t('ddns.secret.apiToken'), apiKey: t('ddns.secret.apiKey'), secretKey: t('ddns.secret.secretKey'), token: t('ddns.secret.token'),
  tsigKey: t('ddns.secret.tsigKey'), password: t('ddns.secret.password'),
};

// A check service: a named preset (ipify, the default, and icanhazip over https; dyndns and noip over plain http), or
// an https URL of the administrator's.
export type DdnsCheck = 'ipify' | 'icanhazip' | 'dyndns' | 'noip' | 'url';

export interface DdnsFamilyDraft {
  publish: boolean;
  source: DdnsSource;
  segment: string;
  check: DdnsCheck;
  checkUrl: string;
  interfaceId: string;
  ula: boolean;
}

export interface DdnsHeaderDraft {
  key: number;
  name: string;
  value: string;
}

export interface DdnsDraft {
  name: string;
  description?: string;
  enabled: boolean;
  provider: DdnsProvider;
  hostname: string;
  forceAfter: string;
  ipv4: DdnsFamilyDraft;
  ipv6: DdnsFamilyDraft;
  ttl: string;
  proxied: boolean;
  server: string;
  port: string;
  zone: string;
  keyName: string;
  algorithm: NonNullable<DdnsSettings['algorithm']>;
  method: NonNullable<DdnsSettings['method']>;
  url: string;
  headers: DdnsHeaderDraft[];
  body: string;
  auth: NonNullable<DdnsSettings['auth']>;
  username: string;
  requests: NonNullable<DdnsSettings['requests']>;
  successMode: 'any' | 'contains' | 'regex';
  success: string;
  allowInsecureHttp: boolean;
  allowPrivateAddress: boolean;
  // Secret values typed here; blank keeps a stored one.
  secrets: Record<string, string>;
}

// An IPv4 uplink, as the engine judges one: a gateway, DHCPv4 or PPPoE.
export const isIpv4Uplink = isUpnpExternal;

// A segment with a static unique local /64 (fd00::/8), which a host source may publish for a split-horizon zone.
export const hasUla64 = (segment: Segment | undefined) =>
  (segment?.addressing.ipv6.addresses ?? []).some((a) => /^fd[0-9a-f]{2}:/i.test(a) && a.endsWith('/64'));

// A segment a host source may name: no uplink of either family, with a delegated prefix or a static IPv6 /64.
export function isHostSegment(segment: Segment, links: Links): boolean {
  const v6 = segment.addressing.ipv6;
  const has64 = v6.mode === 'delegated' || (v6.mode === 'static' && (v6.addresses ?? []).some((a) => a.endsWith('/64')));
  return has64 && !isIpv4Uplink(segment, links) && !isIpv6Uplink(segment);
}

// RFC 1918 and CGNAT: an uplink holding one is behind NAT, so inbound IPv4 may never reach the box.
const privateIPv4 = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
export const isPrivateIPv4 = (address: string) => privateIPv4.some((n) => ipv4Network(`${address.split('/')[0]}/${n.split('/')[1]}`) === n);

const presets = new Set(['ipify', 'icanhazip', 'dyndns', 'noip']);

function familyDraft(family: DdnsFamily | undefined, segment: string, publish: boolean): DdnsFamilyDraft {
  if (!family) return { publish, source: 'interface', segment, check: 'ipify', checkUrl: '', interfaceId: '', ula: false };
  const service = family.service ?? '';
  return {
    publish: family.publish,
    source: family.source ?? 'interface',
    segment: family.segment ?? segment,
    check: !service ? 'ipify' : presets.has(service) ? (service as DdnsCheck) : 'url',
    checkUrl: presets.has(service) ? '' : service,
    interfaceId: family.interfaceId ?? '',
    ula: family.ula ?? false,
  };
}

export function ddnsDraftOf(entry: DdnsEntry | undefined, segments: Segment[], links: Links): DdnsDraft {
  const v4 = segments.find((s) => isIpv4Uplink(s, links))?.id ?? '';
  const v6 = segments.find(isIpv6Uplink)?.id ?? '';
  const s = entry?.settings ?? {};
  const success = s.success?.regex !== undefined ? 'regex' : s.success?.contains !== undefined ? 'contains' : 'any';
  return {
    name: entry?.name ?? '',
    ...(entry?.description ? { description: entry.description } : {}),
    enabled: entry?.enabled ?? true,
    provider: entry?.provider ?? 'cloudflare',
    hostname: entry?.hostname ?? '',
    forceAfter: entry?.forceAfter ? String(entry.forceAfter) : '',
    ipv4: familyDraft(entry?.ipv4, v4, Boolean(v4)),
    ipv6: familyDraft(entry?.ipv6, v6, Boolean(v6)),
    ttl: s.ttl !== undefined ? String(s.ttl) : '',
    proxied: s.proxied ?? false,
    server: s.server ?? '',
    port: s.port !== undefined ? String(s.port) : '',
    zone: s.zone ?? '',
    keyName: s.keyName ?? '',
    algorithm: s.algorithm ?? 'hmac-sha256',
    method: s.method ?? 'GET',
    url: s.url ?? '',
    headers: Object.entries(s.headers ?? {}).map(([name, value]) => ({ key: newRowKey(), name, value })),
    body: s.body ?? '',
    auth: s.auth ?? 'none',
    username: s.username ?? '',
    requests: s.requests ?? 'perFamily',
    successMode: success,
    success: success === 'any' ? '' : (success === 'regex' ? s.success?.regex : s.success?.contains) ?? '',
    allowInsecureHttp: s.allowInsecureHttp ?? false,
    allowPrivateAddress: s.allowPrivateAddress ?? false,
    secrets: {},
  };
}

export const newDdnsHeader = (): DdnsHeaderDraft => ({ key: newRowKey(), name: '', value: '' });

// ddnsSecretNames are the secrets the draft's provider takes: Custom's are its authentication's and every
// {secret.<name>} the templates it sends name.
export function ddnsSecretNames(draft: DdnsDraft): string[] {
  if (draft.provider !== 'custom') return fixedSecrets[draft.provider];
  const names = new Set<string>();
  if (draft.auth === 'basic') names.add('password');
  if (draft.auth === 'bearer') names.add('token');
  const templates = [
    draft.url, ...(draft.method !== 'GET' ? [draft.body] : []), ...(draft.successMode !== 'any' ? [draft.success] : []),
    ...draft.headers.filter((h) => h.name.trim()).map((h) => h.value),
  ];
  for (const t of templates) for (const m of t.matchAll(/\{secret\.([A-Za-z][A-Za-z0-9]{0,31})\}/g)) names.add(m[1]);
  return [...names];
}

// A secret counts as stored only while it resolves: an unresolved one needs a new value.
// own reads a key the map itself holds: a placeholder such as {secret.constructor} must not find Object's prototype.
export const own = <T,>(m: Record<string, T>, key: string): T | undefined => (Object.hasOwn(m, key) ? m[key] : undefined);

const storedSecrets = (d: DdnsDraft, saved?: DdnsEntry): Record<string, SecretView> =>
  Object.fromEntries(Object.entries(saved?.provider === d.provider ? saved.secrets ?? {} : {}).filter(([, v]) => v.isSet));

// A family turned off keeps its source and the rest, so turning it back on restores them.
function familyPayload(f: DdnsFamilyDraft): DdnsFamily {
  // An off family keeps its source but not its segment: the engine checks a stored segment exists, and the editor
  // shows none to clear while the family is off.
  const out: DdnsFamily = { publish: f.publish, source: f.source, ...(f.publish && f.segment ? { segment: f.segment } : {}) };
  const service = f.check === 'url' ? f.checkUrl.trim() : f.check;
  if (f.source === 'check' && service) out.service = service;
  if (f.source === 'host' && f.interfaceId.trim()) out.interfaceId = f.interfaceId.trim();
  if (f.source === 'host' && f.ula) out.ula = true;
  return out;
}

function settingsPayload(d: DdnsDraft): DdnsSettings | undefined {
  const ttl = d.ttl.trim() ? { ttl: Number(d.ttl) } : {};
  switch (d.provider) {
    case 'duckdns':
      return undefined;
    case 'cloudflare':
      return { ...ttl, ...(d.proxied ? { proxied: true } : {}) };
    case 'hetzner': case 'digitalocean': case 'porkbun':
      return ttl;
    case 'rfc2136':
      return {
        server: d.server.trim(), ...(d.port.trim() ? { port: Number(d.port) } : {}), zone: d.zone.trim(), keyName: d.keyName.trim(),
        algorithm: d.algorithm, ...ttl,
      };
    case 'custom': {
      const headers = d.headers.filter((h) => h.name.trim());
      return {
        method: d.method,
        url: d.url.trim(),
        ...(headers.length > 0 ? { headers: Object.fromEntries(headers.map((h) => [h.name.trim(), h.value])) } : {}),
        ...(d.method !== 'GET' && d.body ? { body: d.body } : {}),
        auth: d.auth,
        ...(d.auth === 'basic' ? { username: d.username.trim() } : {}),
        requests: d.requests,
        ...(d.successMode !== 'any' ? { success: { [d.successMode]: d.success } } : {}),
        ...(d.allowInsecureHttp ? { allowInsecureHttp: true } : {}),
        ...(d.allowPrivateAddress ? { allowPrivateAddress: true } : {}),
      };
    }
  }
}

// ddnsPayload is the entry to write. A secret typed is set; one left blank keeps the stored one, as {}, only while the
// provider is the saved one, so a token never moves to another provider.
export function ddnsPayload(d: DdnsDraft, saved?: DdnsEntry): DdnsEntryWrite {
  const all: Record<string, SecretView> = saved?.provider === d.provider ? saved.secrets ?? {} : {};
  const stored = storedSecrets(d, saved);
  const secrets: NonNullable<DdnsEntryWrite['secrets']> = {};
  for (const name of ddnsSecretNames(d)) {
    // Trimmed: a pasted token's stray space would fail authentication with no sign of why.
    const typed = (own(d.secrets, name) ?? '').trim();
    const existing = own(all, name);
    if (typed) {
      secrets[name] = { secret: existing?.secret || newSecretName(`ddns_${name}`), set: typed, expectedVersion: existing?.version || '0' } satisfies SecretWrite;
    } else if (own(stored, name)) secrets[name] = {};
  }
  const settings = settingsPayload(d);
  return {
    name: d.name.trim(),
    ...(d.description ? { description: d.description } : {}),
    enabled: d.enabled,
    provider: d.provider,
    hostname: d.hostname.trim().toLowerCase(),
    ipv4: familyPayload(d.ipv4),
    ipv6: familyPayload(d.ipv6),
    ...(settings ? { settings } : {}),
    ...(Object.keys(secrets).length > 0 ? { secrets } : {}),
    ...(d.forceAfter.trim() ? { forceAfter: Number(d.forceAfter) } : {}),
  };
}

// Each provider's smallest TTL, as the schema takes it; Cloudflare also takes 1, its automatic TTL.
export const ddnsTtlMin: Partial<Record<DdnsProvider, number>> = { cloudflare: 30, hetzner: 60, digitalocean: 30, porkbun: 600, rfc2136: 1 };

const integer = (s: string, min: number, max: number) => /^\d+$/.test(s.trim()) && Number(s) >= min && Number(s) <= max;

// checkDdns catches what the browser can before the engine judges the rest.
export function checkDdns(d: DdnsDraft, saved?: DdnsEntry): Map<string, string> {
  const found = new Map<string, string>();
  if (!d.name.trim()) found.set('name', t('ddns.check.name'));
  if (!d.hostname.trim()) found.set('hostname', t('ddns.check.hostname'));
  if (!d.ipv4.publish && !d.ipv6.publish) found.set('ipv4/publish', t('ddns.check.publish'));
  for (const family of ['ipv4', 'ipv6'] as const) {
    const f = d[family];
    if (!f.publish) continue;
    if (!f.segment) found.set(`${family}/segment`, t('ddns.check.segment'));
    if (f.source === 'check' && f.check === 'url' && !f.checkUrl.trim()) found.set(`${family}/service`, t('ddns.check.service'));
    if (f.source === 'host' && !f.interfaceId.trim()) found.set(`${family}/interfaceId`, t('ddns.check.interfaceId'));
  }
  if (d.forceAfter.trim() && !integer(d.forceAfter, 1, 90)) found.set('forceAfter', t('ddns.check.forceAfter'));
  const ttlMin = ddnsTtlMin[d.provider];
  if (ttlMin !== undefined && d.ttl.trim() && !integer(d.ttl, ttlMin, 86400) && !(d.provider === 'cloudflare' && d.ttl.trim() === '1')) {
    found.set('settings/ttl', t('ddns.check.ttl', { min: ttlMin }));
  }
  if (d.provider === 'rfc2136') {
    if (!d.server.trim()) found.set('settings/server', t('ddns.check.server'));
    if (!d.zone.trim()) found.set('settings/zone', t('ddns.check.zone'));
    if (!d.keyName.trim()) found.set('settings/keyName', t('ddns.check.keyName'));
    if (d.port.trim() && !integer(d.port, 1, 65535)) found.set('settings/port', t('ddns.check.port'));
  }
  if (d.provider === 'custom') {
    if (!d.url.trim()) found.set('settings/url', t('ddns.check.url'));
    if (d.successMode !== 'any' && !d.success) found.set('settings/success', t('ddns.check.success'));
    const seen = new Set<string>();
    d.headers.forEach((h, i) => {
      const name = h.name.trim().toLowerCase();
      if (name && seen.has(name)) found.set(`headers/${i}`, t('ddns.check.headers'));
      seen.add(name);
    });
  }
  const stored = storedSecrets(d, saved);
  for (const name of ddnsSecretNames(d)) {
    if (!own(d.secrets, name)?.trim() && !own(stored, name)) found.set(`secrets/${name}`, t('ddns.check.secret'));
  }
  return found;
}

const fields = /^(name|description|enabled|provider|hostname|forceAfter|ipv[46]\/(?:publish|source|segment|service|interfaceId|ula)|settings\/(?:method|url|headers|body|auth|username|requests|success|allowPrivateAddress|allowInsecureHttp|server|port|zone|keyName|algorithm|ttl|proxied)|secrets\/[A-Za-z][A-Za-z0-9]*)(?:\/|$)/;

// ddnsErrors maps the engine's refusals onto the form's fields. An entry's own write answers paths below it
// (/ipv4/segment); its validation names the collection (/ddns/0/ipv4/segment), and another entry's refusal, at
// another index than index, is the form's.
export function ddnsErrors(error: unknown, index: number): Map<string, string> {
  return fieldErrors(error, (path) => {
    const at = /^\/ddns\/(\d+)(?=\/|$)/.exec(path);
    if (at && Number(at[1]) !== index) return '';
    const clean = path.slice(at?.[0].length ?? 0).replace(/^\//, '');
    if (clean === 'ipv4' || clean === 'ipv6') return `${clean}/publish`;
    return fields.exec(clean)?.[1] ?? '';
  });
}
