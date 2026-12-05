import { fieldErrors } from './api';
import { t } from './i18n';
import { newSecretName, randomHex } from './secrets';
import type { MetricsAuthMethod, MetricsService, MetricsServiceWrite, Segment, SecretWrite, VirtualAddress } from './types';
import { isSingleVirtualAddress } from './virtualIps';

// node_exporter's own port, on loopback: the listener may not take it.
export const nodeExporterPort = 9199;
export const defaultMetricsPort = 9100;

export interface MetricsDraft {
  enabled: boolean;
  nodeExporter: boolean;
  segments: string[];
  virtualAddresses: string[];
  port: string;
  certificate: string;
  method: MetricsAuthMethod;
  username: string;
  // A secret typed here replaces the stored one; left blank, the stored one is kept.
  password: string;
  token: string;
}

const methods: MetricsAuthMethod[] = ['basic', 'bearer', 'none'];

// metricsDraftOf is the form for a saved listener, or for a new one listening on the management segment.
export function metricsDraftOf(value: MetricsService | null | undefined, managementSegment = ''): MetricsDraft {
  if (!value) {
    return {
      enabled: true, nodeExporter: true, segments: managementSegment ? [managementSegment] : [], virtualAddresses: [],
      port: String(defaultMetricsPort), certificate: '', method: 'basic', username: '', password: '', token: '',
    };
  }
  const method = value.auth?.method;
  return {
    enabled: Boolean(value.enabled),
    nodeExporter: Boolean(value.nodeExporter),
    segments: [...(value.segments ?? [])],
    virtualAddresses: [...(value.virtualAddresses ?? [])],
    port: value.port ? String(value.port) : '',
    certificate: value.certificate ?? '',
    // An unknown method fails closed: Basic, which asks for a credential.
    method: method && methods.includes(method) ? method : 'basic',
    username: value.auth?.username ?? '',
    password: '',
    token: '',
  };
}

// storedSecret is the saved listener's secret for the method, which a blank field keeps: set, unresolved (named
// but its value lost, as after a restore), or absent.
export function storedSecret(saved: MetricsService | null | undefined, method: MetricsAuthMethod): 'set' | 'unresolved' | undefined {
  if (saved?.auth?.method !== method || method === 'none') return undefined;
  const ref = method === 'basic' ? saved.auth.password : saved.auth.token;
  if (!ref?.secret) return undefined;
  return ref.isSet && !ref.unresolved ? 'set' : 'unresolved';
}

function secretPayload(typed: string, saved: MetricsService | null | undefined, field: 'password' | 'token'): SecretWrite | Record<string, never> {
  if (!typed) return {};
  const existing = saved?.auth?.[field];
  return { secret: existing?.secret || newSecretName(`metrics_${field}`), set: typed, expectedVersion: existing?.version || '0' };
}

export function metricsPayload(draft: MetricsDraft, saved?: MetricsService | null): MetricsServiceWrite {
  const auth: MetricsServiceWrite['auth'] = { method: draft.method };
  if (draft.method === 'basic') {
    auth.username = draft.username.trim();
    auth.password = secretPayload(draft.password, saved, 'password');
  } else if (draft.method === 'bearer') {
    auth.token = secretPayload(draft.token.trim(), saved, 'token');
  }
  return {
    enabled: draft.enabled,
    nodeExporter: draft.nodeExporter,
    segments: draft.segments,
    ...(draft.virtualAddresses.length > 0 ? { virtualAddresses: draft.virtualAddresses } : {}),
    port: Number(draft.port),
    ...(draft.certificate ? { certificate: draft.certificate } : {}),
    auth,
  };
}

// checkMetrics catches what the browser can before the engine judges the rest.
export function checkMetrics(draft: MetricsDraft, saved?: MetricsService | null): Map<string, string> {
  const found = new Map<string, string>();
  if (draft.enabled && draft.segments.length + draft.virtualAddresses.length === 0) found.set('segments', t('metrics.check.listen'));
  const port = draft.port.trim();
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) found.set('port', t('metrics.check.port'));
  else if (draft.enabled && Number(port) === nodeExporterPort) found.set('port', t('metrics.check.portNodeExporter', { port: nodeExporterPort }));
  // A disabled listener may keep an unresolved secret; an enabled one needs it entered again.
  const stored = storedSecret(saved, draft.method);
  const kept = stored === 'set' || (stored === 'unresolved' && !draft.enabled);
  if (draft.method === 'basic') {
    if (!/^[!-9;-~]{1,64}$/.test(draft.username.trim())) found.set('username', t('metrics.check.username'));
    if (!draft.password && !kept) found.set('password', t('metrics.check.password'));
  }
  if (draft.method === 'bearer' && !draft.token.trim() && !kept) found.set('token', t('metrics.check.token'));
  return found;
}

// metricsErrors maps the engine's refusals onto the form's fields.
export function metricsErrors(error: unknown): Map<string, string> {
  return fieldErrors(error, (path) => {
    // A singleton's own write answers paths below it (/port); a batch and the validator name it (/metrics/port).
    const clean = path.replace(/^\/metrics(?=\/|$)/, '').replace(/^\//, '');
    const match = /^(enabled|nodeExporter|segments|virtualAddresses|port|certificate|auth)(?:\/(\w+))?/.exec(clean);
    if (!match) return '';
    if (match[1] === 'auth' && match[2] && ['username', 'password', 'token'].includes(match[2])) return match[2];
    return match[1] === 'auth' ? 'method' : match[1];
  });
}

// newMetricsToken is a random bearer token: 32 bytes as hex.
export function newMetricsToken(): string {
  return randomHex(32);
}

const host = (cidr: string) => {
  const address = cidr.split('/')[0];
  return address.includes(':') ? `[${address}]` : address;
};

// A link-local address (fe80::/10) answers only on its own link, so it makes no scrape URL.
const linkLocal = (cidr: string) => /^fe[89ab][0-9a-f]:/i.test(cidr);

// segmentHosts are a segment's fixed addresses the listener answers on (a static family's, and those set beside a
// delegated prefix), and whether it also takes addresses at run time (any mode but static and none: DHCP, PPP, SLAAC,
// DHCPv6, a delegated prefix).
export function segmentHosts(segment: Segment): { addresses: string[]; dynamic: boolean } {
  const addresses: string[] = [];
  let dynamic = false;
  for (const family of [segment.addressing?.ipv4, segment.addressing?.ipv6]) {
    if (family?.mode === 'static' || family?.mode === 'delegated') addresses.push(...(family.addresses ?? []).filter((a) => !linkLocal(a)));
    if (family?.mode && family.mode !== 'static' && family.mode !== 'none') dynamic = true;
  }
  return { addresses, dynamic };
}

// metricsHosts are the fixed addresses the listener answers on: each listen segment's static addresses and each
// single virtual address. Deleted segments and addresses answer nowhere.
export function metricsHosts(value: Pick<MetricsService, 'segments' | 'virtualAddresses'>, segments: Segment[], vips: VirtualAddress[]): string[] {
  const out: string[] = [];
  for (const id of value.segments ?? []) {
    const segment = segments.find((s) => s.id === id);
    if (segment) out.push(...segmentHosts(segment).addresses.map(host));
  }
  for (const id of value.virtualAddresses ?? []) {
    const vip = vips.find((v) => v.id === id);
    if (vip && isSingleVirtualAddress(vip)) out.push(host(vip.address));
  }
  return [...new Set(out)];
}

// runtimeSegments are the listen segments that also answer on addresses only known at run time.
export function runtimeSegments(value: Pick<MetricsService, 'segments'>, segments: Segment[]): Segment[] {
  return segments.filter((s) => (value.segments ?? []).includes(s.id) && segmentHosts(s).dynamic);
}

// metricsOrigins are the scheme, fixed host and port each scrape URL of an enabled saved listener starts with.
export function metricsOrigins(value: MetricsService | null | undefined, segments: Segment[], vips: VirtualAddress[]): string[] {
  if (!value?.enabled || !value.port) return [];
  const scheme = value.certificate ? 'https' : 'http';
  return metricsHosts(value, segments, vips).map((h) => `${scheme}://${h}:${value.port}`);
}

// urlParts are a URL's parts, each ending where a line may break: after the scheme's slashes and after each slash of
// the path. No lookbehind: Safari before 16.4 cannot parse one.
export function urlParts(url: string): string[] {
  return url.match(/[^/]*\/+|[^/]+$/g) ?? [''];
}

// metricsUrls are the node metrics URLs that answer for a saved listener.
export function metricsUrls(value: MetricsService | null | undefined, segments: Segment[], vips: VirtualAddress[]): string[] {
  return value?.nodeExporter ? metricsOrigins(value, segments, vips).map((o) => `${o}/metrics`) : [];
}

// addonMetricPath is the listener's path of an add-on's declared metric: its default one, named /, has no name.
export function addonMetricPath(slug: string, name: string): string {
  const base = `/addons/${encodeURIComponent(slug)}/metrics`;
  return name === '/' ? base : `${base}/${encodeURIComponent(name)}`;
}
