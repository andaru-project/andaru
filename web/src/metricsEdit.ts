import { fieldErrors } from './api';
import { t } from './i18n';
import { newSecretName } from './secrets';
import type { MetricsAuthMethod, MetricsService, MetricsServiceWrite, Segment, SecretWrite, VirtualAddress } from './types';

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

export function metricsDraftOf(value: MetricsService | null | undefined): MetricsDraft {
  if (!value) {
    return {
      enabled: true, nodeExporter: true, segments: [], virtualAddresses: [], port: String(defaultMetricsPort), certificate: '',
      method: 'bearer', username: '', password: '', token: '',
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
    method: method && methods.includes(method) ? method : 'none',
    username: value.auth?.username ?? '',
    password: '',
    token: '',
  };
}

// storedSecret says whether the saved listener holds the method's secret, which a blank field keeps.
export function storedSecret(saved: MetricsService | null | undefined, method: MetricsAuthMethod): boolean {
  if (saved?.auth?.method !== method) return false;
  if (method === 'basic') return Boolean(saved.auth.password?.isSet);
  if (method === 'bearer') return Boolean(saved.auth.token?.isSet);
  return false;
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
  else if (Number(port) === nodeExporterPort) found.set('port', t('metrics.check.portNodeExporter', { port: nodeExporterPort }));
  const stored = storedSecret(saved, draft.method);
  if (draft.method === 'basic') {
    if (!/^[!-9;-~]{1,64}$/.test(draft.username.trim())) found.set('username', t('metrics.check.username'));
    if (!draft.password && !stored) found.set('password', t('metrics.check.password'));
  }
  if (draft.method === 'bearer' && !draft.token.trim() && !stored) found.set('token', t('metrics.check.token'));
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
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const host = (cidr: string) => {
  const address = cidr.split('/')[0];
  return address.includes(':') ? `[${address}]` : address;
};

// metricsHosts are the fixed addresses the listener answers on: each listen segment's static addresses and each
// virtual address. A segment on DHCP or SLAAC answers too, on an address only known at run time.
export function metricsHosts(value: Pick<MetricsService, 'segments' | 'virtualAddresses'>, segments: Segment[], vips: VirtualAddress[]): string[] {
  const out: string[] = [];
  for (const id of value.segments ?? []) {
    const segment = segments.find((s) => s.id === id);
    const { ipv4, ipv6 } = segment?.addressing ?? {};
    if (ipv4?.mode === 'static') out.push(...(ipv4.addresses ?? []).map(host));
    if (ipv6?.mode === 'static') out.push(...(ipv6.addresses ?? []).map(host));
  }
  for (const id of value.virtualAddresses ?? []) {
    const vip = vips.find((v) => v.id === id);
    if (vip?.address) out.push(host(vip.address));
  }
  return [...new Set(out)];
}

// metricsUrls are the scrape URLs that answer for a saved listener: only node metrics' /metrics for now.
export function metricsUrls(value: MetricsService | null | undefined, segments: Segment[], vips: VirtualAddress[]): string[] {
  if (!value?.enabled || !value.nodeExporter || !value.port) return [];
  const scheme = value.certificate ? 'https' : 'http';
  return metricsHosts(value, segments, vips).map((h) => `${scheme}://${h}:${value.port}/metrics`);
}
