// SPDX-License-Identifier: AGPL-3.0-or-later
import { ApiError } from '../api';
import { engineText, localized, t, type EngineMessage } from '../i18n';
import { apiBasePath } from './routing';

export interface SensorReading {
  name: string;
  kind: string;
  value: number;
  unit: string;
  status: 'ok' | 'warn' | 'crit' | 'unknown';
}

export interface PoEBudget {
  total_watts: number;
  used_watts: number;
}

export interface Device {
  id: string;
  driver: string;
  target_id: string;
  /** With another version, the same id may be another device. */
  target_version?: string;
  name: string;
  hostname?: string;
  vendor?: string;
  model?: string;
  role: string;
  primary_mac?: string;
  macs: string[];
  mgmt_ip?: string;
  firmware: { current?: string; available?: string; hardware_rev?: string; serial?: string };
  uptime_sec: number;
  online: boolean;
  last_seen: string;
  capabilities: string[];
  system_stats: { cpu_pct?: number; mem_used_bytes?: number; mem_total_bytes?: number; load1?: number };
  sensors: SensorReading[];
  poe_budget?: PoEBudget | null;
  pending_changes?: boolean;
}

export interface SfpDom {
  present: boolean;
  vendor?: string;
  part_number?: string;
  serial?: string;
  wavelength_nm?: number;
  temp_c?: number;
  voltage_v?: number;
  bias_ma?: number;
  tx_power_dbm?: number;
  rx_power_dbm?: number;
  alert_state: 'ok' | 'warn' | 'crit' | 'unknown';
}

export interface Link {
  device_id: string;
  index: number;
  if_name: string;
  label?: string;
  mac?: string;
  admin_up: boolean;
  link_up: boolean;
  oper_state: string;
  speed_mbps: number;
  duplex?: string;
  autoneg?: boolean;
  mtu?: number;
  media: string;
  is_fiber: boolean;
  isolated?: boolean;
  lag_group_id?: string;
  stp_state?: string;
  stp_role?: string;
  eee?: boolean;
  flow_control?: { rx: boolean; tx: boolean; autoneg?: boolean };
  pvid?: number;
  tagged_vlans: number[];
  poe?: { supported: boolean; enabled: boolean; state?: string; watts?: number; class?: string };
  sfp?: SfpDom;
  counters?: {
    rx_bytes: number;
    tx_bytes: number;
    rx_packets?: number;
    tx_packets?: number;
    rx_errors: number;
    tx_errors: number;
    rx_dropped: number;
    tx_dropped: number;
    /** Only from devices that report them: a missing one is unknown, not 0. */
    rx_pause?: number;
    tx_pause?: number;
    tx_collisions?: number;
    late_collisions?: number;
    rx_fragments?: number;
    rx_jabbers?: number;
    symbol_errors?: number;
  };
  rates?: { rx_bps: number; tx_bps: number };
}

export interface LagGroup {
  device_id: string;
  id: string;
  name: string;
  mode: string;
  member_links: string[];
  link_up: boolean;
  speed_mbps: number;
}

export interface IPAddress {
  family: string;
  address: string;
  prefix_length: number;
  scope?: string;
  source?: string;
}

export interface Segment {
  device_id: string;
  id: string;
  name: string;
  kind: string;
  parent_link?: string;
  vlan_id?: number;
  zone_id?: string;
  mtu?: number;
  admin_up: boolean;
  oper_state: string;
  addresses: IPAddress[];
  ha_state?: { protocol: string; vhid: number; state: string; vip: string };
  is_management?: boolean;
}

export interface Zone {
  device_id: string;
  id: string;
  name: string;
  segment_ids: string[];
}

export interface GatewayStatus {
  device_id: string;
  name: string;
  segment_name?: string;
  family?: string;
  gateway_ip: string;
  monitor_ip?: string;
  online: boolean;
  rtt_ms?: number;
  loss_pct?: number;
  is_default?: boolean;
}

export interface Route {
  device_id: string;
  family: string;
  destination: string;
  gateway?: string;
  segment_name?: string;
  protocol: string;
  metric?: number;
}

export interface VpnTunnel {
  device_id: string;
  id: string;
  name: string;
  kind: string;
  peer?: string;
  endpoint?: string;
  up: boolean;
  last_handshake?: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface FirewallState {
  device_id: string;
  engine: string;
  states_used?: number;
  states_max?: number;
  policy_rule_count?: number;
  nat_rule_count?: number;
  pending_saved_changes?: boolean;
  saved_version?: string;
  services: { name: string; state: string; summary?: string }[];
}

export interface WirelessSsid {
  name: string;
  enabled: boolean;
  vlan_id?: number;
  security?: string;
  client_count: number;
}

export interface WirelessRadio {
  device_id: string;
  name: string;
  band: string;
  channel: number;
  width_mhz: number;
  tx_power_dbm: number;
  noise_floor_dbm?: number;
  utilization_pct?: number;
  ssids: WirelessSsid[];
}

export interface WirelessUplink {
  device_id: string;
  peer_device_id?: string;
  peer_mac: string;
  band?: string;
  signal_dbm: number;
  tx_rate_mbps?: number;
  rx_rate_mbps?: number;
}

export interface Client {
  mac: string;
  ips: string[];
  hostname?: string;
  vendor_oui?: string;
  online: boolean;
  connection_type: string;
  attached_device_id?: string;
  attached_link?: string;
  ssid?: string;
  vlan?: number;
  signal_dbm?: number;
  tx_rate_mbps?: number;
  rx_rate_mbps?: number;
  last_seen: string;
}

export interface DiagnosticResult {
  id: string;
  kind: string;
  device_id?: string;
  target: string;
  ok: boolean;
  started_at: string;
  duration_ms: number;
  summary: EngineMessage;
  structured?: Record<string, unknown>;
  raw_output?: string;
  error?: EngineMessage;
}

export interface DeviceDetail {
  device: Device;
  links: Link[];
  lag_groups: LagGroup[];
  segments: Segment[];
  zones: Zone[];
  gateways: GatewayStatus[];
  routes: Route[];
  vpns: VpnTunnel[];
  firewall?: FirewallState;
  radios: WirelessRadio[];
  wireless_uplinks: WirelessUplink[];
  clients: Client[];
}

/** A part of a device's reading, by the engine's name for it. */
export type Section = 'clients' | 'dhcp' | 'fdb' | 'firewalls' | 'gateways' | 'lag_groups' | 'lldp' | 'neighbors' | 'radios' | 'segments' | 'vpns' | 'zones';

export interface NetworkState {
  /**
   * Targets that were not read: still being read for the first time, or, with failed, not any more. device_ids are the
   * devices of the last reading. One with partial was read, except for its configuration. The last
   * reading of one with incomplete already lacked something.
   */
  unread?: { target_id: string; device_ids: string[]; failed: boolean; partial?: boolean; incomplete?: boolean; failing_since?: string }[];
  /** Targets that answer, but whose last two readings lack parts that one before had. */
  missing_parts?: { target_id: string; parts: Section[] }[];
  devices: Device[];
  links: Link[];
  lag_groups: LagGroup[];
  segments: Segment[];
  zones: Zone[];
  gateways: GatewayStatus[];
  routes: Route[];
  vpns: VpnTunnel[];
  firewalls: FirewallState[];
  radios: WirelessRadio[];
  wireless_uplinks: WirelessUplink[];
  clients: Client[];
}

export interface TopologyNode {
  id: string;
  kind: 'device' | 'client';
  role?: string;
  driver?: string;
  label: string;
  mac?: string;
  ip?: string;
  online: boolean;
}

export interface TopologyEdge {
  id: string;
  from_id: string;
  from_link?: string;
  to_id: string;
  to_link?: string;
  kind: string;
  evidence: string;
  confidence: number;
  // The only device that reports this link, when the other one reports neighbors but not this device.
  reported_by?: string;
  speed_mbps?: number;
  member_links: string[];
}

export interface TopologyGraph {
  generated_at: string;
  root_ids: string[];
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export type VLANMode = 'tagged' | 'untagged' | 'none' | 'unknown';
export type HopState = 'carried' | 'dead_end' | 'mismatch' | 'leak' | 'unverified';
export type FindingKind = 'leak' | 'dead_end' | 'tag_mismatch';

export interface VLANFlowHop {
  edge_id: string;
  from_id: string;
  from_link?: string;
  to_id: string;
  to_link?: string;
  kind: string;
  from_mode: VLANMode;
  to_mode: VLANMode;
  state: HopState;
  from_pvid?: number;
  from_tagged: number[];
  to_pvid?: number;
  to_tagged: number[];
}

export interface VLANFlowGateway {
  device_id: string;
  segment_id: string;
  segment_name: string;
  parent_link?: string;
  zone_id?: string;
  zone_name?: string;
  addresses: IPAddress[];
  is_management?: boolean;
}

export interface VLANFlowAccessPort {
  device_id: string;
  link: string;
  label?: string;
  oper_state: string;
  reachable: boolean;
}

export interface VLANFlowSSID {
  device_id: string;
  radio: string;
  name: string;
  client_count: number;
  reachable: boolean;
}

export interface VLANFlowVLAN {
  id: number;
  name?: string;
  gateways: VLANFlowGateway[];
  devices: string[];
  reached: string[];
  hops: VLANFlowHop[];
  access_ports: VLANFlowAccessPort[];
  ssids: VLANFlowSSID[];
  clients: number;
}

export interface VLANFlowFinding extends EngineMessage {
  kind: FindingKind;
  severity: 'crit' | 'warn';
  vlans: number[];
  edge_id: string;
  device_id: string;
  link: string;
  peer_id: string;
  peer_link: string;
  stranded: string[];
}

export interface VLANFlow {
  generated_at: string;
  vlans: VLANFlowVLAN[];
  findings: VLANFlowFinding[];
}

export interface TargetConfig {
  id: string;
  name: string;
  driver: string;
  endpoint: string;
  enabled: boolean;
  /** In nanoseconds, as Go encodes a duration. */
  poll_interval: number;
  settings?: Record<string, unknown>;
  /** How its last poll went; absent until it was polled. */
  status?: { last_attempt?: string; last_error?: EngineMessage };
  /** Which save of the device this is: a change names the one it was made from. This firewall itself has none. */
  version?: string;
}

/** A target to save. Without `secrets`, the engine keeps those it has. */
export interface TargetWrite extends Omit<TargetConfig, 'poll_interval' | 'status' | 'version'> {
  /** The version edited, or "0" for a new target. */
  expected_version: string;
  poll_interval: string;
  settings: Record<string, unknown>;
  secrets?: Record<string, string>;
}

export interface NetplaneEvent {
  id: string;
  type: string;
  severity: 'info' | 'warn' | 'crit';
  timestamp: string;
  device_id?: string;
  link_name?: string;
  summary: EngineMessage;
}

export interface NetplaneApiConfig {
  /** API prefix relative to the app root, e.g. `"api/v1/fleet"` in Andaru or `"api/v1"` standalone. */
  apiPrefix?: string;
  /** CSRF token sent as `X-Andaru-CSRF`, so that only this page's session answers. */
  csrfToken?: string;
  /** Called on HTTP 401, so the app can ask to sign in again. */
  onUnauthorized?: () => void;
  /** Hears whether each request got a response, for the shell's connection state. */
  onConnection?: (connected: boolean) => void;
  /**
   * Consumes pending user input for read requests. When provided and returning `false` (or when
   * a read is explicitly marked `background`), `X-Andaru-Background: 1` is sent so unattended
   * polling does not reset Andaru's session idle timeout.
   */
  consumeActivity?: () => boolean;
}

let apiConfig: NetplaneApiConfig | null = null;

/**
 * Configures how Netplane API requests are routed and authenticated. Pass `null` to restore
 * standalone defaults (`api/v1`).
 */
export function configureNetplaneApi(config: NetplaneApiConfig | null): void {
  apiConfig = config;
}

function buildApiUrl(path: string, cfg: NetplaneApiConfig | null): string {
  const prefix = (cfg?.apiPrefix ?? 'api/v1').replace(/^\/+|\/+$/g, '');
  return `${apiBasePath()}${prefix}${path}`;
}

export function apiUrl(path: string): string {
  return buildApiUrl(path, apiConfig);
}

function formatErrorMessage(status: number, text: string): string {
  const trimmed = text.trim();
  if (trimmed) {
    try {
      const parsed = JSON.parse(trimmed) as { error?: { message?: unknown; key?: string; params?: EngineMessage['params'] }; message?: unknown };
      if (typeof parsed.error?.message === 'string' && parsed.error.message) {
        return engineText({ message: parsed.error.message, key: parsed.error.key, params: parsed.error.params });
      }
      if (typeof parsed.message === 'string' && parsed.message) {
        return parsed.message;
      }
    } catch {
      // Non-JSON body; fall through to raw text.
    }
    return `HTTP ${status}: ${trimmed}`;
  }
  return `HTTP ${status}`;
}

function errorCode(status: number, text: string): string {
  try {
    const code = (JSON.parse(text) as { error?: { code?: unknown } }).error?.code;
    if (typeof code === 'string') return code;
  } catch {
    // Non-JSON body, of a proxy.
  }
  return `HTTP_${status}`;
}

const requestTimeoutMs = 30_000;

// AbortSignal.timeout is missing from older browsers (Safari before 16): there, requests go without a deadline.
function deadline(): AbortSignal | undefined {
  return typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(requestTimeoutMs) : undefined;
}

// The standalone server's API token is kept in a SameSite=Strict cookie, which fetch and EventSource both send;
// EventSource cannot set an Authorization header. It is scoped to the app's base path, so other apps on the origin
// (e.g. other HA ingress add-ons) never get it.
function setTokenCookie(value: string, maxAge?: number, path = apiBasePath()): void {
  const secure = window.location.protocol === 'https:' ? '; Secure' : '';
  const age = maxAge === undefined ? '' : `; Max-Age=${maxAge}`;
  document.cookie = `netplane_token=${encodeURIComponent(value)}; path=${path}; SameSite=Strict${age}${secure}`;
}

function storedToken(): string | undefined {
  return document.cookie.split(';').map((cookie) => cookie.trim()).find((cookie) => cookie.startsWith('netplane_token='));
}

/** Whether this browser holds a token for the standalone server. */
export function hasToken(): boolean {
  return storedToken() !== undefined;
}

// Bumped on each sign-in. A 401 to a request sent before it, or with another token than the one now stored (another
// tab signed in), is stale: it must not sign the new token out.
let signInGen = 0;

// The cookie is expired at the app's base path and every path above it: an older build, or the app moved, may have
// left one there, which the browser sends here too.
export function signOut(): void {
  const parts = apiBasePath().split('/').filter(Boolean);
  for (let i = parts.length; i >= 0; i--) setTokenCookie('', 0, `/${parts.slice(0, i).join('/')}${i > 0 ? '/' : ''}`);
}

// A small read that needs the token when the server has one, which /health does not.
const accessCheckPath = '/targets';

/**
 * Whether the standalone server answers this browser, with its token if it holds one. A server without a token
 * answers everyone. Throws when the server cannot be reached.
 */
export async function hasAccess(): Promise<boolean> {
  const resp = await fetch(buildApiUrl(accessCheckPath, null), { credentials: 'same-origin', cache: 'no-store', signal: deadline() });
  return resp.status !== 401;
}

/**
 * Whether the server answers without any cookie: then it needs no token. Only a plain success counts; an error, a
 * redirect (a proxy's login page) or no answer keeps the stored token, which a wrong guess would cost.
 */
export async function answersWithoutToken(): Promise<boolean> {
  try {
    const resp = await fetch(buildApiUrl(accessCheckPath, null), { credentials: 'omit', cache: 'no-store', signal: deadline() });
    return resp.ok && !resp.redirected;
  } catch {
    return false;
  }
}

/** Stores the token and checks the server accepts it; a token it refuses, or could not check, is not kept. */
export async function signIn(token: string): Promise<void> {
  const trimmed = token.trim();
  if (trimmed === '') throw new ApiError(400, 'VALIDATION_FAILED', t('netplane.api.tokenEmpty'));
  signInGen++;
  setTokenCookie(trimmed);
  // Only a plain success accepts the token: a 401 refuses it, and an error or a redirect (a proxy's login page) says
  // nothing about it, so it is not kept either.
  let resp: Response;
  try {
    resp = await fetch(buildApiUrl(accessCheckPath, null), { credentials: 'same-origin', cache: 'no-store', signal: deadline() });
  } catch {
    signOut();
    throw new ApiError(0, 'DISCONNECTED', t('netplane.api.unreachable'));
  }
  if (resp.status === 401) {
    signOut();
    throw new ApiError(401, 'UNAUTHORIZED', t('netplane.api.tokenRefused'));
  }
  if (!resp.ok || resp.redirected) {
    signOut();
    throw new ApiError(resp.status, 'UNAVAILABLE', t(resp.redirected ? 'netplane.api.tokenUncheckedRedirected' : 'netplane.api.tokenUnchecked', { status: resp.status }));
  }
}

interface FetchOptions {
  background?: boolean;
}

async function fetchJSON<T>(
  path: string,
  init?: RequestInit,
  opts?: FetchOptions,
): Promise<T> {
  // The configuration when the request is sent answers it, whatever is configured by the time it returns.
  const cfg = apiConfig;
  const sentGen = signInGen;
  const sentToken = storedToken();
  const method = (init?.method ?? 'GET').toUpperCase();
  const isRead = method === 'GET' || method === 'HEAD';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (cfg?.csrfToken) {
    headers['X-Andaru-CSRF'] = cfg.csrfToken;
  }
  if (isRead && cfg?.consumeActivity) {
    const hasActivity = opts?.background ? false : cfg.consumeActivity();
    if (!hasActivity) {
      headers['X-Andaru-Background'] = '1';
    }
  }
  const signal = init?.signal ?? (isRead ? deadline() : undefined);
  let resp: Response;
  try {
    resp = await fetch(buildApiUrl(path, cfg), {
      credentials: 'same-origin',
      cache: 'no-store',
      signal,
      ...init,
      headers: {
        ...headers,
        ...(init?.headers ?? {}),
      },
    });
  } catch (err) {
    // A request its caller cancelled says nothing about the connection.
    if (!init?.signal?.aborted) cfg?.onConnection?.(false);
    throw err;
  }
  cfg?.onConnection?.(true);
  const text = resp.ok || resp.status === 401 ? '' : await resp.text();
  // In Andaru a 403 with this code says that the browser holds another session than this page: its own is over.
  if ((resp.status === 401 || (resp.status === 403 && text.includes('"CSRF_FAILED"'))) && cfg?.onUnauthorized) {
    if (sentGen === signInGen && sentToken === storedToken()) cfg.onUnauthorized();
    throw new ApiError(401, 'UNAUTHORIZED', t('netplane.api.authRequired'));
  }
  if (!resp.ok) {
    throw new ApiError(resp.status, errorCode(resp.status, text), formatErrorMessage(resp.status, text));
  }
  return resp.json() as Promise<T>;
}

// changeTarget bounds a write that a dialog waits for. Without an answer in time, it may still have been saved.
async function changeTarget<T>(path: string, init: RequestInit): Promise<T> {
  const signal = deadline();
  try {
    return await fetchJSON<T>(path, { ...init, signal });
  } catch (err) {
    // Anything but an answer that refuses it: no answer, or one that broke off.
    if (err instanceof ApiError) throw err;
    throw new ApiError(0, 'DISCONNECTED', t('api.actionLost.text'));
  }
}

export const api = {
  getState: (opts?: FetchOptions) => fetchJSON<NetworkState>('/state', undefined, opts),
  getDevice: (id: string, opts?: FetchOptions) => fetchJSON<DeviceDetail>(`/devices/${encodeURIComponent(id)}`, undefined, opts),
  getTopology: (opts?: FetchOptions) => fetchJSON<TopologyGraph>('/topology', undefined, opts),
  getVLANFlow: async (opts?: FetchOptions) => {
    const flow = await fetchJSON<VLANFlow>('/vlans/flow', undefined, opts);
    return { ...flow, findings: flow.findings.map(localized) };
  },
  listTargets: (opts?: FetchOptions) => fetchJSON<{ items: TargetConfig[] }>('/targets', undefined, opts).then((r) => r.items),
  saveTarget: (target: TargetWrite) => changeTarget<TargetConfig>('/targets', { method: 'POST', body: JSON.stringify(target) }),
  deleteTarget: ({ id, version }: TargetConfig) => changeTarget<unknown>(`/targets/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }),
  pollTarget: (id: string) => fetchJSON<unknown>(`/targets/${encodeURIComponent(id)}/poll`, { method: 'POST' }),
  runDiagnostic: (req: { kind: string; device_id?: string; target_version?: string; target: string; params?: Record<string, string> }) =>
    fetchJSON<DiagnosticResult>('/diagnostics', { method: 'POST', body: JSON.stringify(req) }),
};

export function formatSpeed(mbps?: number): string {
  if (!mbps) return '—';
  if (mbps >= 1000) {
    const g = mbps / 1000;
    return `${Number.isInteger(g) ? g : g.toFixed(1)}G`;
  }
  return `${mbps}M`;
}

export function formatBps(bps?: number): string {
  if (!bps || bps <= 0) return '0 bps';
  if (bps >= 1e9) return `${(bps / 1e9).toFixed(2)} Gbps`;
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(1)} Mbps`;
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(0)} kbps`;
  return `${Math.round(bps)} bps`;
}

export function formatUptime(sec?: number): string {
  if (!sec) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : `${h}h ${m}m`;
}

export function formatBytes(b?: number): string {
  if (!b || b <= 0) return '0 B';
  if (b >= 1e12) return `${(b / 1e12).toFixed(2)} TB`;
  if (b >= 1e9) return `${(b / 1e9).toFixed(1)} GB`;
  if (b >= 1e6) return `${(b / 1e6).toFixed(1)} MB`;
  if (b >= 1e3) return `${(b / 1e3).toFixed(0)} KB`;
  return `${b} B`;
}
