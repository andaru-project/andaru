import type { PfbFeed, PfbIPList, PfbIPSettings, PfbPolicy, PfbUserGroup } from './pfblockerng';
import type { AddonCatalogs, EngineMessage, EngineParam } from './i18n';
// ExternalIdentity is who a provider account is at its OpenID Connect provider. An account without one is local.
export interface ExternalIdentity {
  issuer: string;
  subject: string;
}

export interface Session {
  account: { id: string; login: string; displayName: string; external?: ExternalIdentity };
  capabilities: string[];
  csrfToken: string;
  expiresAt: string;
  idleTimeoutSeconds: number;
}

export interface WebSessionItem {
  id: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  current: boolean;
}

export interface WebSessionPage {
  items: WebSessionItem[];
}

export interface AuditExportDownload {
  blob: Blob;
  filename: string;
}

export interface User {
  id: string;
  login: string;
  displayName: string;
  kind: 'human' | 'service';
  enabled: boolean;
  roleIds: string[];
  revision: number;
  createdAt: number;
  updatedAt: number;
  external?: ExternalIdentity;
}

export interface Role {
  id: string;
  name: string;
  description?: string;
  capabilities: string[];
  builtIn?: 'administrator' | 'read-only';
}

export interface Token {
  selector: string;
  accountId: string;
  name: string;
  scope: string[];
  createdAt: string;
  expiresAt?: string;
  noExpiry: boolean;
  revokedAt?: string;
  lastUsedAt?: string;
  revokeOnPasswordChange: boolean;
  revision: number;
}

export interface TokenIssueResponse {
  operationId: string;
  result: string;
  target: string;
  metadata: Record<string, string>;
  selector: string;
  secret?: string;
  secretUnavailable: boolean;
  token?: Token;
}

export interface AuditEvent {
  id: number;
  at: string;
  actor: { kind: string; id: string; name?: string };
  source: string;
  action: string;
  target: string;
  result: string;
  operationId?: string;
  category: string;
  count: number;
  // When a repeated event last occurred; at is its first occurrence.
  latestAt?: string;
  metadata: Record<string, string>;
}

export interface Page<T> {
  items: T[];
  nextCursor?: string;
}

export interface SystemSettings {
  history: { keepSavedVersions: number };
}

export interface SavedObject<T> {
  value: T;
  version: string;
}

export interface Apply {
  id: string;
  savedVersion: string;
  /** The settings sync standby's standby configuration, derived from savedVersion, which it does not realize. */
  standby?: boolean;
  state: 'activating' | 'awaiting_confirmation' | 'confirmed' | 'rolled_back' | 'failed';
  previous: string | null;
  /** The firewall's time of day when the confirmation window ends, to show: never compare it with the browser's clock. */
  deadline?: string;
  /** The seconds left to confirm when the engine answered, while awaiting confirmation. */
  remainingSeconds?: number;
  /** Why the apply failed or was rolled back. */
  reason?: EngineMessage;
  createdAt: string;
  confirmTimeoutSeconds: number;
  files: Array<{ path: string; mode: string }>;
}

export interface Applies {
  pointers: { confirmed: string | null; lastKnownGood: string | null; pending: string | null; live: string | null };
  unapplied: boolean;
  items: Apply[];
}

export interface ErrorDetail {
  path?: string;
  message: string;
  key?: string;
  params?: Record<string, EngineParam>;
}

export interface VersionInfo {
  id: string;
  parentId?: string;
  createdAt: string;
  actor: string;
  changedObjectCount: number;
  // The Andaru version that saved it; absent when the Andaru that saved it did not record it.
  writtenBy?: string;
}

export interface History {
  state: 'saved';
  items: VersionInfo[];
  nextBefore?: string;
}

export interface VersionDetail extends VersionInfo {
  state: 'saved';
  // The whole declaration view; the UI only displays it.
  value: Record<string, unknown>;
  changes: Array<{ collection: string; id: string; created?: boolean; deleted?: boolean }>;
}

export interface Finding {
  severity: 'error' | 'warning';
  code: string;
  path: string;
  message: string;
  key?: string;
  params?: Record<string, EngineParam>;
}

export interface Preview {
  state: 'preview';
  savedVersion: string;
  realizable: boolean;
  resolved: Array<{ link: string; interface: string }>;
  findings: Finding[];
}

export interface LinkStatus {
  ifIndex: number;
  name: string;
  linkType: string;
  mtu: number;
  operState: string;
  flags: string[];
  linkAddress?: string;
  // The kernel link kind, absent for a physical device; and the hardware address saved Ethernet links name.
  kind?: string;
  permanentAddress?: string;
  addresses: Array<{ family: 'ipv4' | 'ipv6'; address: string; prefixLength: number; scope: string }>;
}

// What the web UI keeps for the account. The engine stores it and reads none of it; keys this version does not
// know belong to another version and are kept as they are.
// columns holds the arrangements made by hand, by column count; order is the last one read across, for any other.
export interface DashboardLayout { order?: string[]; hidden?: string[]; columns?: Record<string, string[][]> }
export interface Preferences { dashboard?: DashboardLayout; language?: string; gettingStartedDismissed?: boolean; [key: string]: unknown }

// How hard the box is working, as GET /api/v1/status/usage serves it. The processor counters are cumulative.
export interface Usage {
  time: string;
  cpu: { total: number; idle: number };
  load: number[] | null;
  memory: { totalBytes: number; availableBytes: number; swapTotalBytes: number; swapFreeBytes: number };
  fileSystems: Array<{ mountPoint: string; type: string; totalBytes: number; availableBytes: number }>;
  connections: { count: number; limit: number } | null;
  temperatures: Array<{ sensor: string; celsius: number }>;
}

// One reading of an interface's cumulative counters, and the hour of them GET /api/v1/status/traffic serves.
export interface TrafficSample { at: string; rxBytes: number; txBytes: number; rxPackets: number; txPackets: number; rxErrors: number; txErrors: number; rxDropped: number; txDropped: number }
// complete says the answer is the whole history, to replace what is held, and not readings to add to it.
export interface Traffic { intervalSeconds: number; complete: boolean; interfaces: Array<{ name: string; samples: TrafficSample[] }> }

export type SafeModeReason = 'boot' | 'kernelArg' | 'settingsHold';

export interface SafeModeStatus {
  active: boolean;
  reasons: SafeModeReason[];
}

// Management recovery: every card of the management path is missing; listen is where the web interface answers.
export interface RecoveryStatus {
  active: boolean;
  listen?: string;
}

// What the box is, as GET /api/v1/status/system serves it.
export interface SystemInfo {
  version: string;
  safeMode?: SafeModeStatus;
  // The SHA-256 fingerprint of the certificate the web UI serves, as colon-joined hex pairs.
  webCertificateSha256?: string;
  recovery?: RecoveryStatus;
  hostname: string;
  kernel: string;
  architecture: string;
  time: string;
  bootedAt: string | null;
  memoryBytes: number;
  guest: string;
  iommu: boolean;
  cpu: {
    model: string;
    cores: number;
    threads: number;
    microcode: string;
    level: string;
    features: { cryptography: string[]; security: string[]; virtualization: string[] };
    vulnerabilities: Array<{ name: string; status: string; state: 'not_affected' | 'mitigated' | 'vulnerable' | 'unknown' }>;
  };
  hardware: { vendor: string; product: string; serial: string; boardVendor: string; board: string; biosVendor: string; biosVersion: string; biosDate: string };
}

interface PrefixPlace { interface: string; subnetId: string; prefix: string | null }

export interface PrefixView {
  wans: Array<{ interface: string; current: { prefix: string } | null; segments: PrefixPlace[]; pools: PrefixPlace[]; notFitting: string[] }>;
}

// The badge colour of a link's operational state; any other state is grey.
export const stateColor: Record<string, string> = { UP: 'green', DOWN: 'red', LOWERLAYERDOWN: 'red' };

// stateLabel is a link's operational state in words: the kernel's own, but for the one it runs together.
export const stateLabel = (operState: string) => operState === 'LOWERLAYERDOWN' ? 'lower layer down' : operState.toLowerCase();

export type VirtualLinkKind = 'vlan' | 'bridge' | 'bond' | 'pppoe';
export type BondMode = 'balance-rr' | 'active-backup' | 'balance-xor' | 'broadcast' | '802.3ad' | 'balance-tlb' | 'balance-alb';
export type LacpRate = 'slow' | 'fast';
export type TransmitHashPolicy = 'layer2' | 'layer2+3' | 'layer3+4' | 'encap2+3' | 'encap3+4';
export type LldpReceiveMode = 'off' | 'receive' | 'routers-only';
export type LldpEmitMode = 'off' | 'nearest-bridge' | 'non-tpmr-bridge' | 'customer-bridge';
export type OffloadKey =
  | 'receiveChecksum' | 'transmitChecksum' | 'tcpSegmentation' | 'tcp6Segmentation' | 'genericSegmentation' | 'genericReceive'
  | 'genericReceiveHardware' | 'largeReceive' | 'vlanReceiveAcceleration' | 'vlanTransmitAcceleration' | 'vlanReceiveFilter' | 'ntupleFilter';

// An offload as a device runs it now; fixed: the device cannot change it; default: what Default runs on this card.
export interface OffloadState {
  active: boolean;
  fixed: boolean;
  default?: boolean;
}

export interface DeviceOffloads {
  interface: string;
  permanentAddress: string;
  offloads: Partial<Record<OffloadKey, OffloadState>>;
}
export type RaMode = 'disabled' | 'router' | 'unmanaged' | 'managed' | 'assisted' | 'stateless';
export type RaPriority = 'low' | 'medium' | 'high';

export interface RaConfig {
  mode?: string;
  priority?: string;
  routerLifetime?: number;
  validLifetime?: number;
  preferredLifetime?: number;
  dns?: { servers: string[]; searchDomains?: string[] };
  pref64?: string;
  enabled?: boolean;
  managed?: boolean;
  otherInfo?: boolean;
}

export interface SecretView {
  secret: string;
  isSet: boolean;
  updatedAt?: string;
  version: string;
  unresolved?: boolean;
}

// Connection is one entry of the kernel's connection tracking table, as its first packet went: from source to
// destination. Bytes are null while the kernel's accounting is off.
export interface Connection {
  family: 'ipv4' | 'ipv6';
  protocol: string;
  state: string;
  source: string;
  sourcePort?: number;
  destination: string;
  destinationPort?: number;
  sentBytes: number | null;
  receivedBytes: number | null;
}

export interface ConnectionList {
  matched: number;
  items: Connection[];
}

export interface LldpNeighbor {
  ifIndex: number;
  interface: string;
  chassisId: string;
  portId: string;
  portDescription?: string;
  systemName?: string;
  systemDescription?: string;
  capabilities: string[];
}

export interface SavedLink {
  id: string;
  name: string;
  kind: 'ethernet' | 'vlan' | 'bridge' | 'bond' | 'pppoe';
  mtu: number;
  enabled: boolean;
  permanentMac?: string;
  parent?: string;
  vlanId?: number;
  username?: string;
  password?: SecretView;
  members?: string[];
  mode?: BondMode;
  stp?: boolean;
  stpPriority?: number;
  forwardDelay?: number;
  helloTime?: number;
  maxAge?: number;
  multicastSnooping?: boolean;
  lacpRate?: LacpRate;
  miiMonitorMs?: number;
  transmitHashPolicy?: TransmitHashPolicy;
  lldp?: LldpReceiveMode;
  emitLldp?: LldpEmitMode;
  offloads?: Partial<Record<OffloadKey, boolean>>;
}

export interface Segment {
  id: string;
  name: string;
  link: string;
  zone: string;
  addressing: {
    ipv4: { mode: string; addresses?: string[]; gateway?: string };
    ipv6: {
      mode: string;
      addresses?: string[];
      gateway?: string;
      from?: string;
      subnetId?: string;
      requestPrefixLength?: number;
      ra?: RaConfig;
    };
    dns?: { servers?: string[]; searchDomains?: string[] };
  };
}

export type DnsMode = 'recursive' | 'forward';
export type DnsUpstreamProtocol = 'do53' | 'dot' | 'doh' | 'doq' | 'odoh';

export interface DnsUpstream {
  address?: string;
  protocol: DnsUpstreamProtocol;
  tlsName?: string;
  relay?: string;
}

export interface DnsService {
  mode: DnsMode;
  upstreams?: DnsUpstream[];
  segments: string[];
  localDomain?: string;
  searchDomains?: string[];
  registerLeases?: boolean;
  virtualAddresses?: string[];
  encrypted?: DnsEncrypted;
  resolverVip?: DnsResolverVip;
}

export type ResolverVipMode = 'auto' | 'vip';

export interface DnsResolverVipFamily {
  mode: ResolverVipMode;
  address?: string;
  virtualAddressId?: string;
}

export interface DnsResolverVip {
  ipv4?: DnsResolverVipFamily;
  ipv6?: DnsResolverVipFamily;
  vipOnly?: boolean;
}

// How clients may ask the DNS service beside plain DNS.
export interface DnsEncrypted {
  dot: boolean;
  doh: boolean;
  doq: boolean;
  dohPort?: number;
  name?: string;
  certificate?: string;
  dnr?: boolean;
  dnrDohPort?: number;
}

export interface UpnpRule {
  action: 'allow' | 'deny';
  address: string;
  ports: string;
  description?: string;
}

export type LogSource = 'firewall' | 'dhcp' | 'dns' | 'andaru';

export interface LogEntry {
  time: string;
  // syslog priority: 0 emergency to 7 debug.
  priority: number;
  identifier: string;
  message: string;
  firewall?: FirewallLogEntry;
  dns?: DNSLogEntry;
}

// What an entry of the DNS log says of a query that pfB-DNS answered or blocked, as far as it is known.
export interface DNSLogEntry {
  // answer, fail (no server answered), block, alert (a lookalike name that is only reported) or allow (a name that a group
  // would block).
  action: string;
  name?: string;
  type?: string;
  client?: string;
  answer?: string;
  // The group's name then, or Core's word for a setting that blocked the name.
  group?: string;
  feed?: string;
  entry?: string;
  // The rule that allowed the name.
  allowedBy?: string;
  // The policy that decided, and the name it has now.
  policy?: string;
  policyName?: string;
}

// What an entry of the firewall log says in fields, as far as the packet could be read.
export interface FirewallLogEntry {
  action?: string;
  // The ID of what decided: a rule (rul_…), a port forward (pfw_…), a pfBlockerNG group (ipl_…) or a default policy
  // (policy:input, policy:forward).
  rule?: string;
  // The name it has now.
  ruleName?: string;
  // Of a group's packet only: its set's name, the feed and its entry that held the address then, the name of the address on
  // the other side, and the one interface that is known.
  list?: string;
  feed?: string;
  entry?: string;
  client?: string;
  interface?: string;
  direction?: string;
  interfaceIn?: string;
  interfaceOut?: string;
  source?: string;
  destination?: string;
  protocol?: string;
  sourcePort?: number;
  destinationPort?: number;
  lost?: number;
}

export interface LogSettings {
  retentionDays?: number;
  firewall?: FirewallLogSettings;
  dns?: { enabled: boolean };
  forwarding?: LogForwarding;
}

// The firewall log's own journal, and whether it holds what the default policy drops.
export interface FirewallLogSettings {
  retentionDays?: number;
  maxSizeMB?: number;
  defaultPolicy?: boolean;
}

export type LogTransport = 'udp' | 'tcp' | 'tls';

export interface LogForwarding {
  enabled: boolean;
  host: string;
  port?: number;
  transport: LogTransport;
  sources: LogSource[];
  caId?: string;
}

export interface UpnpService {
  enabled: boolean;
  externalSegment: string;
  listenSegments: string[];
  upnp: boolean;
  natpmp: boolean;
  secureMode?: boolean;
  externalAddress?: string;
  /** miniupnpd asks a STUN server for the public address. */
  externalStun?: boolean;
  downloadKbps?: number;
  uploadKbps?: number;
  acl?: UpnpRule[];
}

export type MetricsAuthMethod = 'basic' | 'bearer' | 'none';

// The OpenID Connect provider people sign in through, as the engine shows it: its secret as a view, never its value.
export interface OidcSettings {
  issuer: string;
  clientId: string;
  clientSecret: SecretView;
  scopes?: string[];
  groupsClaim?: string;
  // The members of a group, compared exactly, get the role with this ID.
  roles: Array<{ group: string; role: string }>;
  caCertificate?: string;
}

// A secret written as {} keeps the stored one.
export interface OidcSettingsWrite extends Omit<OidcSettings, 'clientSecret'> {
  clientSecret: SecretWrite | Record<string, never>;
}

// The metrics listener as the engine shows it: its secrets as views, never their values.
export interface MetricsService {
  enabled: boolean;
  nodeExporter: boolean;
  segments: string[];
  virtualAddresses?: string[];
  port: number;
  certificate?: string;
  auth: { method: MetricsAuthMethod; username?: string; password?: SecretView; token?: SecretView };
}

// A secret written as {} keeps the stored one.
export interface MetricsServiceWrite extends Omit<MetricsService, 'auth'> {
  auth: { method: MetricsAuthMethod; username?: string; password?: SecretWrite | Record<string, never>; token?: SecretWrite | Record<string, never> };
}

export interface UpnpMapping {
  protocol: 'tcp' | 'udp';
  externalPort: number;
  internalAddress: string;
  internalPort: number;
  description: string;
  packets: number;
  bytes: number;
}

/**
 * What a rule, or a chain's default policy, matched, kept across ruleset replacements and reboots: the packets it
 * decided on and their bytes. A refusal counts attempts, each refused connection once however often it was sent
 * again: an estimate, as the firewall remembers a refusal only 2 minutes after its last try and only so many at once.
 * An allow rule counts its connections' traffic after the packet that opened each.
 */
export interface RuleCount {
  packets: number;
  bytes: number;
  attempts?: number;
  connectionPackets?: number;
  connectionBytes?: number;
}

// The firewall's counters: each rule's by its ID, each default policy's by its chain (input, forward), and what
// they blocked and allowed in total, deleted rules' too.
export interface FirewallCounters {
  rules: Record<string, RuleCount>;
  policies: Record<string, RuleCount>;
  totals: { blocked: RuleCount; allowed: RuleCount };
  // pfBlockerNG's sets that the loaded rules hold, by name: the list's ID or combined:<class>, the entries the set holds
  // now (null when not known), and what its own counter matched since the rules were loaded.
  sets?: Record<string, { list?: string; entries: number | null; packets: number; bytes: number }>;
}

export interface UpnpStatus {
  serviceActive: boolean;
  mappings: UpnpMapping[];
  /** What keeps a stopped miniupnpd from starting: each interface without its addresses. */
  waiting?: EngineMessage[];
}

export type DdnsProvider = 'custom' | 'rfc2136' | 'duckdns' | 'cloudflare' | 'hetzner' | 'digitalocean' | 'porkbun';
export type DdnsSource = 'interface' | 'check' | 'host';

// A family's source: an uplink's own address (interface), what a check service sees over it (check), or a LAN
// segment's /64 with interfaceId (host, IPv6 only; ula asks for its static unique local /64 instead of a global one).
// service names a check preset (ipify when left out) or an https URL.
export interface DdnsFamily {
  publish: boolean;
  source?: DdnsSource;
  segment?: string;
  service?: string;
  interfaceId?: string;
  ula?: boolean;
}

// The provider's own settings: Custom's, RFC 2136's, or a DNS API's TTL (and Cloudflare's proxied flag).
export interface DdnsSettings {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH';
  url?: string;
  headers?: Record<string, string>;
  body?: string;
  auth?: 'none' | 'basic' | 'bearer';
  username?: string;
  requests?: 'perFamily' | 'combined';
  success?: { contains?: string; regex?: string };
  allowPrivateAddress?: boolean;
  allowInsecureHttp?: boolean;
  server?: string;
  port?: number;
  zone?: string;
  keyName?: string;
  algorithm?: 'hmac-sha256' | 'hmac-sha512' | 'hmac-sha384' | 'hmac-sha224' | 'hmac-sha1';
  ttl?: number;
  proxied?: boolean;
}

export interface DdnsEntry {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  provider: DdnsProvider;
  hostname: string;
  ipv4: DdnsFamily;
  ipv6: DdnsFamily;
  settings?: DdnsSettings;
  secrets?: Record<string, SecretView>;
  forceAfter?: number;
}

// A secret written as {} keeps the stored one; one left out is removed.
export interface DdnsEntryWrite extends Omit<DdnsEntry, 'id' | 'secrets'> {
  secrets?: Record<string, SecretWrite | Record<string, never>>;
}

export interface DdnsFamilyStatus {
  source: DdnsSource;
  current?: string;
  waiting?: EngineMessage;
  published?: string;
  publishedAt?: string;
  result?: 'published' | 'unchanged' | 'waiting' | 'failed';
  error?: EngineMessage;
  message?: EngineMessage;
  at?: string;
}

export interface DdnsEntryStatus {
  id: string;
  name: string;
  hostname: string;
  provider: string;
  enabled: boolean;
  updating: boolean;
  held: boolean;
  failures: number;
  nextTry: string | null;
  ipv4: DdnsFamilyStatus | null;
  ipv6: DdnsFamilyStatus | null;
}

export interface DdnsStatus {
  entries: DdnsEntryStatus[];
}

export type VirtualAddressKind = 'address' | 'proxyArp' | 'proxyNdp';

export interface VirtualAddress {
  id: string;
  name: string;
  description?: string;
  kind?: VirtualAddressKind;
  address: string;
  segment?: string;
  hostSegment?: string;
}

export type DhcpOptionType = 'string' | 'ip' | 'uint8' | 'uint16' | 'uint32' | 'boolean' | 'hex';

export interface DhcpOption {
  code: number;
  type: DhcpOptionType;
  data: string;
  alwaysSend?: boolean;
}

export interface DhcpRange {
  first: string;
  last: string;
}

export interface DhcpStaticLease {
  mac: string;
  address: string;
  hostname?: string;
}

export interface Dhcp4Entry {
  id: string;
  name: string;
  description?: string;
  segment: string;
  ranges: DhcpRange[];
  leaseTime?: number;
  gateway?: string;
  dnsServers?: string[];
  domainName?: string;
  domainSearch?: string[];
  ntpServers?: string[];
  nextServer?: string;
  bootFileName?: string;
  options?: DhcpOption[];
  staticLeases?: DhcpStaticLease[];
}

export interface Dhcp6StaticLease {
  duid: string;
  address?: string;
  prefix?: string;
  prefixId?: string;
  hostname?: string;
}

export interface Dhcp6PrefixDelegation {
  prefix?: string;
  subnetId?: string;
  length?: number;
  delegatedLength: number;
  excludedPrefix?: string;
}

export interface Dhcp6Entry {
  id: string;
  name: string;
  description?: string;
  segment: string;
  ranges?: DhcpRange[];
  leaseTime?: number;
  dnsServers?: string[];
  domainSearch?: string[];
  ntpServers?: string[];
  options?: DhcpOption[];
  staticLeases?: Dhcp6StaticLease[];
  prefixDelegation?: Dhcp6PrefixDelegation;
}

export type LeaseState = 'active' | 'declined' | 'expired' | 'released' | 'unknown';

export interface Lease4 {
  segment: string;
  address: string;
  mac: string;
  clientId?: string;
  hostname: string;
  state: LeaseState;
  cltt?: string;
  expiresAt?: string;
}

export interface Lease6 {
  segment: string;
  type: 'address' | 'prefix';
  address: string;
  duid: string;
  mac?: string;
  hostname: string;
  state: LeaseState;
  cltt?: string;
  expiresAt?: string;
}

export interface LeaseView {
  v4: Lease4[];
  v6: Lease6[];
}

export type OutboundNatMode = 'automatic' | 'none';

export interface OutboundNat {
  mode: OutboundNatMode;
}

export type NatAddress = { self: true; address?: never } | { address: string; self?: never };

export interface PortForward {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  family?: 'ipv4' | 'ipv6';
  ingressZones: string[];
  protocol: 'tcp' | 'udp' | 'tcp-udp';
  from: string[];
  fromNegated?: boolean;
  to: NatAddress;
  toNegated?: boolean;
  ports: string;
  noRedirect?: boolean;
  target?: NatAddress;
  targetPort?: number;
  filterRule?: 'auto' | 'none';
  reflection?: boolean;
  log?: boolean;
}

export interface OneToOneNat {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  zone: string;
  external?: string;
  internal: string;
  destination: string[];
  destinationNegated?: boolean;
  noBinat?: boolean;
  reflection?: boolean;
}

export type ZoneColor = 'green' | 'red' | 'blue' | 'orange' | 'teal' | 'pink' | 'cyan' | 'lime' | 'violet' | 'indigo';

export interface Zone {
  id: string;
  name: string;
  description?: string;
  color?: ZoneColor;
}

export interface ManagementConfig {
  segment: string;
  allowedSources?: string[];
  recoverySegments?: string[];
  zones?: string[];
  certificate?: string;
  // The settings sync standby's addressing: one of the segment's static IPv4 addresses, and the active node's address.
  standby?: { address: string; gateway: string };
  // This node's SSH server: off when absent. It signs in as the console account admin, with keys (OpenSSH public keys).
  // It also listens on segments, where a firewall rule must allow it.
  ssh?: { enabled: boolean; port: number; passwords: boolean; keys?: string[]; segments?: string[] };
}

export type PkiKeyAlgorithm = 'ecdsa-p256' | 'ecdsa-p384' | 'rsa-2048' | 'rsa-4096';

export interface PKICA {
  id: string;
  name: string;
  subject: string;
  serial: string;
  fingerprintSha256: string;
  notBefore: string;
  notAfter: string;
  certPem: string;
  keyRef?: SecretView;
  // The CA that issued this one; absent for a root.
  parentCaId?: string;
  // The CA's revocation list, which only a CA with its key issues.
  crl?: { pem: string; nextUpdate: string; revoked: Array<{ serial: string; revokedAt: string }> };
}

export interface PKICertificate {
  id: string;
  name: string;
  caId?: string;
  subject: string;
  sans?: string[];
  serial: string;
  fingerprintSha256: string;
  notBefore: string;
  notAfter: string;
  certPem: string;
  chainPem?: string;
  keyRef: SecretView;
  keyAlgorithm: PkiKeyAlgorithm;
}

export interface TlsCryptKey {
  id: string;
  name: string;
  keyRef: SecretView;
  /** What the stored key is; absent while it is unresolved. */
  kind?: 'static' | 'v2-server' | 'v2-client';
}

export interface GenerateCARequest {
  name: string;
  commonName: string;
  organization?: string;
  keyAlgorithm: PkiKeyAlgorithm;
  validDays: number;
  parentCaId?: string;
}

export interface GenerateCertificateRequest {
  name: string;
  caId: string;
  commonName: string;
  sans?: string[];
  usage: 'server' | 'client' | 'both';
  keyAlgorithm: PkiKeyAlgorithm;
  validDays: number;
}

// An external CA, added from its certificate alone: a trust anchor that signs nothing.
export interface ImportCARequest {
  name: string;
  certPem: string;
}

export interface ImportCertificateRequest {
  name: string;
  certPem: string;
  chainPem?: string;
  privateKeyPem: string;
}

export interface GenerateTlsCryptKeyRequest {
  name: string;
}

// OpenVPNImportPreview is what importing a client profile would create; it holds no key.
export interface OpenVPNImportPreview {
  remoteHost: string;
  port: number;
  protocol: OpenVPNProtocol;
  // The name the profile pins with verify-x509-name; empty when it pins none.
  serverName: string;
  // The chain that verifies the server, the instance's CA first. storedName names a CA this host already holds.
  cas: Array<{ subject: string; notAfter: string; storedName?: string }>;
  certificate: { subject: string; notAfter: string; keyAlgorithm: string } | null;
  tlsCryptKey: '' | 'static' | 'v2-client';
  // The server asks for a username and password.
  credentials: boolean;
}

export interface OpenVPNImportRequest {
  profile: string;
  name: string;
  zone: string;
  serverName: string;
  username?: string;
  password?: string;
}

export interface ImportTlsCryptKeyRequest {
  name: string;
  key: string;
}

export interface PemDownload {
  blob: Blob;
  filename: string;
}

export type AcmeKeyAlgorithm = 'ecdsa-p256' | 'ecdsa-p384' | 'rsa-2048';

export type AcmeDnsProvider =
  | 'cloudflare'
  | 'hetzner'
  | 'digitalocean'
  | 'porkbun'
  | 'acme-dns'
  | 'webhook';

export interface AcmeAccount {
  id: string;
  name: string;
  directoryUrl: string;
  email: string;
  eabKeyId?: string;
  eabHmacRef?: SecretView;
  accountKeyRef?: SecretView;
}

export interface AcmeAccountWrite {
  name: string;
  directoryUrl: string;
  email: string;
  eabKeyId?: string;
  eabHmacRef?: SecretWrite;
  accountKeyRef?: SecretWrite;
}

export interface AcmeHttp01Challenge {
  listenSegments: string[];
}

export interface AcmeDns01ChallengeView {
  provider: AcmeDnsProvider;
  propagationTimeoutSeconds?: number;
  cloudflare?: { apiTokenRef: SecretView };
  hetzner?: { apiTokenRef: SecretView };
  digitalocean?: { apiTokenRef: SecretView };
  porkbun?: { apiKeyRef: SecretView; secretKeyRef: SecretView };
  acmeDns?: {
    serverUrl: string;
    username: string;
    passwordRef: SecretView;
    subdomain: string;
    fullDomain?: string;
  };
  webhook?: {
    url: string;
    authorizationRef?: SecretView;
    allowPrivateIp?: boolean;
  };
}

export interface AcmeDns01ChallengeWrite {
  provider: AcmeDnsProvider;
  propagationTimeoutSeconds?: number;
  cloudflare?: { apiTokenRef?: SecretWrite };
  hetzner?: { apiTokenRef?: SecretWrite };
  digitalocean?: { apiTokenRef?: SecretWrite };
  porkbun?: { apiKeyRef?: SecretWrite; secretKeyRef?: SecretWrite };
  acmeDns?: {
    serverUrl: string;
    username: string;
    passwordRef?: SecretWrite;
    subdomain: string;
    fullDomain?: string;
  };
  webhook?: {
    url: string;
    authorizationRef?: SecretWrite;
    allowPrivateIp?: boolean;
  };
}

export interface AcmeChallengeView {
  type: 'http-01' | 'dns-01';
  http01?: AcmeHttp01Challenge;
  dns01?: AcmeDns01ChallengeView;
}

export interface AcmeChallengeWrite {
  type: 'http-01' | 'dns-01';
  http01?: AcmeHttp01Challenge;
  dns01?: AcmeDns01ChallengeWrite;
}

export interface AcmeOrder {
  id: string;
  name: string;
  accountId: string;
  certificateId?: string;
  domains: string[];
  keyAlgorithm: AcmeKeyAlgorithm;
  renewBeforeDays: number;
  enabled: boolean;
  challenge: AcmeChallengeView;
}

export interface AcmeOrderWrite {
  name: string;
  accountId: string;
  certificateId?: string;
  domains: string[];
  keyAlgorithm: AcmeKeyAlgorithm;
  renewBeforeDays: number;
  enabled: boolean;
  challenge: AcmeChallengeWrite;
}

export interface AcmeOrderStatus {
  orderId: string;
  accountId: string;
  certificateId?: string;
  state: 'idle' | 'running' | 'succeeded' | 'failed';
  lastAttemptAt?: string;
  lastSucceededAt?: string;
  lastError?: EngineMessage;
  nextRenewAt?: string;
}

export interface AcmeAccountStatus {
  accountId: string;
  registeredUri?: string;
  status: string;
}

export interface AcmeStatusResponse {
  items: AcmeOrderStatus[];
  accounts: AcmeAccountStatus[];
}

export interface AcmeTriggerResponse {
  orderId: string;
  started?: boolean;
  stagingTest?: boolean;
}

export type RouteTargetKind = 'segment' | 'wireguard' | 'ipsec' | 'openvpn';

export interface RouteTarget {
  kind: RouteTargetKind;
  id: string;
}

export interface StaticRoute {
  id: string;
  name: string;
  description?: string;
  destination: string;
  target: RouteTarget;
  gateway?: string;
  metric?: number;
  enabled: boolean;
}

export interface WireGuardPeer {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  publicKey: string;
  presharedKeyRef?: SecretView;
  allowedIps?: string[];
  endpoint?: string;
  persistentKeepalive?: number;
  routeAllowedIps?: boolean;
}

export interface WireGuardPeerWrite {
  id?: string;
  name: string;
  description?: string;
  enabled: boolean;
  publicKey: string;
  presharedKeyRef?: SecretWrite | Record<string, never>;
  allowedIps?: string[];
  endpoint?: string;
  persistentKeepalive?: number;
  routeAllowedIps?: boolean;
}

export interface WireGuardInterface {
  id: string;
  name: string;
  description?: string;
  ifname: string;
  enabled: boolean;
  zone?: string;
  listenPort: number;
  allowListenPort?: boolean;
  allowListenSegments?: string[];
  mtu?: number;
  addresses?: string[];
  privateKeyRef: SecretView;
  publicKey?: string;
  peers?: WireGuardPeer[];
}

export interface WireGuardInterfaceWrite {
  name: string;
  description?: string;
  ifname: string;
  enabled: boolean;
  zone?: string;
  listenPort: number;
  allowListenPort?: boolean;
  allowListenSegments?: string[];
  mtu?: number;
  addresses?: string[];
  privateKeyRef?: SecretWrite | Record<string, never>;
  peers?: WireGuardPeerWrite[];
}

export interface WireGuardKeypairResponse {
  privateKey: string;
  publicKey: string;
  presharedKey?: string;
}

export interface WireGuardStatusPeer {
  id?: string;
  name?: string;
  publicKey: string;
  endpoint?: string;
  latestHandshakeAt?: string;
  rxBytes: number;
  txBytes: number;
  online: boolean;
  applied?: boolean;
}

export interface WireGuardStatusInterface {
  id: string;
  ifname: string;
  publicKey: string;
  listenPort: number;
  active?: boolean;
  peers: WireGuardStatusPeer[];
}

export interface WireGuardStatusResponse {
  items: WireGuardStatusInterface[];
}

export interface WireGuardPeerConfigRequest {
  endpoint?: string;
  dns?: string[];
  includePsk?: boolean;
}

export type IPsecMode = 'route-based' | 'policy-based' | 'road-warrior';
export type IPsecLocalAuthType = 'psk' | 'cert';
export type IPsecRemoteAuthType = 'psk' | 'cert' | 'eap-mschapv2';
export type IPsecStartAction = 'trap' | 'start' | 'none';

export interface IPsecEapUser {
  username: string;
  passwordRef: SecretView;
}

export interface IPsecEapUserWrite {
  username: string;
  passwordRef: SecretWrite | Record<string, never>;
}

export interface IPsecAuth {
  localType: IPsecLocalAuthType;
  remoteType: IPsecRemoteAuthType;
  localId: string;
  remoteId?: string;
  pskRef?: SecretView;
  localCertId?: string;
  caId?: string;
  eapUsers?: IPsecEapUser[];
}

export interface IPsecAuthWrite {
  localType: IPsecLocalAuthType;
  remoteType: IPsecRemoteAuthType;
  localId: string;
  remoteId?: string;
  pskRef?: SecretWrite | Record<string, never>;
  localCertId?: string;
  caId?: string;
  eapUsers?: IPsecEapUserWrite[];
}

export interface IPsecConnection {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  mode: IPsecMode;
  ifname?: string;
  xfrmIfId?: number;
  zone?: string;
  tunnelAddresses?: string[];
  localSegment?: string;
  localAddress?: string;
  remoteAddress?: string;
  ikeVersion?: number;
  proposals?: string[];
  espProposals?: string[];
  auth: IPsecAuth;
  localSubnets?: string[];
  remoteSubnets?: string[];
  virtualPool?: string[];
  dpdDelaySeconds?: number;
  startAction?: IPsecStartAction;
  natTraversal?: boolean;
}

export interface IPsecConnectionWrite {
  name: string;
  description?: string;
  enabled: boolean;
  mode: IPsecMode;
  ifname?: string;
  xfrmIfId?: number;
  zone?: string;
  tunnelAddresses?: string[];
  localSegment?: string;
  localAddress?: string;
  remoteAddress?: string;
  ikeVersion?: number;
  proposals?: string[];
  espProposals?: string[];
  auth: IPsecAuthWrite;
  localSubnets?: string[];
  remoteSubnets?: string[];
  virtualPool?: string[];
  dpdDelaySeconds?: number;
  startAction?: IPsecStartAction;
  natTraversal?: boolean;
}

export interface IPsecChildSAStatus {
  name: string;
  state: string;
  localTs?: string[];
  remoteTs?: string[];
  bytesIn: number;
  bytesOut: number;
  rekeySec?: number;
}

export interface IPsecIkeSAStatus {
  uniqueId: string;
  state: string;
  localHost: string;
  remoteHost: string;
  establishedSec?: number;
  childSAs?: IPsecChildSAStatus[];
}

export interface IPsecStatusItem {
  id: string;
  name: string;
  mode?: IPsecMode;
  applied?: boolean;
  active?: boolean;
  ikeSAs?: IPsecIkeSAStatus[];
}

export interface IPsecStatusResponse {
  serviceActive: boolean;
  items: IPsecStatusItem[];
}

export type OpenVPNRole = 'server' | 'client';
export type OpenVPNProtocol = 'udp' | 'tcp';
export type OpenVPNCipher = 'AES-256-GCM' | 'AES-128-GCM' | 'CHACHA20-POLY1305';

export interface OpenVPNClientOverride {
  commonName: string;
  staticIp4?: string;
  remoteSubnets?: string[];
}

interface OpenVPNFields {
  name: string;
  description?: string;
  enabled: boolean;
  role: OpenVPNRole;
  ifname: string;
  zone?: string;
  protocol: OpenVPNProtocol;
  port: number;
  dco?: boolean;
  caId: string;
  certId?: string;
  tlsCryptKeyId?: string;
  dataCiphers?: OpenVPNCipher[];
  allowListenPort?: boolean;
  allowListenSegments?: string[];
  tunnelNetwork4?: string;
  tunnelNetwork6?: string;
  pushRoutes?: string[];
  pushDns?: string[];
  redirectGateway?: boolean;
  clientOverrides?: OpenVPNClientOverride[];
  remoteHost?: string;
  serverName?: string;
  uplinkNat?: boolean;
  pullRoutes?: boolean;
  username?: string;
}

export interface OpenVPNInstance extends OpenVPNFields {
  id: string;
  passwordRef?: SecretView;
}

export interface OpenVPNInstanceWrite extends OpenVPNFields {
  passwordRef?: SecretWrite | Record<string, never>;
}

export interface OpenVPNClientStatus {
  cid: string;
  commonName: string;
  realAddress: string;
  virtualAddress?: string;
  virtualAddress6?: string;
  bytesReceived: number;
  bytesSent: number;
  connectedSince: number;
  cipher?: string;
}

export interface OpenVPNStatusItem {
  id: string;
  name: string;
  role: OpenVPNRole;
  ifname: string;
  applied: boolean;
  activeState: string;
  state?: string;
  localAddress?: string;
  remoteAddress?: string;
  dcoEnabled?: boolean;
  clients: OpenVPNClientStatus[];
}

export interface OpenVPNStatusResponse {
  items: OpenVPNStatusItem[];
}

export interface OpenVPNProfileRequest {
  remoteHost: string;
  certId?: string;
  includePrivateKey?: boolean;
}

export interface Snapshot {
  state: 'saved';
  savedVersion: string;
  unusedSecrets?: string[];
  value: {
    links: SavedLink[];
    segments: Segment[];
    zones: Zone[];
    management?: ManagementConfig;
    dhcp?: Dhcp4Entry[];
    dhcp6?: Dhcp6Entry[];
    dns?: DnsService;
    upnp?: UpnpService;
    virtualAddresses?: VirtualAddress[];
    routes?: StaticRoute[];
    pki?: {
      cas?: PKICA[];
      certificates?: PKICertificate[];
      tlsCryptKeys?: TlsCryptKey[];
    };
    acme?: {
      accounts?: AcmeAccount[];
      orders?: AcmeOrder[];
    };
    vpn?: {
      wireguard?: WireGuardInterface[];
      ipsec?: IPsecConnection[];
      openvpn?: OpenVPNInstance[];
    };
    aliases?: {
      addresses: Array<Partial<AddressAlias> & { id: string; name: string }>;
      ports: Array<Partial<PortAlias> & { id: string; name: string }>;
    };
    rules?: Rule[];
    schedules?: Schedule[];
    clock?: Clock;
    nat?: {
      outbound?: OutboundNat;
      portForwards?: PortForward[];
      oneToOne?: OneToOneNat[];
    };
    logs?: LogSettings;
    pfblockerng?: {
      ipFeeds?: PfbFeed[];
      ipLists?: Array<Pick<PfbIPList, 'id' | 'name' | 'enabled' | 'family' | 'action' | 'inbound' | 'outbound' | 'log'>>;
      dnsLists?: Array<{ id: string; name: string; enabled: boolean; policyOnly?: boolean }>;
      dnsFeeds?: Array<Omit<PfbFeed, 'family'>>;
      userGroups?: PfbUserGroup[];
      dnsSettings?: PfbBlocks & { top1m?: boolean };
      policies?: PfbPolicy[];
      ipSettings?: Partial<PfbIPSettings>;
    };
  };
}

// What pfB-DNS blocks or changes with no DNS group on, for everyone or by a policy.
export type PfbBlocks = Partial<Pick<PfbPolicy, 'tldAllow' | 'idn' | 'safeSearch' | 'youtube' | 'blockDoh'>>;

// An address alias: one host, network or range, or a group of other address aliases.
export interface AddressAlias {
  id: string;
  name: string;
  description?: string;
  kind: 'host' | 'network' | 'range' | 'group' | 'url' | 'hostnames';
  address?: string;
  prefix?: string;
  first?: string;
  last?: string;
  members?: string[];
  url?: string;
  names?: string[];
  refreshSeconds?: number;
}

export function isDynamicAddressAlias(alias: { kind?: string } | undefined): boolean {
  return alias?.kind === 'url' || alias?.kind === 'hostnames' || alias?.kind === 'list';
}

export interface DynamicAliasNameStatus {
  name: string;
  addresses?: string[] | null;
  error?: EngineMessage;
  resolvedAt: string | null;
}

export interface DynamicAliasStatus {
  id: string;
  name: string;
  kind: 'url' | 'hostnames';
  lastSuccess: string | null;
  lastAttempt: string | null;
  entries: number;
  lastError?: EngineMessage;
  failures: number;
  names?: DynamicAliasNameStatus[] | null;
}

// A port alias: TCP or UDP ports, ICMP or ICMPv6 types, or a group of other port aliases.
export interface PortAlias {
  id: string;
  name: string;
  description?: string;
  protocol: 'tcp' | 'udp' | 'icmp' | 'icmpv6' | 'group';
  ports?: string[];
  types?: string[];
  members?: string[];
}

export interface AliasKinds { addresses: AddressAlias; ports: PortAlias }

export interface TextSegment {
  text: string;
  match: boolean;
}

export interface AliasSearchItem {
  id: string;
  name: string;
  description?: string;
  kind?: AddressAlias['kind'] | 'list';
  /** family of a pfBlockerNG list: an IPv4 and an IPv6 one may share a name. */
  family?: 'ipv4' | 'ipv6';
  protocol?: PortAlias['protocol'];
  /** summary is only data (addresses, ports, member names); summaryHighlights split it. */
  summary: string;
  /** summaryMessage, when set, is the summary as shown: the engine's words around it, its {summary} param summary. */
  summaryMessage?: EngineMessage;
  score: number;
  highlights: TextSegment[];
  summaryHighlights?: TextSegment[];
}

export interface AliasSearchResponse {
  state: 'saved';
  savedVersion: string;
  items: AliasSearchItem[];
}

export interface AliasSearchParams {
  type: keyof AliasKinds;
  q?: string;
  kind?: string;
  family?: 'ipv4' | 'ipv6';
  excludeGroups?: boolean;
  lists?: boolean;
  exclude?: string;
  limit?: number;
}

// A collection as the engine serves it.
export interface SavedList<T> {
  state: 'saved';
  savedVersion: string;
  items: Array<SavedObject<T>>;
}

// The firewall itself is a zone no configuration stores: a rule names it as its destination to reach the box.
export const firewallZone = 'zon_firewall';

// A side of a rule: the zones traffic arrives in or leaves by, and the address aliases within them. Both must
// match. No zones is any network, never the firewall; no addresses is every address; not is "none of these".
export interface RuleSide {
  zones: string[];
  addresses: string[];
  not?: boolean;
}

export interface Rule {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  action: 'accept' | 'drop' | 'reject';
  from: RuleSide;
  to: RuleSide;
  ports: string[];
  log: boolean;
  schedule?: string;
  cutConnections?: boolean;
}

// A range of a Schedule: from start to end, "HH:MM", on each of its weekdays, 1 for Monday to 7 for Sunday. An end that
// is not after the start is on the next day.
export interface ScheduleRange {
  weekdays: number[];
  start: string;
  end: string;
}

export interface Schedule {
  id: string;
  name: string;
  description?: string;
  ranges: ScheduleRange[];
}

// The firewall's time zone, which Schedules follow; UTC while it is not set.
export interface Clock {
  timeZone: string;
}

// An ordered list as the engine serves it: its items in order, and the version that guards the order.
export interface OrderedList<T> extends SavedList<T> {
  version: string;
}

// A decision a breaking change needs, as the saved head was read with it (settings safe mode).
export interface UpgradeChoice { id: string; label: string; description: string }
export interface UpgradeQuestion { id: string; question: string; choices: UpgradeChoice[]; provisional: string; objects: string[]; choice: string; answered: boolean }
export interface UpgradeView { savedVersion: string; questions: UpgradeQuestion[] }

export interface UpdateDeployment {
  image?: string;
  version?: string;
  digest?: string;
  timestamp?: string;
  signature?: string;
}

export interface UpdateDownloadEstimate {
  downloadBytes: number;
  downloadLayers: number;
  totalBytes?: number;
  totalLayers?: number;
}

export interface UpdateProgress {
  phase: string;
  description?: string;
  bytes?: number;
  bytesTotal?: number;
  steps?: number;
  stepsTotal?: number;
  stepsCached?: number;
  startedAt?: string;
  updatedAt?: string;
}

export type UpdateState =
  | 'unchecked'
  | 'unsupported'
  | 'up_to_date'
  | 'available'
  | 'staged'
  | 'checking'
  | 'staging'
  | 'rolling_back'
  | 'error';

export interface UpdateStatus {
  supported: boolean;
  state: UpdateState;
  booted?: UpdateDeployment;
  available?: UpdateDeployment;
  download?: UpdateDownloadEstimate;
  progress?: UpdateProgress;
  staged?: UpdateDeployment;
  rollback?: UpdateDeployment;
  rollbackQueued?: boolean;
  checkedAt?: string;
  error?: EngineMessage;
  rebootNeeded: boolean;
  failed?: FailedUpdate;
}

/** FailedUpdate is the last update that did not pass its check; place is where its image is now. */
export interface FailedUpdate {
  version?: string;
  digest?: string;
  booted?: string;
  at?: string;
  reverted: boolean;
  reason: EngineMessage;
  found: EngineMessage[];
  place?: 'booted' | 'staged' | 'rollback' | 'available';
}

export interface ConfigBatchOperation {
  op: 'create' | 'replace' | 'delete';
  collection: string;
  localId?: string;
  id?: string;
  expectedVersion?: string;
  value?: Record<string, unknown>;
}

export interface ConfigChangesResult {
  savedVersion: string;
  // The objects written, with their versions now.
  items?: Array<{ collection: string; id: string; version?: string }>;
  created?: Record<string, string>;
}

export type NotificationSeverity = 'info' | 'warning' | 'critical';

export interface Notification {
  id: number;
  source: string;
  key: string;
  severity: NotificationSeverity;
  subject: EngineMessage;
  detail?: EngineMessage;
  // lines follow the detail, one each, such as each name's reason an alias failed.
  lines?: EngineMessage[];
  link?: string;
  requires?: string;
  raised: string;
  updated: string;
}

export interface NotificationList {
  items: Notification[];
}

export type KnownNotificationChannelKind = 'webhook' | 'ntfy' | 'pushover' | 'telegram' | 'email';
export type NotificationChannelKind = KnownNotificationChannelKind | (string & {});
export type EmailChannelSecurity = 'tls' | 'starttls';

export interface NotificationChannelFilter {
  minSeverity?: NotificationSeverity;
  sources?: string[];
}

export interface WebhookChannelConfig {
  url: SecretView;
  authorization?: SecretView;
}

export interface NtfyChannelConfig {
  server: string;
  topic: string;
  token?: SecretView;
}

export interface PushoverChannelConfig {
  token: SecretView;
  user: SecretView;
}

export interface TelegramChannelConfig {
  token: SecretView;
  chatId: string;
}

export interface EmailChannelConfig {
  host: string;
  port: number;
  security: EmailChannelSecurity;
  username?: string;
  password?: SecretView;
  from: string;
  to: string[];
}

export interface NotificationChannel {
  id: string;
  name: string;
  description?: string;
  enabled?: boolean;
  kind: NotificationChannelKind;
  // language is the locale e-mail, Telegram, ntfy and Pushover messages are written in; absent is English.
  language?: string;
  filter?: NotificationChannelFilter;
  webhook?: WebhookChannelConfig;
  ntfy?: NtfyChannelConfig;
  pushover?: PushoverChannelConfig;
  telegram?: TelegramChannelConfig;
  email?: EmailChannelConfig;
  [extraKind: string]: unknown;
}

export interface SecretWrite {
  secret: string;
  set?: string;
  expectedVersion?: string;
  unresolved?: boolean;
}

export interface NotificationChannelWrite {
  name: string;
  description?: string;
  enabled?: boolean;
  kind: NotificationChannelKind;
  language?: string;
  filter?: NotificationChannelFilter;
  webhook?: {
    url: SecretWrite;
    authorization?: SecretWrite;
  };
  ntfy?: {
    server: string;
    topic: string;
    token?: SecretWrite;
  };
  pushover?: {
    token: SecretWrite;
    user: SecretWrite;
  };
  telegram?: {
    token: SecretWrite;
    chatId: string;
  };
  email?: {
    host: string;
    port: number;
    security: EmailChannelSecurity;
    username?: string;
    password?: SecretWrite;
    from: string;
    to: string[];
  };
}

export type BackupStore = 'configuration' | 'configurationSecrets' | 'users' | 'userCredentials' | 'netplane';

export interface BackupCreateOptions {
  includeSecrets: boolean;
  includeCredentials?: boolean;
  includeNetplane?: boolean;
  passphrase?: string;
  password?: string;
}

export type SyncRole = 'active' | 'standby';

// SyncStatus is GET /api/v1/sync: the settings repository's settings, public keys, local head and last push.
export interface SyncStatus {
  enabled: boolean;
  repositoryUrl: string;
  hostKey: string;
  hostKeyFingerprint: string;
  nodeName: string;
  // A standby sends no dynamic DNS update and places no ACME order. The node's own: never synced.
  role: SyncRole;
  identity: boolean;
  identityExported: boolean;
  deployKey: string;
  signingKey: string;
  head: string;
  savedVersion: string;
  commitError?: EngineMessage;
  lastPush?: { commit: string; state: 'pushed' | 'unreachable' | 'rejected'; error?: EngineMessage; at: string };
  probe?: { id: string; pending: boolean; hostKey?: string; fingerprint?: string; empty?: boolean; error?: EngineMessage; at: string };
  // The last fetch of the repository's head for a restore, and the head it verified, with its signer and date.
  // join says the fetch is for this node joining the repository; subject and version describe the head.
  // allowedSigners are those it verifies with, which a restore or join from it keeps but for other keys under this
  // node's own name.
  fetch?: {
    id: string; pending: boolean; join: boolean; head?: string; principal?: string; date?: string; subject?: string; version?: string; error?: EngineMessage; at: string;
    allowedSigners?: SyncSigner[];
  };
  // The allowed signers every verification of the repository takes.
  allowedSigners: SyncSigner[];
  // The last remote head this node took or pushed.
  accepted: string;
  // The principal of the allowed signer that signed accepted, absent when none did.
  acceptedBy?: string;
  // The local commits after accepted: all of them before the first push.
  unpushed: number;
  // The repository includes Netplane's devices with their credentials.
  netplane: boolean;
  // A verified head this node did not take: a pending import, or a conflict when this node has unpushed commits too.
  // reservation is an accept being saved, which a client that reloaded resumes with its operationId.
  held?: SyncHead & {
    kind?: 'import' | 'conflict';
    reservation?: { operationId: string; expectedSavedVersion: string; expectedIdentityRevision: number; identity: boolean };
  };
  // A head a pull refused, with its reason: pushing stops until a pull clears it.
  refused?: SyncHead;
  // The last pull, and the remote head it found.
  pull?: { id: string; pending: boolean; at: string; head?: string; error?: EngineMessage };
  // A restore or join that saved the settings but did not enable sync, and how to finish it.
  unfinished?: EngineMessage;
}

// SyncSigner is an allowed signer, with its key's SHA256 fingerprint.
export interface SyncSigner {
  principal: string;
  key: string;
  fingerprint: string;
}

// SyncHead is a remote head a pull verified, with its signer and date, the warnings of its earlier commits and,
// refused, why.
export interface SyncHead {
  head: string;
  principal?: string;
  date?: string;
  confirmed?: boolean;
  history?: EngineMessage[];
  reason?: EngineMessage;
  at: string;
}

export interface BackupDownload {
  blob: Blob;
  encrypted: boolean;
  savedVersion: string;
  identityRevision: string;
  capturedAt: string;
}

export interface BackupPayloadInfo {
  schemaVersion: number;
  size: number;
  sha256: string;
}

export interface BackupManifest {
  formatVersion: number;
  backupId: string;
  createdAt: string;
  andaruVersion: string;
  savedVersion: string;
  scopes: BackupStore[];
  payloads: Record<string, BackupPayloadInfo>;
  network: {
    live: number | null;
    pending: number | null;
    liveSavedVersion: string;
  };
  savedButUnappliedAreas: string[];
}

export interface BackupInspectionResponse {
  state: 'inspection';
  manifest: BackupManifest;
}

export interface RestoreCounts {
  created: number;
  updated: number;
  deleted: number;
}

export interface HardwareFinding {
  code: string;
  path: string;
  message: string;
  key?: string;
  params?: Record<string, EngineParam>;
}

export interface RecoveryAdministrator {
  id: string;
  login: string;
}

export interface RestorePreviewResponse {
  state: 'restore-preview';
  manifest: BackupManifest;
  expectedSavedVersion?: string;
  expectedIdentityRevision: number;
  configurationChanges: RestoreCounts;
  secretChanges: RestoreCounts;
  userChanges: RestoreCounts;
  credentialChanges: RestoreCounts;
  /** The devices Netplane polls; absent when the restore leaves them alone. */
  netplaneChanges?: RestoreCounts;
  unresolvedSecrets: string[];
  blockingSecrets: string[];
  missingRoleIds: string[];
  requiresRootAdministrator: boolean;
  recoveryAdministrators: RecoveryAdministrator[];
  hardwareFindings: HardwareFinding[];
}

// SyncRestorePreview is a restore from the settings repository's preview: an archive's, and the head it restores.
export interface SyncRestorePreview extends RestorePreviewResponse {
  head: string;
  principal: string;
  date: string;
  history: EngineMessage[]; // up to 20 of historyCount commits below the head that failed their checks
  historyCount: number;
  fetch: string; // the ID of the fetch the preview read, which the restore names
  join?: SyncJoin;
}

// RestoreChange is one object a restore changes, with its changed fields and secrets by name. The one value is endpoint,
// the address a new Netplane device has or a changed one gets. onSave says it takes effect once saved rather than at
// the next apply.
export interface RestoreChange {
  collection: string;
  id: string;
  name?: string;
  change: 'created' | 'updated' | 'deleted';
  fields: string[];
  secrets: string[];
  endpoint?: string;
  onSave: boolean;
}

// AccountChange is an account a restore changes, by login, with its changed fields.
export interface AccountChange {
  id: string;
  login: string;
  change: 'created' | 'updated' | 'deleted';
  fields: string[];
}

// SyncImportPreview is GET /api/v1/sync/import/preview: a restore's preview of the held head, the objects and
// accounts it changes, what joining it with this node's folder resolved, and why it cannot be accepted.
export interface SyncImportPreview extends RestorePreviewResponse {
  changes: RestoreChange[]; // the first 200 of changeCount, and later devices with an address
  changeCount: number;
  accounts: AccountChange[];
  head: string;
  principal: string;
  date: string;
  kind: 'import' | 'conflict';
  join: { dropped: string[]; moved: string[]; kept: string[]; upgraded: boolean };
  errors: ErrorDetail[];
  signsOut: boolean;
  operationId?: string; // an accept being saved, to resume with the same ID
}

// SyncJoin is what a join maps: the repository's segments, this node's management and recovery segments the
// repository lacks with the repository segment each becomes (target, '' until chosen), and the segments it keeps.
export interface SyncJoin {
  segments: Array<{ id: string; name: string }>;
  mapping: Array<{ segment: string; name: string; recovery: boolean; target: string }>;
  kept: string[];
}

// SyncJoinMapping is a join's preview while a segment is not mapped.
export interface SyncJoinMapping {
  state: 'join-mapping';
  head: string;
  principal: string;
  date: string;
  fetch: string;
  join: SyncJoin;
}

export interface RestoreSavedResponse {
  state: 'saved';
  savedVersion?: string;
  identityRevision?: number;
  unresolvedSecrets: string[];
  replayed: boolean;
}

export interface AddonApplication {
  name: string;
  version: string;
}

export interface AddonDeprecated {
  note?: string;
  replacement?: string;
}

export interface AddonEnumOption {
  value: string;
  title: string;
  description?: string;
  group?: string;
  deprecated?: AddonDeprecated;
}

// AddonCondition holds when the sibling enum or boolean property has one of the values in ("true"/"false" for a boolean).
export interface AddonCondition {
  property: string;
  in: string[];
}

export type AddonPropertyType =
  | 'string'
  | 'integer'
  | 'boolean'
  | 'enum'
  | 'string-list'
  | 'zone-reference'
  | 'secret-reference'
  | 'certificate-reference'
  | 'text'
  | 'object-list'
  | 'reference';

export interface AddonProperty {
  name: string;
  type: AddonPropertyType;
  format?: string;
  itemFormat?: string;
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  options?: AddonEnumOption[];
  required?: boolean;
  default?: unknown;
  title: string;
  description?: string;
  // object-list: its rows' fields, the item naming a row, and the items shown in the list's table.
  items?: AddonProperty[];
  key?: string;
  columns?: string[];
  // reference: the top-level object-list it names a row of (a JSON Pointer such as /backends), and which rows it may name.
  list?: string;
  where?: AddonCondition;
  // visibleWhen is one condition or a list of them, all of which must hold.
  visibleWhen?: AddonCondition | AddonCondition[];
  deprecated?: AddonDeprecated;
  advanced?: boolean;
}

export interface AddonPage {
  name: string;
  title: string;
  description?: string;
  properties: string[];
}

export interface AddonInterfaceSpec {
  name: string;
  title: string;
  zoneRequired?: boolean;
}

export interface AddonStorageSpec {
  name: string;
  purpose: string;
  mountPath: string;
  readOnly?: boolean;
  backup?: boolean;
}

export interface AddonEndpointSpec {
  name: string;
  protocol: string;
  port: number;
  portSetting?: string;
  exposure: string;
}

export interface AddonBusTopicSpec {
  topic: string;
  title: string;
  description?: string;
}

export interface AddonBusSpec {
  publish?: AddonBusTopicSpec[];
  subscribe?: AddonBusTopicSpec[];
}

export interface AddonLogSpec {
  name: string;
  title: string;
  permission: string;
  source: { type: 'runtime' | 'file'; storage?: string; path?: string };
  format?: string;
}

export interface AddonWebUISpec {
  title: string;
  permission: string;
  endpoint: string;
  hostnameSetting?: string;
  path: string;
}

export interface AddonManifest {
  manifestVersion: number;
  id: string;
  slug: string;
  name: string;
  description?: string;
  i18n?: AddonCatalogs;
  version: string;
  application: AddonApplication;
  // systemAccess marks an add-on that runs with system access, and says why.
  systemAccess?: { reasons: string[] };
  // journalAccess lets the add-on read the box's journal, every log on it, and says why.
  journalAccess?: { reasons: string[] };
  // pfblockerngAccess lets the add-on ask pfBlockerNG about clients, and says why.
  pfblockerngAccess?: { reasons: string[] };
  pages?: AddonPage[];
  properties?: AddonProperty[];
  interfaces?: AddonInterfaceSpec[];
  storage?: AddonStorageSpec[];
  endpoints?: AddonEndpointSpec[];
  // ports are bound by the firewall and handed to the add-on: the ones it always serves, and whether more may be added.
  ports?: AddonPortsSpec;
  bus?: AddonBusSpec;
  logs?: AddonLogSpec[];
  webui?: AddonWebUISpec;
}

export interface AddonPortSpec {
  name: string;
  protocol: 'tcp' | 'udp';
  port: number;
  lastPort?: number;
}

export interface AddonPortsSpec {
  fixed?: AddonPortSpec[];
  userDefined?: boolean;
}

// AddonSavedPort is a port, or a range, and where it listens: segment, WireGuard and virtual address IDs, and the
// firewall's own addresses.
export interface AddonSavedPort extends AddonPortSpec {
  listen?: string[];
}

export type AddonBusGrantDecision = 'granted' | 'denied';

export interface AddonSavedInterface {
  name: string;
  zone?: string;
}

export interface AddonSavedBusGrants {
  publish?: Record<string, AddonBusGrantDecision>;
  subscribe?: Record<string, AddonBusGrantDecision>;
}

export interface AddonSavedEntry {
  id: string;
  enabled: boolean;
  // installed false is an add-on uninstalled with its settings kept; absent is installed.
  installed?: boolean;
  settings?: Record<string, unknown>;
  interfaces?: AddonSavedInterface[];
  busGrants?: AddonSavedBusGrants;
  ports?: AddonSavedPort[];
}

// AddonSettingsChoice is what uninstalling an add-on does with its settings and secrets.
export type AddonSettingsChoice = 'keep' | 'delete';

export interface AddonStagedView {
  present: boolean;
  staging: boolean;
  digest: string;
  stagedAt?: string;
  error?: EngineMessage;
}

export interface AddonRuntimeView {
  applied: boolean;
  activeState: string;
  subState?: string;
  health: string;
  appliedImage?: string;
  updateAvailable: boolean;
}

export interface AddonWebUIView {
  title: string;
  path: string;
  hostname?: string;
  url?: string;
  originConflict: boolean;
  conflict?: EngineMessage;
}

export interface AddonSummary {
  id: string;
  slug: string;
  name: string;
  description?: string;
  i18n?: AddonCatalogs;
  version: string;
  application: AddonApplication;
  catalogImage: string;
  catalogImageTag: string;
  installed: boolean;
  // systemAccess marks an add-on that runs with system access; only its details page says why.
  systemAccess?: boolean;
  // pinUnavailable: the installed manifest no longer loads, so version is the catalog's, not the installed one.
  pinUnavailable?: boolean;
  // grantsUnconfirmed: a restored add-on does not run until these grants of its catalog entry are confirmed; it has
  // pinUnavailable too, and the update confirms them.
  grantsUnconfirmed?: AddonGrant[];
  // settingsKept is an add-on uninstalled with its settings kept: installing it again starts from them.
  settingsKept?: boolean;
  // notInCatalog is a saved add-on the catalog no longer lists. A saved add-on with no manifest to list has no slug:
  // only its ID, as its name, and its saved entry.
  notInCatalog?: boolean;
  hasWebUI: boolean;
  hasChangelog: boolean;
  hasIcon: boolean;
  unreviewedBusCount: number;
  staged: AddonStagedView;
  runtime: AddonRuntimeView;
  saved?: AddonSavedEntry;
  // update is the catalog's newer entry for an installed add-on; it takes effect only once saved with its digest.
  update?: AddonUpdateView;
  // metrics are the metrics an installed add-on's manifest declares; addons() resolves their titles.
  metrics?: { name: string; title: string }[];
}

export interface AddonUpdateView {
  manifestDigest: string;
  version: string;
  application: AddonApplication;
  image: string;
  imageTag: string;
  staged: AddonStagedView;
  manifest?: AddonManifest;
}

export interface AddonListResponse {
  items: AddonSummary[];
  safeMode: SafeModeStatus;
}

// The signed add-on catalog in use: serial is its publication time in Unix seconds, 0 before the first download.
export interface AddonCatalogStatus {
  serial: number;
  checkedAt: string | null;
  error: EngineMessage | null;
  running: boolean;
}

// AddonGrant is a grant that a manifest declares and that the administrator confirms before the add-on gets it.
export type AddonGrant = 'systemAccess' | 'journalAccess' | 'pfblockerngAccess';

export interface AddonDetailResponse extends AddonSummary {
  safeMode: SafeModeStatus;
  manifest: AddonManifest;
  // manifestDigest names the catalog entry of manifest, which an install confirms.
  manifestDigest: string;
  webui?: AddonWebUIView;
  // deprecations are the saved settings that use a deprecated property or option, each at its JSON Pointer.
  deprecations?: AddonDeprecation[];
}

export interface AddonDeprecation extends AddonDeprecated {
  path: string;
}

export interface AddonLogsResponse {
  name: string;
  format: string;
  lines: string[];
  cursor?: string;
  truncated: boolean;
}

export type TrafficProtocol = 'tcp' | 'udp' | 'icmp' | 'icmpv6';
export type TrafficMode = 'saved' | 'live';
export type TrafficTargetKind = 'address' | 'domain';
export type TrafficVerdict = 'accept' | 'drop' | 'reject' | 'no_route' | 'unknown';
export type TrafficChain = 'input' | 'forward' | 'none';
export type TrafficStepStage = 'dns' | 'ingress' | 'prerouting' | 'routing' | 'filter' | 'postrouting' | 'verdict';
export type TrafficStepStatus =
  | 'pass'
  | 'transform'
  | 'accept'
  | 'drop'
  | 'reject'
  | 'info'
  | 'warn'
  | 'unknown'
  | 'alert'
  | 'blocked'
  | 'skipped'
  | 'error';

export interface TrafficObjectRef {
  collection: string;
  id?: string;
  name?: string;
  number?: number;
  kind?: string;
}

export interface TrafficZoneBadge {
  id: string;
  name: string;
  color?: string;
}

export interface TrafficNote {
  code: string;
  params?: Record<string, string | number>;
}

export interface TrafficStep {
  id: string;
  stage: TrafficStepStage;
  status: TrafficStepStatus;
  code: string;
  params?: Record<string, string | number>;
  ref?: TrafficObjectRef;
  zone?: TrafficZoneBadge;
  isFirewall?: boolean;
  tuple?: string;
  noteCode?: string;
  noteParams?: Record<string, string | number>;
}

export interface TrafficTargetTrace {
  address: string;
  verdict: TrafficVerdict;
  verdictCode: string;
  chain: TrafficChain;
  originalTuple?: string;
  finalTuple?: string;
  finalNote?: TrafficNote;
  decidedBy?: TrafficObjectRef;
  warnings: TrafficNote[];
  steps: TrafficStep[];
}

export interface TrafficSimulateRequest {
  mode?: TrafficMode;
  ingressSegmentId: string;
  protocol: TrafficProtocol;
  srcIp: string;
  srcPort?: number;
  destination: string;
  dstPort?: number;
  icmpType?: string;
  resolveUpstream?: boolean;
}

export interface TrafficSimulateResponse {
  mode: TrafficMode;
  version?: string;
  targetKind: TrafficTargetKind;
  target: string;
  verdict: TrafficVerdict;
  verdictCode: string;
  chain: TrafficChain;
  originalTuple?: string;
  finalTuple?: string;
  finalNote?: TrafficNote;
  decidedBy?: TrafficObjectRef;
  warnings: TrafficNote[];
  steps: TrafficStep[];
  targets?: TrafficTargetTrace[];
  changes?: TrafficChange[];
}

// TrafficChange is one change of the settings that turns the result around. Each works alone, but for a target that is blocked at two
// layers, dns and another: it takes one of each.
export interface TrafficChange {
  layer: 'dns' | 'ip' | 'rules';
  code: 'add_entry' | 'remove_entry' | 'turn_off' | 'add_rule';
  action?: 'permit' | 'deny' | 'exempt' | 'accept' | 'drop';
  entry?: string;
  destination?: string;
  feed?: TrafficObjectRef;
  group?: TrafficObjectRef;
  policy?: TrafficObjectRef;
  feature?: string;
  policies?: TrafficObjectRef[];
  above?: TrafficObjectRef;
}
