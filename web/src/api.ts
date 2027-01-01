import { filenameFromDisposition } from './download';
import { addonTexts, engineText, type EngineMessage, type EngineParam, locale, localized, t } from './i18n';
import type { PfbCatalog } from './pfbCatalog';
import type { PfbCountry } from './pfbCountries';
import type { PfbAddress, PfbCredentials, PfbCredentialsWrite, PfbFeed, PfbForced, PfbIPList, PfbIPSettings, PfbIPSettingsWrite, PfbPolicy, PfbScript, PfbStatus, PfbUnlockDuration, PfbUnlocks, PfbUser, PfbUserGroup } from './pfblockerng';
import type {
  AcmeAccount,
  AcmeAccountWrite,
  AcmeOrder,
  AcmeOrderWrite,
  AcmeStatusResponse,
  AcmeTriggerResponse,
  AddonCatalogStatus,
  AddonDetailResponse,
  AddonGrant,
  AddonListResponse,
  AddonLogsResponse,
  TrafficSimulateRequest,
  TrafficSimulateResponse,
  AddonRuntimeView,
  AddonSavedEntry,
  AddonSettingsChoice,
  AddonStagedView,
  AliasKinds,
  AliasSearchParams,
  AliasSearchResponse,
  Applies,
  Apply,
  AuditEvent,
  AuditExportDownload,
  BackupCreateOptions,
  BackupDownload,
  BackupInspectionResponse,
  BackupStore,
  ConfigBatchOperation,
  ConfigChangesResult,
  ConnectionList,
  DeviceOffloads,
  Dhcp4Entry,
  Dhcp6Entry,
  DnsService,
  MetricsService,
  MetricsServiceWrite,
  SystemSettings,
  Clock,
  Schedule,
  UpnpService,
  LogEntry,
  LogSettings,
  LogSource,
  FirewallCounters,
  UpnpStatus,
  DdnsEntry,
  DdnsEntryWrite,
  DdnsStatus,
  DynamicAliasStatus,
  ErrorDetail,
  Finding,
  GenerateCARequest,
  GenerateCertificateRequest,
  GenerateTlsCryptKeyRequest,
  ImportTlsCryptKeyRequest,
  History,
  ImportCARequest,
  ImportCertificateRequest,
  IPsecConnection,
  IPsecConnectionWrite,
  IPsecStatusResponse,
  OpenVPNImportPreview,
  OpenVPNImportRequest,
  OpenVPNInstance,
  OpenVPNInstanceWrite,
  OpenVPNProfileRequest,
  OpenVPNStatusResponse,
  LeaseView,
  LinkStatus,
  LldpNeighbor,
  ManagementConfig,
  NotificationChannel,
  NotificationChannelWrite,
  NotificationList,
  OidcSettings,
  OidcSettingsWrite,
  OneToOneNat,
  OrderedList,
  OutboundNat,
  PKICA,
  PKICertificate,
  Page,
  PemDownload,
  PortForward,
  PrefixView,
  Preferences,
  Preview,
  RestorePreviewResponse,
  RestoreSavedResponse,
  Role,
  Rule,
  SavedList,
  SavedObject,
  Segment,
  Session,
  Snapshot,
  StaticRoute,
  SyncImportPreview,
  SyncJoinMapping,
  SyncRestorePreview,
  SyncRole,
  SyncStatus,
  SystemInfo,
  TlsCryptKey,
  Token,
  TokenIssueResponse,
  Traffic,
  UpdateStatus,
  UpgradeView,
  Usage,
  User,
  VersionDetail,
  VirtualAddress,
  WebSessionPage,
  WireGuardInterface,
  WireGuardInterfaceWrite,
  WireGuardKeypairResponse,
  WireGuardPeerConfigRequest,
  WireGuardStatusResponse,
  Zone,
} from './types';

interface ErrorEnvelope {
  error?: { code?: string; message?: string; key?: string; params?: Record<string, EngineParam>; details?: ErrorDetail[]; findings?: Finding[]; current?: { collection?: string } };
}

// ManagementDhcp is the DHCP server an install or a factory reset gives the management LAN: off, or one range.
export interface ManagementDhcp {
  enabled: boolean;
  first?: string;
  last?: string;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details: ErrorDetail[] = [],
    // findings explain a refused apply (422 APPLY_REFUSED) in the preview's vocabulary.
    public readonly findings: Finding[] = [],
    // collection is that of the object that somebody else changed meanwhile (412).
    public readonly collection?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export function apiErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    // A refusal said once for each of several rows is said once.
    const details = [...new Set(error.details.map((detail) => detail.message).filter(Boolean))].join(' ');
    return details ? `${error.message} ${details}` : error.message;
  }
  return t('api.requestFailed');
}

// fieldErrors sorts an engine refusal by the form field each detail is about. The engine names fields by path
// ("/from/zones/0"); field picks the form's field out of one, and a detail about no field of the form goes
// under "", to show above it. A field refused more than once for one reason says it once.
export function fieldErrors(error: unknown, field: RegExp | ((path: string) => string)) {
  const said = new Map<string, Set<string>>();
  if (!(error instanceof ApiError)) return new Map<string, string>();
  for (const detail of error.details) {
    const path = detail.path ?? '';
    const name = typeof field === 'function' ? field(path) : field.exec(path)?.[1] ?? '';
    said.set(name, (said.get(name) ?? new Set()).add(detail.message));
  }
  return new Map([...said].map(([name, messages]) => [name, [...messages].join(' ')]));
}

// saveFailure is what a side panel says above its form when a save was refused. Someone else's change
// underneath keeps what was typed and says what happened; refusals beside their fields are also said once,
// where the form begins, for whoever hears the page. where says how the form shows what
// is saved: once its panel is closed, once its page is reloaded, or with Reset, on a page that read again.
export function saveFailure(error: unknown, fields: Map<string, string>, what: string, where: 'panel' | 'page' | 'reset' = 'panel') {
  if (where !== 'panel' && error instanceof ApiError && [404, 412].includes(error.status)) return t(where === 'page' ? 'api.changedElsewhere.page' : 'api.changedElsewhere.reset', { what });
  if (error instanceof ApiError && error.status === 412) return t('api.changedElsewhere', { what });
  if (error instanceof ApiError && error.status === 404) return t('api.deletedElsewhere', { what });
  if (fields.size === 0 || fields.has('')) return fields.get('') ?? apiErrorMessage(error);
  return t('api.fieldsRefused');
}

// withoutAnswer says that the engine itself did not answer, so the request may have worked. It is only for requests that
// the engine never answers with 502 itself, such as an apply: the web proxy answers 502 when the engine has not
// answered for three minutes, while the request goes on. A proxy in front of the box may give up with 504.
export function withoutAnswer(error: unknown) {
  return error instanceof ApiError && [0, 502, 504].includes(error.status);
}

// reportError signs the session out on a 401 and shows any other error's message.
export function reportError(error: unknown, onSessionLost: () => void, setMessage: (message: string) => void) {
  if (error instanceof ApiError && error.status === 401) onSessionLost();
  else setMessage(apiErrorMessage(error));
}

// An unbound segment, one settings sync shares that this node has no link for, has neither link nor addressing. The
// screens read it as one on no link with no addresses; interfaceOperations writes it back without either.
export function readSegment(segment: Segment): Segment {
  return segment.link ? segment : { ...segment, link: '', addressing: { ipv4: { mode: 'none' }, ipv6: { mode: 'none' } } };
}

// The value goes without its ID, which the operation has.
const pfbListOperation = (list: Omit<PfbIPList, 'id'>, saved?: SavedObject<PfbIPList>): ConfigBatchOperation => {
  const value = { ...list, id: undefined };
  return saved ? { op: 'replace', collection: 'pfblockerng.ipLists', id: saved.value.id, expectedVersion: saved.version, value } : { op: 'create', collection: 'pfblockerng.ipLists', value };
};

function operationID() {
  return crypto.randomUUID();
}

const readTimeoutMilliseconds = 30_000;

function combineSignals(caller?: AbortSignal, timeout?: AbortSignal): { signal?: AbortSignal; cleanup(): void } {
  if (!caller) return { signal: timeout, cleanup: () => {} };
  if (!timeout) return { signal: caller, cleanup: () => {} };
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([caller, timeout]), cleanup: () => {} };
  }
  const controller = new AbortController();
  const onCallerAbort = () => controller.abort(caller.reason);
  const onTimeoutAbort = () => controller.abort(timeout.reason);
  if (caller.aborted) {
    controller.abort(caller.reason);
    return { signal: controller.signal, cleanup: () => {} };
  }
  if (timeout.aborted) {
    controller.abort(timeout.reason);
    return { signal: controller.signal, cleanup: () => {} };
  }
  caller.addEventListener('abort', onCallerAbort, { once: true });
  timeout.addEventListener('abort', onTimeoutAbort, { once: true });
  return {
    signal: controller.signal,
    cleanup() {
      caller.removeEventListener('abort', onCallerAbort);
      timeout.removeEventListener('abort', onTimeoutAbort);
    },
  };
}

// A read with no user input since the previous request is a poll: the engine does not count it as activity, so a
// screen left open still signs out after the idle timeout. Loading the page counts as input.
// The first request after input carries it to the engine; the others it starts can go as polls.
let input = true;
for (const type of ['pointerdown', 'keydown', 'wheel']) {
  document.addEventListener(type, () => { input = true; }, { capture: true, passive: true });
}

export function consumeUserActivity(): boolean {
  const carried = input;
  input = false;
  return carried;
}

// An ApiClient is for one session: a late request of an old session's page then never carries the token of a newer one.
export class ApiClient {
  // onConnection hears whether each request got a response, for the shell's connection state.
  constructor(private csrfToken = '', private readonly onConnection?: (connected: boolean) => void) {}

  // updateOnTrial says whether an update is on trial, during which the engine refuses every change.
  async updateOnTrial() {
    return (await this.request<{ onTrial?: boolean } | undefined>('/api/v1/session/update-trial'))?.onTrial === true;
  }

  setCSRFToken(token: string) {
    this.csrfToken = token;
  }

  private disconnectedError() {
    this.onConnection?.(false);
    return new ApiError(0, 'DISCONNECTED', t('api.disconnected'));
  }

  private toApiError(response: Response, body: unknown): ApiError {
    const envelope = body as ErrorEnvelope | undefined;
    const code = envelope?.error?.code ?? `HTTP_${response.status}`;
    const message = engineText({ message: envelope?.error?.message ?? t('api.refused'), key: envelope?.error?.key, params: envelope?.error?.params });
    // The token is not that of the browser's session: the session this client is for is over, as with a 401.
    return new ApiError(code === 'CSRF_FAILED' ? 401 : response.status, code, message, (envelope?.error?.details ?? []).map(localized), (envelope?.error?.findings ?? []).map(localized), envelope?.error?.current?.collection);
  }

  private async send(
    path: string,
    init: RequestInit = {},
    csrf = false,
    accept = 'application/json',
  ): Promise<{ response: Response; carried: boolean; callerSignal?: AbortSignal; signal?: AbortSignal; cleanup(): void }> {
    const headers = new Headers(init.headers);
    headers.set('Accept', accept);
    if (init.body && !(init.body instanceof FormData)) headers.set('Content-Type', 'application/json');
    // No caller passes a signal or names GET, so a request without a method is a read.
    const read = !init.method;
    // A read carries it too: the browser may hold another session by now, whose data is not for this page.
    if ((csrf || read) && this.csrfToken) headers.set('X-Andaru-CSRF', this.csrfToken);
    const carried = input;
    if (read && !carried) headers.set('X-Andaru-Background', '1');
    input = false;

    // A read that never answers would hold its page's polling for good; a write may take as long as it takes.
    // Combine an optional caller AbortSignal so cancelling a superseded search never marks the session disconnected.
    const callerSignal = init.signal ?? undefined;
    const timeoutSignal = read ? AbortSignal.timeout(readTimeoutMilliseconds) : undefined;
    const { signal, cleanup } = combineSignals(callerSignal, timeoutSignal);
    let response: Response;
    try {
      response = await fetch(path, { ...init, headers, signal, credentials: 'same-origin', cache: 'no-store' });
    } catch (err) {
      cleanup();
      if (callerSignal?.aborted) {
        input ||= carried;
        throw err;
      }
      // Most likely the engine never received it, so the input waits for the next request. A read that timed out
      // may have reached it, and restoring there would let one hung read keep the session alive.
      if (!signal?.aborted) input ||= carried;
      throw this.disconnectedError();
    }
    this.onConnection?.(true);
    return { response, carried, callerSignal, signal, cleanup };
  }

  async request<T>(path: string, init: RequestInit = {}, csrf = false): Promise<T> {
    const { response, carried, callerSignal, signal, cleanup } = await this.send(path, init, csrf);
    let body: unknown;
    try {
      if (response.status === 204) return undefined as T;
      try {
        body = await response.json();
      } catch (err) {
        if (callerSignal?.aborted) {
          input ||= carried;
          throw err;
        }
        // The limit can also pass while the body arrives; that is no answer, not an empty one.
        if (signal?.aborted) throw this.disconnectedError();
        body = undefined;
      }
    } finally {
      cleanup();
    }
    if (!response.ok) throw this.toApiError(response, body);
    return body as T;
  }

  async login(login: string, password: string) {
    const session = await this.request<Session>('/api/v1/session', {
      method: 'POST', body: JSON.stringify({ login, password }),
    });
    this.setCSRFToken(session.csrfToken);
    return session;
  }

  async currentSession() {
    const session = await this.request<Session>('/api/v1/session');
    this.setCSRFToken(session.csrfToken);
    return session;
  }

  async logout() {
    await this.request<void>('/api/v1/session', { method: 'DELETE' }, true);
  }

  // singleSignOn says whether people can also sign in through an OpenID Connect provider.
  async singleSignOn() {
    return (await this.request<{ configured?: boolean }>('/api/v1/session/oidc')).configured === true;
  }

  // startSingleSignOn begins a sign-in and answers the provider's page to open.
  async startSingleSignOn() {
    const page = (await this.request<{ authorizationUrl?: string } | undefined>('/api/v1/session/oidc', { method: 'POST' }))?.authorizationUrl;
    if (!page || !/^https:\/\//i.test(page)) throw new ApiError(502, 'INVALID_RESPONSE', t('api.requestFailed'));
    return page;
  }

  listSessions() {
    return this.request<WebSessionPage>('/api/v1/sessions');
  }

  revokeSession(id: string) {
    return this.request<void>(`/api/v1/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }, true);
  }

  setHostname(hostname: string) {
    return this.request<{ hostname: string }>('/api/v1/system/hostname', {
      method: 'POST',
      body: JSON.stringify({ hostname }),
    }, true);
  }

  // factoryResetOffer is the DHCP server the management LAN comes back with unless chosen otherwise, null when only the
  // console can reset the box; the kernel arguments that go, null when unknown; and where the web interface answers
  // afterward.
  factoryResetOffer() {
    return this.request<{ dhcp: ManagementDhcp | null; droppedKernelArguments?: string[] | null; url?: string }>('/api/v1/system/factory-reset');
  }

  // factoryReset installs the box afresh and answers once it is about to restart, with where the web interface answers afterward; admin then signs in with
  // newPassword, on the management LAN with the DHCP server dhcp. password is the caller's own. The answer is undefined when its body did not arrive.
  factoryReset(password: string, newPassword: string, dhcp: ManagementDhcp) {
    return this.request<{ state: 'resetting'; url?: string } | undefined>('/api/v1/system/factory-reset', {
      method: 'POST',
      body: JSON.stringify({ password, newPassword, dhcp }),
    }, true);
  }

  applyConfigChanges(operations: ConfigBatchOperation[]) {
    return this.request<ConfigChangesResult>('/api/v1/config/changes', {
      method: 'POST',
      body: JSON.stringify({ operations }),
    }, true);
  }

  listUsers(cursor = '') {
    const query = new URLSearchParams({ limit: '100' });
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<User>>(`/api/v1/users?${query}`);
  }

  getUser(id: string) {
    return this.request<User>(`/api/v1/users/${encodeURIComponent(id)}`);
  }

  createUser(input: { login: string; displayName: string; kind: User['kind']; enabled: boolean; roleIds: string[]; expectedRevision: number }) {
    return this.request('/api/v1/users', {
      method: 'POST', headers: { 'Idempotency-Key': operationID() }, body: JSON.stringify(input),
    }, true);
  }

  updateUser(id: string, input: Partial<Pick<User, 'login' | 'displayName' | 'kind' | 'enabled' | 'roleIds'>> & { expectedRevision: number }) {
    return this.request(`/api/v1/users/${encodeURIComponent(id)}`, {
      method: 'PATCH', headers: { 'Idempotency-Key': operationID() }, body: JSON.stringify(input),
    }, true);
  }

  deleteUser(id: string, revision: number) {
    return this.request(`/api/v1/users/${encodeURIComponent(id)}`, {
      method: 'DELETE', headers: { 'Idempotency-Key': operationID(), 'If-Match': String(revision) },
    }, true);
  }

  changePassword(id: string, input: { currentPassword: string; newPassword: string; expectedRevision: number }) {
    return this.request(`/api/v1/users/${encodeURIComponent(id)}/password`, {
      method: 'PUT', headers: { 'Idempotency-Key': operationID() }, body: JSON.stringify(input),
    }, true);
  }

  liveRoles(cursor = '') {
    const query = new URLSearchParams({ limit: '100' });
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<Role>>(`/api/v1/roles?${query}`);
  }

  async allLiveRoles() {
    const roles: Role[] = [];
    let cursor = '';
    do {
      const page = await this.liveRoles(cursor);
      roles.push(...page.items);
      cursor = page.nextCursor ?? '';
    } while (cursor);
    return roles;
  }

  savedRoles() {
    return this.request<SavedList<Role>>('/api/v1/config/roles');
  }

  capabilities(cursor = '') {
    const query = new URLSearchParams({ limit: '100' });
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<string>>(`/api/v1/capabilities?${query}`);
  }

  createRole(role: Omit<Role, 'id' | 'builtIn'>) {
    return this.request<SavedObject<Role>>('/api/v1/config/roles', { method: 'POST', body: JSON.stringify(role) }, true);
  }

  updateRole(role: Role, version: string) {
    const value = { name: role.name, description: role.description ?? '', capabilities: role.capabilities };
    return this.request<SavedObject<Role>>(`/api/v1/config/roles/${encodeURIComponent(role.id)}`, {
      method: 'PUT', headers: { 'If-Match': `"${role.id}.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  deleteRole(id: string, version: string) {
    return this.request(`/api/v1/config/roles/${encodeURIComponent(id)}`, {
      method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  listApplies() {
    return this.request<Applies>('/api/v1/applies');
  }

  apply(savedVersion: string, confirmTimeoutSeconds: number) {
    return this.request<Apply>('/api/v1/applies', {
      method: 'POST', body: JSON.stringify({ savedVersion, confirmTimeoutSeconds }),
    }, true);
  }

  versions(limit: number, before = '') {
    const query = new URLSearchParams({ limit: String(limit) });
    if (before) query.set('before', before);
    return this.request<History>(`/api/v1/versions?${query}`);
  }

  version(id: string) {
    return this.request<VersionDetail>(`/api/v1/versions/${encodeURIComponent(id)}`);
  }

  async previewNetwork(savedVersion = '') {
    const query = savedVersion ? `?${new URLSearchParams({ savedVersion })}` : '';
    const preview = await this.request<Preview>(`/api/v1/preview/network${query}`);
    return { ...preview, findings: preview.findings.map(localized) };
  }

  links() {
    return this.request<{ items: LinkStatus[] }>('/api/v1/status/links');
  }

  usage() {
    return this.request<Usage>('/api/v1/status/usage');
  }

  // since is the time of the newest reading held, as the box wrote it: only what came after is sent.
  traffic(since?: string) {
    return this.request<Traffic>(`/api/v1/status/traffic${since ? `?${new URLSearchParams({ since })}` : ''}`);
  }

  system() {
    return this.request<SystemInfo>('/api/v1/status/system');
  }

  prefixes() {
    return this.request<PrefixView>('/api/v1/status/prefixes');
  }

  leases() {
    return this.request<LeaseView>('/api/v1/status/leases');
  }

  connections(filter: string) {
    return this.request<ConnectionList>(`/api/v1/status/connections?${new URLSearchParams({ filter })}`);
  }

  lldpNeighbors() {
    return this.request<{ items: LldpNeighbor[] }>('/api/v1/status/lldp');
  }

  deviceOffloads() {
    return this.request<{ items: DeviceOffloads[] }>('/api/v1/status/offloads');
  }

  // An answer that broke off is an error: a save on top of it would erase what the box holds.
  async preferences() {
    const preferences = await this.request<Preferences | undefined>('/api/v1/session/preferences');
    if (!preferences) throw new ApiError(502, 'INVALID_RESPONSE', t('api.requestFailed'));
    return preferences;
  }

  savePreferences(preferences: Preferences) {
    return this.request<Preferences>('/api/v1/session/preferences', { method: 'PUT', body: JSON.stringify(preferences) }, true);
  }

  async config() {
    const snapshot = await this.request<Snapshot>('/api/v1/config');
    return { ...snapshot, value: { ...snapshot.value, segments: snapshot.value.segments.map(readSegment) } };
  }

  // One saved object with its version, for a change guarded against someone else's.
  configObject<T>(collection: string, id: string) {
    return this.request<SavedObject<T>>(`/api/v1/config/${collection}/${encodeURIComponent(id)}`);
  }

  aliases<K extends keyof AliasKinds>(kind: K) {
    return this.request<SavedList<AliasKinds[K]>>(`/api/v1/config/aliases/${kind}`);
  }

  searchAliases(params: AliasSearchParams, signal?: AbortSignal) {
    const query = new URLSearchParams({ type: params.type });
    if (params.q !== undefined && params.q !== '') query.set('q', params.q);
    if (params.kind) query.set('kind', params.kind);
    if (params.family) query.set('family', params.family);
    if (params.excludeGroups) query.set('excludeGroups', 'true');
    if (params.lists) query.set('lists', 'true');
    if (params.exclude) query.set('exclude', params.exclude);
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    return this.request<AliasSearchResponse>(`/api/v1/config/aliases/search?${query.toString()}`, signal ? { signal } : {});
  }

  // An unset singleton answers a null value at version 0, the version its first save names.
  async singleton<T>(path: string): Promise<SavedObject<T> | null> {
    const saved = await this.request<SavedObject<T | null>>(path);
    return saved.value == null ? null : saved as SavedObject<T>;
  }

  // An object is saved whole: created without a saved one, and otherwise replaced against its version.
  private save<T extends { id: string }, W = Omit<T, 'id'>>(path: string, value: W, saved?: SavedObject<T>) {
    if (!saved) return this.request<SavedObject<T>>(path, { method: 'POST', body: JSON.stringify(value) }, true);
    return this.request<SavedObject<T>>(`${path}/${encodeURIComponent(saved.value.id)}`, {
      method: 'PUT', headers: { 'If-Match': `"${saved.value.id}.${saved.version}"` }, body: JSON.stringify(value),
    }, true);
  }

  saveAlias<K extends keyof AliasKinds>(kind: K, alias: Omit<AliasKinds[K], 'id'>, saved?: SavedObject<AliasKinds[K]>) {
    return this.save(`/api/v1/config/aliases/${kind}`, alias, saved);
  }

  deleteAlias(kind: keyof AliasKinds, id: string, version: string) {
    return this.request(`/api/v1/config/aliases/${kind}/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  dynamicAliasStatus() {
    return this.request<{ items: DynamicAliasStatus[] }>('/api/v1/aliases/addresses/status');
  }

  refreshDynamicAlias(id: string) {
    return this.request<{ request?: string } | undefined>(`/api/v1/aliases/addresses/${encodeURIComponent(id)}/refresh`, { method: 'POST' }, true);
  }

  zones() {
    return this.request<SavedList<Zone>>('/api/v1/config/zones');
  }

  async segments() {
    const list = await this.request<SavedList<Segment>>('/api/v1/config/segments');
    return { ...list, items: list.items.map((item) => ({ ...item, value: readSegment(item.value) })) };
  }

  saveZone(zone: Omit<Zone, 'id'>, saved?: SavedObject<Zone>) {
    return this.save('/api/v1/config/zones', zone, saved);
  }

  deleteZone(id: string, version: string) {
    return this.request(`/api/v1/config/zones/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  virtualAddresses() {
    return this.request<SavedList<VirtualAddress>>('/api/v1/config/virtualAddresses');
  }

  saveVirtualAddress(vip: Omit<VirtualAddress, 'id'>, saved?: SavedObject<VirtualAddress>) {
    return this.save('/api/v1/config/virtualAddresses', vip, saved);
  }

  deleteVirtualAddress(id: string, version: string) {
    return this.request(`/api/v1/config/virtualAddresses/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  routes() {
    return this.request<SavedList<StaticRoute>>('/api/v1/config/routes');
  }

  saveRoute(route: Omit<StaticRoute, 'id'>, saved?: SavedObject<StaticRoute>) {
    return this.save('/api/v1/config/routes', route, saved);
  }

  deleteRoute(id: string, version: string) {
    return this.request(`/api/v1/config/routes/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  notificationChannels() {
    return this.request<SavedList<NotificationChannel>>('/api/v1/config/notifications/channels');
  }

  notificationChannel(id: string) {
    return this.request<SavedObject<NotificationChannel>>(`/api/v1/config/notifications/channels/${encodeURIComponent(id)}`);
  }

  saveNotificationChannel(channel: NotificationChannelWrite, saved?: SavedObject<NotificationChannel>) {
    return this.save('/api/v1/config/notifications/channels', channel, saved);
  }

  deleteNotificationChannel(id: string, version: string) {
    return this.request(`/api/v1/config/notifications/channels/${encodeURIComponent(id)}`, {
      method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  testNotificationChannel(id: string) {
    return this.request<{ job: string }>(`/api/v1/notifications/channels/${encodeURIComponent(id)}/test`, { method: 'POST' }, true);
  }

  rules() {
    return this.request<OrderedList<Rule>>('/api/v1/config/rules');
  }

  // A new rule goes to the end of the list.
  saveRule(rule: Omit<Rule, 'id'>, saved?: SavedObject<Rule>) {
    return this.save('/api/v1/config/rules', rule, saved);
  }

  deleteRule(id: string, version: string) {
    return this.request(`/api/v1/config/rules/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  // The whole order, every rule once, guarded by the list's version: a 412 means someone else reordered.
  orderRules(ids: string[], version: string) {
    return this.request('/api/v1/config/rules/order', { method: 'PUT', headers: { 'If-Match': `"order.${version}"` }, body: JSON.stringify(ids) }, true);
  }

  pfbLists() {
    return this.request<OrderedList<PfbIPList>>('/api/v1/config/pfblockerng/ipLists');
  }

  // A new list goes to the end of the order. Feeds added with it are saved first, all or nothing.
  savePfbList(list: Omit<PfbIPList, 'id'>, saved?: SavedObject<PfbIPList>, added: PfbFeed[] = []): Promise<unknown> {
    if (added.length === 0) return this.save('/api/v1/config/pfblockerng/ipLists', list, saved);
    return this.applyConfigChanges([...added.map((feed): ConfigBatchOperation => ({ op: 'create', collection: 'pfblockerng.ipFeeds', value: { ...feed } })), pfbListOperation(list, saved)]);
  }

  pfbUsers() {
    return this.request<SavedList<PfbUser>>('/api/v1/config/pfblockerng/users');
  }

  // savePfbUser saves a user with the groups that change: one that has the user loses it, another takes it. All or nothing.
  savePfbUser(user: Omit<PfbUser, 'id'>, saved: SavedObject<PfbUser> | undefined, groups: Array<SavedObject<PfbUserGroup>>) {
    const localId = 'user';
    const own = saved?.value.id ?? `@${localId}`;
    return this.applyConfigChanges([
      saved ? { op: 'replace', collection: 'pfblockerng.users', id: saved.value.id, expectedVersion: saved.version, value: { ...user } } : { op: 'create', collection: 'pfblockerng.users', localId, value: { ...user } },
      ...groups.map(({ version, value: { id, ...group } }): ConfigBatchOperation => (
        { op: 'replace', collection: 'pfblockerng.userGroups', id, expectedVersion: version, value: { ...group, users: group.users?.includes(own) ? group.users.filter((other) => other !== own) : [...(group.users ?? []), own] } })),
    ]);
  }

  deletePfbUser(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/users/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  pfbUserGroups() {
    return this.request<SavedList<PfbUserGroup>>('/api/v1/config/pfblockerng/userGroups');
  }

  savePfbUserGroup(group: Omit<PfbUserGroup, 'id'>, saved?: SavedObject<PfbUserGroup>) {
    return this.save('/api/v1/config/pfblockerng/userGroups', group, saved);
  }

  deletePfbUserGroup(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/userGroups/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  pfbPolicies() {
    return this.request<OrderedList<PfbPolicy>>('/api/v1/config/pfblockerng/policies');
  }

  savePfbPolicy(policy: Omit<PfbPolicy, 'id'>, saved?: SavedObject<PfbPolicy>) {
    return this.save('/api/v1/config/pfblockerng/policies', policy, saved);
  }

  deletePfbPolicy(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/policies/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  orderPfbPolicies(ids: string[], version: string) {
    return this.request('/api/v1/config/pfblockerng/policies/order', { method: 'PUT', headers: { 'If-Match': `"order.${version}"` }, body: JSON.stringify(ids) }, true);
  }

  pfbFeeds() {
    return this.request<SavedList<PfbFeed>>('/api/v1/config/pfblockerng/ipFeeds');
  }

  // savePfbFeed saves a feed with the lists that take or leave it, all or nothing.
  savePfbFeed({ id, ...feed }: PfbFeed, saved: SavedObject<PfbFeed> | undefined, lists: Array<SavedObject<PfbIPList>>) {
    return this.applyConfigChanges([
      saved ? { op: 'replace', collection: 'pfblockerng.ipFeeds', id, expectedVersion: saved.version, value: feed } : { op: 'create', collection: 'pfblockerng.ipFeeds', value: { id, ...feed } },
      ...lists.map((l) => pfbListOperation(l.value, l)),
    ]);
  }

  deletePfbFeed(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/ipFeeds/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  deletePfbList(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/ipLists/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  // The whole order, every list of both families once, guarded by the order's version.
  orderPfbLists(ids: string[], version: string) {
    return this.request('/api/v1/config/pfblockerng/ipLists/order', { method: 'PUT', headers: { 'If-Match': `"order.${version}"` }, body: JSON.stringify(ids) }, true);
  }

  pfbScripts() {
    return this.request<SavedList<PfbScript>>('/api/v1/config/pfblockerng/scripts');
  }

  savePfbScript(script: Omit<PfbScript, 'id'>, saved?: SavedObject<PfbScript>) {
    return this.save('/api/v1/config/pfblockerng/scripts', script, saved);
  }

  deletePfbScript(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/scripts/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  pfbCredentials() {
    return this.request<SavedList<PfbCredentials>>('/api/v1/config/pfblockerng/credentials');
  }

  savePfbCredentials(credentials: PfbCredentialsWrite, saved?: SavedObject<PfbCredentials>) {
    return this.save('/api/v1/config/pfblockerng/credentials', credentials, saved);
  }

  deletePfbCredentials(id: string, version: string) {
    return this.request(`/api/v1/config/pfblockerng/credentials/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  pfbSettings() {
    return this.singleton<PfbIPSettings>('/api/v1/config/pfblockerng/ipSettings');
  }

  savePfbSettings(value: PfbIPSettingsWrite, version: string) {
    return this.request<SavedObject<PfbIPSettings>>('/api/v1/config/pfblockerng/ipSettings', {
      method: 'PUT', headers: { 'If-Match': `"pfblockerng.ipSettings.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  // pfbCatalog is the catalog of known feeds with its texts, {"i18n": key}, in the page's language.
  async pfbCatalog() {
    return addonTexts(await this.request<PfbCatalog>(`/api/v1/pfblockerng/catalog?locale=${locale}`));
  }

  // pfbUseCatalog puts the newer catalog that waits to use.
  pfbUseCatalog(version: string) {
    return this.request<{ version: string }>('/api/v1/pfblockerng/catalog', { method: 'POST', body: JSON.stringify({ version }) }, true);
  }

  // pfbCountries are the countries a list can hold.
  async pfbCountries() {
    return (await this.request<{ countries: PfbCountry[] }>('/api/v1/pfblockerng/countries')).countries ?? [];
  }

  pfbStatus() {
    return this.request<PfbStatus>('/api/v1/pfblockerng/status');
  }

  pfbUpdateNow(forced?: PfbForced) {
    const body = forced && JSON.stringify(forced === 'parse' ? { forceParse: true } : { forceDownload: forced });
    return this.request<void>('/api/v1/pfblockerng/update', { method: 'POST', body }, true);
  }

  // pfbAddress is what pfBlockerNG's Core says now of one address.
  pfbAddress(address: string) {
    return this.request<PfbAddress>(`/api/v1/pfblockerng/addresses/${encodeURIComponent(address)}`);
  }

  pfbUnlocks() {
    return this.request<PfbUnlocks>('/api/v1/pfblockerng/unlocks');
  }

  pfbUnlock(address: string, duration: PfbUnlockDuration) {
    return this.request<{ queued: boolean }>('/api/v1/pfblockerng/unlocks', { method: 'POST', body: JSON.stringify({ address, duration }) }, true);
  }

  pfbBlockAgain(address: string) {
    return this.request<{ queued: boolean }>(`/api/v1/pfblockerng/unlocks/${encodeURIComponent(address)}`, { method: 'DELETE' }, true);
  }

  outboundNat() {
    return this.singleton<OutboundNat>('/api/v1/config/nat/outbound');
  }

  saveOutboundNat(value: OutboundNat, version: string) {
    return this.request<SavedObject<OutboundNat>>('/api/v1/config/nat/outbound', {
      method: 'PUT', headers: { 'If-Match': `"nat.outbound.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  portForwards() {
    return this.request<OrderedList<PortForward>>('/api/v1/config/nat/port-forwards');
  }

  savePortForward(entry: Omit<PortForward, 'id'>, saved?: SavedObject<PortForward>) {
    return this.save('/api/v1/config/nat/port-forwards', entry, saved);
  }

  deletePortForward(id: string, version: string) {
    return this.request(`/api/v1/config/nat/port-forwards/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  orderPortForwards(ids: string[], version: string) {
    return this.request('/api/v1/config/nat/port-forwards/order', { method: 'PUT', headers: { 'If-Match': `"order.${version}"` }, body: JSON.stringify(ids) }, true);
  }

  oneToOneNats() {
    return this.request<OrderedList<OneToOneNat>>('/api/v1/config/nat/one-to-one');
  }

  saveOneToOneNat(entry: Omit<OneToOneNat, 'id'>, saved?: SavedObject<OneToOneNat>) {
    return this.save('/api/v1/config/nat/one-to-one', entry, saved);
  }

  deleteOneToOneNat(id: string, version: string) {
    return this.request(`/api/v1/config/nat/one-to-one/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  orderOneToOneNats(ids: string[], version: string) {
    return this.request('/api/v1/config/nat/one-to-one/order', { method: 'PUT', headers: { 'If-Match': `"order.${version}"` }, body: JSON.stringify(ids) }, true);
  }

  saveDhcp4(entry: Omit<Dhcp4Entry, 'id'>, saved?: SavedObject<Dhcp4Entry>) {
    return this.save('/api/v1/config/dhcp', entry, saved);
  }

  deleteDhcp4(id: string, version: string) {
    return this.request(`/api/v1/config/dhcp/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  saveDhcp6(entry: Omit<Dhcp6Entry, 'id'>, saved?: SavedObject<Dhcp6Entry>) {
    return this.save('/api/v1/config/dhcp6', entry, saved);
  }

  deleteDhcp6(id: string, version: string) {
    return this.request(`/api/v1/config/dhcp6/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  management() {
    return this.singleton<ManagementConfig>('/api/v1/config/management');
  }

  saveManagement(value: ManagementConfig, version: string) {
    return this.request<SavedObject<ManagementConfig>>('/api/v1/config/management', {
      method: 'PUT', headers: { 'If-Match': `"management.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  dns() {
    return this.singleton<DnsService>('/api/v1/config/dns');
  }

  checkObliviousDns(host: string, relay: string) {
    return this.request<{ works: boolean; reason?: EngineMessage }>('/api/v1/pfblockerng/upstream-check', {
      method: 'POST', body: JSON.stringify({ host, relay }),
    }, true);
  }

  saveDns(value: DnsService, version: string) {
    return this.request<SavedObject<DnsService>>('/api/v1/config/dns', {
      method: 'PUT', headers: { 'If-Match': `"dns.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  deleteDns(version: string) {
    return this.request('/api/v1/config/dns', { method: 'DELETE', headers: { 'If-Match': `"dns.${version}"` } }, true);
  }

  schedules() {
    return this.request<SavedList<Schedule>>('/api/v1/config/schedules');
  }

  saveSchedule(schedule: Omit<Schedule, 'id'>, saved?: SavedObject<Schedule>) {
    return this.save('/api/v1/config/schedules', schedule, saved);
  }

  deleteSchedule(id: string, version: string) {
    return this.request(`/api/v1/config/schedules/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  clock() {
    return this.singleton<Clock>('/api/v1/config/clock');
  }

  saveClock(value: Clock, version: string) {
    return this.request<SavedObject<Clock>>('/api/v1/config/clock', { method: 'PUT', headers: { 'If-Match': `"clock.${version}"` }, body: JSON.stringify(value) }, true);
  }

  upnp() {
    return this.singleton<UpnpService>('/api/v1/config/upnp');
  }

  saveUpnp(value: UpnpService, version: string) {
    return this.request<SavedObject<UpnpService>>('/api/v1/config/upnp', {
      method: 'PUT', headers: { 'If-Match': `"upnp.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  systemSettings() {
    return this.singleton<SystemSettings>('/api/v1/config/system');
  }

  saveSystemSettings(value: SystemSettings, version: string) {
    return this.request<SavedObject<SystemSettings>>('/api/v1/config/system', {
      method: 'PUT', headers: { 'If-Match': `"system.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  // How many saved versions keeping keepSavedVersions would remove now.
  retentionRemovals(keepSavedVersions: number) {
    return this.request<{ removes: number }>(`/api/v1/versions/retention?${new URLSearchParams({ keepSavedVersions: String(keepSavedVersions) })}`);
  }

  metrics() {
    return this.singleton<MetricsService>('/api/v1/config/metrics');
  }

  saveMetrics(value: MetricsServiceWrite, version: string) {
    return this.request<SavedObject<MetricsService>>('/api/v1/config/metrics', {
      method: 'PUT', headers: { 'If-Match': `"metrics.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  oidc() {
    return this.singleton<OidcSettings>('/api/v1/config/oidc');
  }

  saveOidc(value: OidcSettingsWrite, version: string) {
    return this.request<SavedObject<OidcSettings>>('/api/v1/config/oidc', {
      method: 'PUT', headers: { 'If-Match': `"oidc.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  deleteOidc(version: string) {
    return this.request('/api/v1/config/oidc', { method: 'DELETE', headers: { 'If-Match': `"oidc.${version}"` } }, true);
  }

  logs(source: LogSource, since?: string, cursor = '', filters = '') {
    const query = new URLSearchParams([['source', source], ...new URLSearchParams(filters)]);
    if (since) query.set('since', since);
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<LogEntry>>(`/api/v1/logs?${query}`);
  }

  logSettings() {
    return this.singleton<LogSettings>('/api/v1/config/logs');
  }

  saveLogSettings(value: LogSettings, version: string) {
    return this.request<SavedObject<LogSettings>>('/api/v1/config/logs', {
      method: 'PUT', headers: { 'If-Match': `"logs.${version}"` }, body: JSON.stringify(value),
    }, true);
  }

  ruleCounters() {
    return this.request<FirewallCounters>('/api/v1/status/rule-counters');
  }

  upnpStatus() {
    return this.request<UpnpStatus>('/api/v1/status/upnp');
  }

  clearUpnpMappings() {
    return this.request<{ ok: boolean }>('/api/v1/upnp/mappings/clear', { method: 'POST' }, true);
  }

  ddnsEntries() {
    return this.request<SavedList<DdnsEntry>>('/api/v1/config/ddns');
  }

  saveDdnsEntry(entry: DdnsEntryWrite, saved?: SavedObject<DdnsEntry>) {
    return this.save('/api/v1/config/ddns', entry, saved);
  }

  deleteDdnsEntry(id: string, version: string) {
    return this.request<void>(`/api/v1/config/ddns/${encodeURIComponent(id)}`, { method: 'DELETE', headers: { 'If-Match': `"${id}.${version}"` } }, true);
  }

  ddnsStatus() {
    return this.request<DdnsStatus>('/api/v1/status/ddns');
  }

  // A second ask within 10 seconds of the entry's last one gets 429 with Retry-After.
  updateDdnsEntry(id: string) {
    return this.request<{ ok: boolean }>(`/api/v1/ddns/${encodeURIComponent(id)}/update`, { method: 'POST' }, true);
  }

  // The head's questions after an upgrade, with the choices given so far. It saves nothing.
  upgradePreview(choices: Record<string, string> = {}) {
    return this.request<UpgradeView>('/api/v1/config/upgrade/preview', { method: 'POST', body: JSON.stringify({ choices }) }, true);
  }

  // Evaluates a hypothetical packet or domain in the engine using fwsim and pfBlockerNG Core. Saves nothing.
  simulateTraffic(req: TrafficSimulateRequest) {
    return this.request<TrafficSimulateResponse>('/api/v1/traffic/simulate', {
      method: 'POST',
      body: JSON.stringify(req),
      signal: AbortSignal.timeout(readTimeoutMilliseconds),
    }, true);
  }

  // Answers every question of the head the questions came from and saves the result.
  finishUpgrade(choices: Record<string, string>, expectedSavedVersion: string) {
    return this.request<{ savedVersion: string }>('/api/v1/config/upgrade', { method: 'POST', body: JSON.stringify({ choices, expectedSavedVersion }) }, true);
  }

  // The change that a confirmation is for may have cut its connection, which the browser can take minutes to notice: longer
  // than the time left to confirm. So this waits ten seconds only. The request goes on, as the engine may just be slow, and
  // a second one does no harm.
  async finishApply(id: string, action: 'confirmation' | 'rollback') {
    const answer = this.request<Apply>(`/api/v1/applies/${encodeURIComponent(id)}/${action}`, { method: 'POST' }, true);
    if (action === 'rollback') return answer;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const limit = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new ApiError(0, 'DISCONNECTED', t('api.disconnected'))), 10_000);
    });
    return Promise.race([answer, limit]).finally(() => clearTimeout(timer));
  }

  listTokens(accountId: string, cursor = '') {
    const query = new URLSearchParams({ accountId, limit: '50' });
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<Token>>(`/api/v1/tokens?${query}`);
  }

  createToken(input: { accountId: string; name: string; scope: string[]; expiresAt?: string; noExpiry: boolean; revokeOnPasswordChange?: boolean; password?: string }) {
    return this.request<TokenIssueResponse>('/api/v1/tokens', {
      method: 'POST', headers: { 'Idempotency-Key': operationID() }, body: JSON.stringify(input),
    }, true);
  }

  revokeToken(selector: string) {
    return this.request(`/api/v1/tokens/${encodeURIComponent(selector)}`, {
      method: 'DELETE', headers: { 'Idempotency-Key': operationID() },
    }, true);
  }

  // Newest first; the cursor pages towards older events.
  listAudit(cursor = '', limit = 100) {
    const query = new URLSearchParams({ order: 'desc', limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    return this.request<Page<AuditEvent>>(`/api/v1/audit/events?${query}`);
  }

  async exportAudit(cursor = '', limit = 100, order: 'asc' | 'desc' = 'desc'): Promise<AuditExportDownload> {
    const query = new URLSearchParams({ order, limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    const { blob, headers } = await this.requestBlob(`/api/v1/audit/export?${query}`, {}, false, 'application/json');
    return {
      blob,
      filename: filenameFromDisposition(headers.get('Content-Disposition'), 'andaru-audit.json'),
    };
  }

  updateStatus() {
    return this.request<UpdateStatus>('/api/v1/system/update');
  }

  checkUpdate() {
    return this.request<UpdateStatus>('/api/v1/system/update/check', { method: 'POST' }, true);
  }

  stageUpdate() {
    return this.request<UpdateStatus>('/api/v1/system/update/stage', { method: 'POST' }, true);
  }

  rollbackUpdate() {
    return this.request<UpdateStatus>('/api/v1/system/update/rollback', { method: 'POST' }, true);
  }

  rebootSystem() {
    return this.request<{ rebooting: boolean }>('/api/v1/system/update/reboot', { method: 'POST' }, true);
  }

  notifications() {
    return this.request<NotificationList>('/api/v1/notifications');
  }

  dismissNotification(id: number) {
    return this.request<void>(`/api/v1/notifications/${id}/dismiss`, { method: 'POST' }, true);
  }

  // Add-on texts arrive as keys, with the catalogs to resolve them: each list item's and manifest's own.
  async addons() {
    const list = await this.request<AddonListResponse>('/api/v1/addons');
    // Only the description and the metrics' titles: saved settings are the user's own values, whatever their shape.
    return {
      ...list,
      items: list.items.map((item) => ({ ...item, description: addonTexts(item.description, item.i18n), metrics: addonTexts(item.metrics, item.i18n) })),
    };
  }

  addonCatalog() {
    return this.request<AddonCatalogStatus>('/api/v1/addons/catalog');
  }

  refreshAddonCatalog() {
    return this.request<AddonCatalogStatus>('/api/v1/addons/catalog/refresh', { method: 'POST' }, true);
  }

  async addon(slug: string) {
    const detail = await this.request<AddonDetailResponse>(`/api/v1/addons/${encodeURIComponent(slug)}`);
    // The manifest's parts, by its catalogs; never the saved settings, which are the user's own values.
    const { description, manifest, webui, deprecations, update } = addonTexts({
      description: detail.description, i18n: detail.manifest.i18n, manifest: detail.manifest, webui: detail.webui,
      deprecations: detail.deprecations, update: detail.update && { manifest: detail.update.manifest },
    });
    return { ...detail, description, manifest, webui, deprecations, update: detail.update && { ...detail.update, manifest: update?.manifest } };
  }

  // stageAddon stages the add-on's own manifest's image, or with manifest the catalog's newer entry's for an update.
  stageAddon(slug: string, manifest?: string) {
    const query = manifest ? `?manifest=${encodeURIComponent(manifest)}` : '';
    return this.request<AddonStagedView>(`/api/v1/addons/${encodeURIComponent(slug)}/stage${query}`, { method: 'POST' }, true);
  }

  unstageAddon(slug: string) {
    return this.request<void>(`/api/v1/addons/${encodeURIComponent(slug)}/stage`, { method: 'DELETE' }, true);
  }

  controlAddon(slug: string, action: 'start' | 'stop' | 'restart') {
    return this.request<AddonRuntimeView>(`/api/v1/addons/${encodeURIComponent(slug)}/${action}`, { method: 'POST' }, true);
  }

  addonChangelog(slug: string) {
    return this.request<{ markdown: string }>(`/api/v1/addons/${encodeURIComponent(slug)}/changelog`);
  }

  addonLogs(slug: string, name: string, options: { lines?: number; cursor?: string } = {}) {
    const query = new URLSearchParams();
    if (options.lines !== undefined) query.set('lines', String(options.lines));
    if (options.cursor) query.set('cursor', options.cursor);
    const suffix = query.toString() ? `?${query.toString()}` : '';
    return this.request<AddonLogsResponse>(`/api/v1/addons/${encodeURIComponent(slug)}/logs/${encodeURIComponent(name)}${suffix}`);
  }

  addonConfig(id: string) {
    return this.configObject<AddonSavedEntry>('addons', id);
  }

  // createAddonConfig installs the add-on. manifest is the catalog entry the administrator saw, and grants those of
  // its grants they confirmed: the server refuses another entry, and a grant that is not confirmed.
  createAddonConfig(entry: AddonSavedEntry, manifest?: string, grants: AddonGrant[] = []) {
    return this.request<SavedObject<AddonSavedEntry>>(`/api/v1/config/addons${confirmedQuery(manifest, grants)}`, {
      method: 'POST',
      body: JSON.stringify(entry),
    }, true);
  }

  // replaceAddonConfig with manifest also moves the add-on to that catalog entry, with grants as createAddonConfig.
  replaceAddonConfig(id: string, entry: AddonSavedEntry, version: string, manifest?: string, grants: AddonGrant[] = []) {
    return this.request<SavedObject<AddonSavedEntry>>(`/api/v1/config/addons/${encodeURIComponent(id)}${confirmedQuery(manifest, grants)}`, {
      method: 'PUT',
      headers: { 'If-Match': `"${id}.${version}"` },
      body: JSON.stringify(entry),
    }, true);
  }

  // deleteAddonConfig uninstalls the add-on, keeping or deleting its settings and secrets.
  deleteAddonConfig(id: string, version: string, settings: AddonSettingsChoice) {
    return this.request<void>(`/api/v1/config/addons/${encodeURIComponent(id)}?settings=${settings}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  pkiCAs() {
    return this.request<SavedList<PKICA>>('/api/v1/config/pki/cas');
  }

  pkiCertificates() {
    return this.request<SavedList<PKICertificate>>('/api/v1/config/pki/certificates');
  }

  pkiTlsCryptKeys() {
    return this.request<SavedList<TlsCryptKey>>('/api/v1/config/pki/tls-crypt-keys');
  }

  generatePkiCA(body: GenerateCARequest) {
    return this.request<SavedObject<PKICA>>('/api/v1/pki/cas/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  generatePkiCertificate(body: GenerateCertificateRequest) {
    return this.request<SavedObject<PKICertificate>>('/api/v1/pki/certificates/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  importPkiCertificate(body: ImportCertificateRequest) {
    return this.request<SavedObject<PKICertificate>>('/api/v1/pki/certificates/import', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  importPkiCA(body: ImportCARequest) {
    return this.request<SavedObject<PKICA>>('/api/v1/pki/cas/import', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  generatePkiTlsCryptKey(body: GenerateTlsCryptKeyRequest) {
    return this.request<SavedObject<TlsCryptKey>>('/api/v1/pki/tls-crypt-keys/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  importPkiTlsCryptKey(body: ImportTlsCryptKeyRequest) {
    return this.request<SavedObject<TlsCryptKey>>('/api/v1/pki/tls-crypt-keys/import', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  revokePkiCertificate(id: string, version: string) {
    return this.request<SavedObject<PKICA>>(`/api/v1/pki/certificates/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  deletePkiCA(id: string, version: string) {
    return this.request<void>(`/api/v1/config/pki/cas/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  deletePkiCertificate(id: string, version: string) {
    return this.request<void>(`/api/v1/config/pki/certificates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  deletePkiTlsCryptKey(id: string, version: string) {
    return this.request<void>(`/api/v1/config/pki/tls-crypt-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  async downloadPkiCAPem(id: string): Promise<PemDownload> {
    const { blob, headers } = await this.requestBlob(
      `/api/v1/pki/cas/${encodeURIComponent(id)}/pem`,
      {},
      false,
      'application/x-pem-file',
    );
    return {
      blob,
      filename: filenameFromDisposition(headers.get('Content-Disposition'), `${id}.pem`),
    };
  }

  async downloadPkiCertificatePem(id: string): Promise<PemDownload> {
    const { blob, headers } = await this.requestBlob(
      `/api/v1/pki/certificates/${encodeURIComponent(id)}/pem`,
      {},
      false,
      'application/x-pem-file',
    );
    return {
      blob,
      filename: filenameFromDisposition(headers.get('Content-Disposition'), `${id}.pem`),
    };
  }

  acmeAccounts() {
    return this.request<SavedList<AcmeAccount>>('/api/v1/config/acme/accounts');
  }

  createAcmeAccount(body: AcmeAccountWrite) {
    return this.request<SavedObject<AcmeAccount>>('/api/v1/config/acme/accounts', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  replaceAcmeAccount(id: string, body: AcmeAccountWrite, version: string) {
    return this.request<SavedObject<AcmeAccount>>(`/api/v1/config/acme/accounts/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'If-Match': `"${id}.${version}"` },
      body: JSON.stringify(body),
    }, true);
  }

  deleteAcmeAccount(id: string, version: string) {
    return this.request<void>(`/api/v1/config/acme/accounts/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  acmeOrders() {
    return this.request<SavedList<AcmeOrder>>('/api/v1/config/acme/orders');
  }

  createAcmeOrder(body: AcmeOrderWrite) {
    return this.request<SavedObject<AcmeOrder>>('/api/v1/config/acme/orders', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  replaceAcmeOrder(id: string, body: AcmeOrderWrite, version: string) {
    return this.request<SavedObject<AcmeOrder>>(`/api/v1/config/acme/orders/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'If-Match': `"${id}.${version}"` },
      body: JSON.stringify(body),
    }, true);
  }

  deleteAcmeOrder(id: string, version: string) {
    return this.request<void>(`/api/v1/config/acme/orders/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  acmeStatus() {
    return this.request<AcmeStatusResponse>('/api/v1/status/acme');
  }

  renewAcmeOrder(id: string) {
    return this.request<AcmeTriggerResponse>(`/api/v1/acme/orders/${encodeURIComponent(id)}/renew`, {
      method: 'POST',
    }, true);
  }

  testStagingAcmeOrder(id: string) {
    return this.request<AcmeTriggerResponse>(`/api/v1/acme/orders/${encodeURIComponent(id)}/test-staging`, {
      method: 'POST',
    }, true);
  }

  wireguardInterfaces() {
    return this.request<SavedList<WireGuardInterface>>('/api/v1/config/vpn/wireguard');
  }

  saveWireguardInterface(entry: WireGuardInterfaceWrite, saved?: SavedObject<WireGuardInterface>) {
    return this.save('/api/v1/config/vpn/wireguard', entry, saved);
  }

  deleteWireguardInterface(id: string, version: string) {
    return this.request<void>(`/api/v1/config/vpn/wireguard/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  wireguardStatus() {
    return this.request<WireGuardStatusResponse>('/api/v1/status/vpn/wireguard');
  }

  generateWireguardKeypair(includePsk = false) {
    return this.request<WireGuardKeypairResponse>('/api/v1/vpn/wireguard/keypair', {
      method: 'POST',
      body: JSON.stringify(includePsk ? { includePsk: true } : {}),
    }, true);
  }

  async wireguardPeerConfig(
    id: string,
    peerId: string,
    body: WireGuardPeerConfigRequest = {},
  ): Promise<{ text: string; filename: string }> {
    const { data, headers } = await this.requestRaw(
      `/api/v1/vpn/wireguard/${encodeURIComponent(id)}/peers/${encodeURIComponent(peerId)}/config`,
      { method: 'POST', body: JSON.stringify(body) },
      true,
      'text/plain',
      (res) => res.text(),
    );
    return {
      text: data,
      filename: filenameFromDisposition(headers.get('Content-Disposition'), `wireguard-${peerId}.conf`),
    };
  }

  ipsecConnections() {
    return this.request<SavedList<IPsecConnection>>('/api/v1/config/vpn/ipsec');
  }

  saveIpsecConnection(entry: IPsecConnectionWrite, saved?: SavedObject<IPsecConnection>) {
    return this.save('/api/v1/config/vpn/ipsec', entry, saved);
  }

  deleteIpsecConnection(id: string, version: string) {
    return this.request<void>(`/api/v1/config/vpn/ipsec/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  ipsecStatus() {
    return this.request<IPsecStatusResponse>('/api/v1/status/vpn/ipsec');
  }

  initiateIpsec(id: string) {
    return this.request<{ ok: boolean }>(`/api/v1/vpn/ipsec/${encodeURIComponent(id)}/initiate`, {
      method: 'POST',
    }, true);
  }

  terminateIpsec(id: string) {
    return this.request<{ ok: boolean }>(`/api/v1/vpn/ipsec/${encodeURIComponent(id)}/terminate`, {
      method: 'POST',
    }, true);
  }

  openvpnInstances() {
    return this.request<SavedList<OpenVPNInstance>>('/api/v1/config/vpn/openvpn');
  }

  saveOpenvpnInstance(entry: OpenVPNInstanceWrite, saved?: SavedObject<OpenVPNInstance>) {
    return this.save('/api/v1/config/vpn/openvpn', entry, saved);
  }

  deleteOpenvpnInstance(id: string, version: string) {
    return this.request<void>(`/api/v1/config/vpn/openvpn/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${id}.${version}"` },
    }, true);
  }

  openvpnStatus() {
    return this.request<OpenVPNStatusResponse>('/api/v1/status/vpn/openvpn');
  }

  disconnectOpenvpnClient(id: string, cid: string) {
    return this.request<{ ok: boolean }>(
      `/api/v1/vpn/openvpn/${encodeURIComponent(id)}/clients/${encodeURIComponent(cid)}/disconnect`,
      { method: 'POST' },
      true,
    );
  }

  previewOpenvpnProfile(profile: string) {
    return this.request<OpenVPNImportPreview>('/api/v1/vpn/openvpn/import-profile', {
      method: 'POST',
      body: JSON.stringify({ profile, preview: true }),
    }, true);
  }

  importOpenvpnProfile(body: OpenVPNImportRequest) {
    return this.request<SavedObject<OpenVPNInstance>>('/api/v1/vpn/openvpn/import-profile', {
      method: 'POST',
      body: JSON.stringify(body),
    }, true);
  }

  async openvpnClientProfile(id: string, body: OpenVPNProfileRequest): Promise<{ text: string; filename: string }> {
    const { data, headers } = await this.requestRaw(
      `/api/v1/vpn/openvpn/${encodeURIComponent(id)}/client-profile`,
      { method: 'POST', body: JSON.stringify(body) },
      true,
      'text/plain',
      (res) => res.text(),
    );
    return { text: data, filename: filenameFromDisposition(headers.get('Content-Disposition'), 'client.ovpn') };
  }

  private async requestRaw<T>(
    path: string,
    init: RequestInit,
    csrf: boolean,
    accept: string,
    read: (response: Response) => Promise<T>,
  ): Promise<{ data: T; headers: Headers }> {
    const { response, carried, callerSignal, signal, cleanup } = await this.send(path, init, csrf, accept);
    try {
      if (!response.ok) {
        let body: unknown;
        try {
          body = await response.json();
        } catch (err) {
          if (callerSignal?.aborted) {
            input ||= carried;
            throw err;
          }
          if (signal?.aborted) throw this.disconnectedError();
          body = undefined;
        }
        throw this.toApiError(response, body);
      }
      let data: T;
      try {
        data = await read(response);
      } catch (err) {
        if (callerSignal?.aborted) {
          input ||= carried;
          throw err;
        }
        throw this.disconnectedError();
      }
      return { data, headers: response.headers };
    } finally {
      cleanup();
    }
  }

  private async requestBlob(
    path: string,
    init: RequestInit,
    csrf: boolean,
    accept: string,
  ): Promise<{ blob: Blob; headers: Headers }> {
    const { data, headers } = await this.requestRaw(path, init, csrf, accept, (res) => res.blob());
    return { blob: data, headers };
  }

  async createBackup(options: BackupCreateOptions): Promise<BackupDownload> {
    const { blob, headers } = await this.requestBlob(
      '/api/v1/backups',
      { method: 'POST', body: JSON.stringify(options) },
      true,
      'application/zip, application/octet-stream, application/json',
    );
    const contentType = headers.get('Content-Type') ?? 'application/octet-stream';
    return {
      blob,
      encrypted: contentType.toLowerCase().startsWith('application/octet-stream'),
      savedVersion: headers.get('Andaru-Saved-Version') ?? '',
      identityRevision: headers.get('Andaru-Identity-Revision') ?? '',
      capturedAt: headers.get('Andaru-Captured-At') ?? '',
    };
  }

  syncStatus() {
    return this.request<SyncStatus>('/api/v1/sync');
  }

  saveSyncSettings(settings: { repositoryUrl: string; nodeName: string; hostKey?: string }) {
    return this.request<SyncStatus>('/api/v1/sync/settings', { method: 'PUT', body: JSON.stringify(settings) }, true);
  }

  // The answer shows in syncStatus as probe.
  probeSync() {
    return this.request<{ id: string }>('/api/v1/sync/probe', { method: 'POST' }, true);
  }

  generateSyncIdentity(password: string) {
    return this.request<{ recipient: string }>('/api/v1/sync/identity', { method: 'POST', body: JSON.stringify({ password }) }, true);
  }

  async exportSyncIdentity(password: string, passphrase: string): Promise<PemDownload> {
    const { blob, headers } = await this.requestBlob(
      '/api/v1/sync/identity/export',
      { method: 'POST', body: JSON.stringify({ password, passphrase }) },
      true,
      'application/octet-stream, application/json',
    );
    return { blob, filename: filenameFromDisposition(headers.get('Content-Disposition'), 'andaru-sync-identity.age') };
  }

  enableSync(password: string) {
    return this.request<SyncStatus>('/api/v1/sync/enable', { method: 'POST', body: JSON.stringify({ password }) }, true);
  }

  // A switch to standby answers the apply of the standby configuration, to confirm before its deadline.
  setSyncRole(role: SyncRole, password: string) {
    return this.request<SyncStatus & { apply?: Apply }>('/api/v1/sync/role', { method: 'PUT', body: JSON.stringify({ role, password }) }, true);
  }

  saveSyncSigners(allowedSigners: string[], password: string) {
    return this.request<SyncStatus>('/api/v1/sync/signers', { method: 'PUT', body: JSON.stringify({ allowedSigners, password }) }, true);
  }

  includeSyncNetplane(include: boolean, password: string) {
    return this.request<SyncStatus>('/api/v1/sync/netplane', { method: 'PUT', body: JSON.stringify({ include, password }) }, true);
  }

  // The answer shows in syncStatus as fetch.
  // join fetches for this node joining the repository rather than restoring from it.
  fetchSyncRestore(allowedSigners: string[], join = false) {
    return this.request<{ id: string }>('/api/v1/sync/restore/fetch', { method: 'POST', body: JSON.stringify({ allowedSigners, join }) }, true);
  }

  // identity is the identity file, base64; fetch is the ID of the fetch shown; mapping maps a join's segments, by ID,
  // onto the repository's.
  async previewSyncRestore(identity: string, passphrase: string, fetch: string, mapping?: Record<string, string>): Promise<SyncRestorePreview | SyncJoinMapping> {
    const preview = await this.request<SyncRestorePreview | SyncJoinMapping>('/api/v1/sync/restore/preview', { method: 'POST', body: JSON.stringify({ identity, passphrase, fetch, mapping }) }, true);
    if (preview.state === 'join-mapping') return preview;
    return { ...preview, hardwareFindings: preview.hardwareFindings.map(localized) };
  }

  restoreFromSync(options: {
    identity: string;
    passphrase: string;
    password: string;
    operationId: string;
    expectedSavedVersion?: string;
    expectedIdentityRevision: number;
    expectedHead: string;
    fetch: string; // the ID of the fetch the preview read
    mapping?: Record<string, string>;
  }) {
    return this.request<RestoreSavedResponse>('/api/v1/sync/restore', { method: 'POST', body: JSON.stringify(options) }, true);
  }

  disableSync() {
    return this.request<SyncStatus>('/api/v1/sync/disable', { method: 'POST' }, true);
  }

  // Removes the local repository and the sync identity, so the node can start over on a new repository.
  resetSync(password: string) {
    return this.request<SyncStatus>('/api/v1/sync/reset', { method: 'POST', body: JSON.stringify({ password }) }, true);
  }

  // The answer shows in syncStatus as pull, held and refused.
  pullSync() {
    return this.request<object>('/api/v1/sync/pull', { method: 'POST' }, true);
  }

  async syncImportPreview(): Promise<SyncImportPreview> {
    const preview = await this.request<SyncImportPreview>('/api/v1/sync/import/preview');
    return { ...preview, hardwareFindings: preview.hardwareFindings.map(localized) };
  }

  acceptSyncImport(options: { password: string; operationId: string; expectedSavedVersion?: string; expectedIdentityRevision: number; expectedHead: string }) {
    return this.request<RestoreSavedResponse>('/api/v1/sync/import', { method: 'POST', body: JSON.stringify(options) }, true);
  }

  keepSyncSettings(password: string, expectedHead: string) {
    return this.request<SyncStatus>('/api/v1/sync/keep', { method: 'POST', body: JSON.stringify({ password, expectedHead }) }, true);
  }

  // Confirms a head refused as a rewritten history; the head it then holds shows in syncStatus.
  confirmSyncHistory(head: string, password: string) {
    return this.request<object>('/api/v1/sync/history', { method: 'POST', body: JSON.stringify({ head, password }) }, true);
  }

  private postRestoreForm<T>(path: string, archive: Blob, options: Record<string, unknown>) {
    const body = new FormData();
    body.append('archive', archive);
    body.append('options', JSON.stringify(options));
    return this.request<T>(path, { method: 'POST', body }, true);
  }

  inspectBackup(archive: Blob, passphrase?: string) {
    return this.postRestoreForm<BackupInspectionResponse>('/api/v1/restores/preview', archive, passphrase ? { passphrase } : {});
  }

  async previewRestore(archive: Blob, options: { passphrase?: string; stores: BackupStore[] }) {
    const preview = await this.postRestoreForm<RestorePreviewResponse>('/api/v1/restores/preview', archive, options);
    return { ...preview, hardwareFindings: preview.hardwareFindings.map(localized) };
  }

  executeRestore(
    archive: Blob,
    options: {
      passphrase?: string;
      stores: BackupStore[];
      operationId: string;
      expectedSavedVersion?: string;
      expectedIdentityRevision?: number;
      password: string;
    },
  ) {
    return this.postRestoreForm<RestoreSavedResponse>('/api/v1/restores', archive, options);
  }
}

// confirmedQuery is the query of an add-on save that names the catalog entry seen and the grants confirmed.
function confirmedQuery(manifest: string | undefined, grants: AddonGrant[]) {
  if (!manifest) return '';
  return `?manifest=${encodeURIComponent(manifest)}${grants.length > 0 ? `&grants=${grants.join(',')}` : ''}`;
}
