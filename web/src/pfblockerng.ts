import { fieldErrors } from './api';
import type { EngineMessage } from './i18n';
import { locale, t } from './i18n';
import { countryNames } from './pfbCountries';
import { newSecretName } from './secrets';
import type { FirewallCounters, RuleCount, SecretView, SecretWrite } from './types';

// pfBlockerNG's part of the configuration, as the engine serves it.

export type PfbFamily = 'ipv4' | 'ipv6';
export type PfbAction = 'deny' | 'permit' | 'match' | 'alias';
export type PfbClass = 'deny' | 'permit' | 'match' | 'native';
export type PfbEvery = 'never' | '1h' | '2h' | '3h' | '4h' | '6h' | '8h' | '12h' | 'daily' | 'weekly';
export type PfbFormat = 'auto' | 'regex' | 'whois' | 'asn' | 'rsync';
export type PfbFeedState = 'enabled' | 'disabled' | 'hold' | 'flex';
export type PfbPlace = 'listsFirst' | 'ownBeforeDeny' | 'ownFirst';

// A quarter hour of the week; weekday 1 is Monday.
export interface PfbSlot { weekday: number; hour: number; minute: number }

// The rule of one direction: none of its parts narrows nothing.
export interface PfbListRule { zones?: string[]; addresses?: string[]; not?: boolean; ports?: string[] }

export interface PfbFeed {
  name: string;
  source: string;
  format: PfbFormat;
  state: PfbFeedState;
  credential?: string;
  userField?: string;
  passwordField?: string;
  headers?: Array<{ name: string; value: string }>;
  // The ID of a script of the administrator's own, or the file name of one that pfBlockerNG ships.
  script?: string;
}

export interface PfbIPList {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  family: PfbFamily;
  action: PfbAction;
  contents?: PfbClass;
  inbound?: PfbListRule;
  outbound?: PfbListRule;
  update: { every: PfbEvery; at?: PfbSlot };
  downloadFrom?: string;
  entries?: string;
  resolveEntries?: boolean;
  feeds?: PfbFeed[];
  // Two-letter codes.
  countries?: string[];
  // An IPv4 list's own widest network from a feed, over the settings' limit.
  suppressionLimit?: number;
  // Left out: on.
  killStates?: boolean;
}

export interface PfbScript { id: string; name: string; description?: string; content: string }

export interface PfbCredentials { id: string; name: string; description?: string; secrets: Record<string, SecretView> }
export interface PfbCredentialsWrite { name: string; description?: string; secrets: Record<string, SecretWrite | Record<string, never>> }

interface PfbIPSettingsBase {
  place: PfbPlace;
  combined?: PfbClass[];
  scheduledUpdates: boolean;
  updateAt: PfbSlot;
  applyWindow?: string;
  maxFailures?: number;
  checkText: boolean;
  blockPrivateHosts: boolean;
  allowedHosts?: string[];
  suppression: boolean;
  suppressed?: PfbSuppressed[];
  suppressionLimitV4?: number;
  suppressionLimitV6?: number;
  reputation?: PfbReputation;
  killStates?: boolean;
}
// An address or network that the Deny lists' feeds never block.
export interface PfbSuppressed { address: string; description?: string }
export interface PfbReputation { max: boolean; maxLimit: number; dMax: boolean; dMaxLimit: number; pMax: boolean; pMaxLimit: number; excludedCountries?: string[] }
export interface PfbIPSettings extends PfbIPSettingsBase {
  proxy?: { url: string; username?: string; password?: SecretView };
  ipinfoToken?: SecretView;
  // The access to MaxMind, where the country data comes from.
  maxmind?: { account: string; licenseKey: SecretView };
}
type KeepOrSet = SecretWrite | Record<string, never>;
export interface PfbIPSettingsWrite extends PfbIPSettingsBase {
  proxy?: { url: string; username?: string; password?: KeepOrSet };
  ipinfoToken?: KeepOrSet;
  maxmind?: { account: string; licenseKey: KeepOrSet };
}

// hasCountryAccess says whether the settings can get country data from MaxMind: an account, and a key whose value is there.
export const hasCountryAccess = (s: Pick<PfbIPSettings, 'maxmind'> | null | undefined) => Boolean(s?.maxmind?.account && s.maxmind.licenseKey?.isSet);

// limitOptions is the widest network a feed may bring, for a select: none, or a prefix length of 1 to longest.
export const limitOptions = (none: string, longest: number) => Array.from({ length: longest + 1 }, (_, bits) => ({ value: String(bits), label: bits === 0 ? none : `/${bits}` }));

// The limits pfBlockerNG offers for Max, dMax and pMax, and their defaults on pfSense.
export const reputationLimits = [5, 10, 15, 20, 25, 50];
export const pfbDefaultReputation: PfbReputation = { max: false, maxLimit: 5, dMax: false, dMaxLimit: 5, pMax: false, pMaxLimit: 50 };

// What holds while no settings are saved (internal/pfblockerng, Read): Core's own defaults, and the limits of a fresh install on pfSense.
export const pfbDefaultSettings: PfbIPSettings = { place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, suppression: true, suppressionLimitV4: 8, suppressionLimitV6: 32 };

// pfBlockerNG's state, as GET /api/v1/pfblockerng/status shows it.
export interface PfbStatus {
  enabled: boolean;
  core: boolean;
  outpost: boolean;
  updating: boolean;
  update: { trigger: string; startedAt: string; finishedAt: string | null; result?: 'success' | 'skipped' | 'failed' } | null;
  waiting: boolean;
  applyPending: boolean;
  nextUpdate: string | null;
  nextScheduled: string | null;
  countriesCheckedAt?: string | null;
  lists: Array<{ id: string; feeds: Array<{ name: string; checkedAt: string | null }> }>;
  failures: PfbFailure[];
}

export interface PfbFailure {
  id: string;
  name: string;
  family: PfbFamily | '';
  feed: string;
  // The list's countries that failed, when it is they.
  countries?: string[];
  since: string | null;
  reason: EngineMessage | null;
  oldSource: boolean;
}

// failedPart is what failed of a list, as the pages name it: one of its feeds, some of its countries, or the list itself.
export function failedPart(f: PfbFailure): string {
  if (f.countries?.length) return countryNames(f.countries, 3);
  // What all lists share has no list to name.
  return f.feed || (f.id || f.name ? t('pfb.failures.wholeList') : '');
}

// countryDataFailure is why the country data could not be renewed, for the page that holds its access: the engine gives
// it no list, and a text of its own.
export const countryDataFailure = (status: PfbStatus | undefined) => status?.failures?.find((f) => !f.id && !f.name && f.reason?.key?.startsWith('pfblockerng.failed.country'));

export const familyName: Record<PfbFamily, string> = { ipv4: 'IPv4', ipv6: 'IPv6' };

// The values the engine takes, in the order a person reads them.
export const pfbActions: PfbAction[] = ['deny', 'permit', 'match', 'alias'];
export const pfbClasses: PfbClass[] = ['deny', 'permit', 'match', 'native'];
export const pfbEvery: PfbEvery[] = ['never', '1h', '2h', '3h', '4h', '6h', '8h', '12h', 'daily', 'weekly'];
export const pfbFormats: PfbFormat[] = ['auto', 'regex', 'whois', 'asn', 'rsync'];
export const pfbFeedStates: PfbFeedState[] = ['enabled', 'hold', 'flex', 'disabled'];
export const pfbPlaces: PfbPlace[] = ['listsFirst', 'ownBeforeDeny', 'ownFirst'];

// The one folder local feeds may be read from.
export const localFeeds = 'file:///var/lib/pfblockerng/feeds/';

// A feed Core signs in to: whois, asn and rsync take no credentials, nor does a local file.
export const signsIn = (f: { format: PfbFormat; source: string }) => (f.format === 'auto' || f.format === 'regex') && !/^file:/i.test(f.source.trim());

// latestCheck is the last time a feed of the list was checked with success, as the status says, or ''.
export function latestCheck(status: PfbStatus | undefined, id: string): string {
  const feeds = status?.lists?.find((l) => l?.id === id)?.feeds ?? [];
  return feeds.map((f) => f?.checkedAt ?? '').filter(Boolean).sort().at(-1) ?? '';
}

// What the firewall holds of a list now: whether its set is in the loaded rules, its entries (null when not known), and
// what its rules matched (null for an alias list, which has none). Deny and Permit rules keep their totals over each
// load by the list's ID, as own rules do; Match rules count in the set's own counter, from the last load on (sinceLoad).
export interface PfbListFigures { held: boolean; entries: number | null; hits: RuleCount | null; sinceLoad: boolean }

const count = (n: unknown) => (typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : null);

export function listFigures(counters: FirewallCounters | undefined, list: { id: string; action: string }): PfbListFigures | undefined {
  if (!counters) return undefined;
  const found = Object.entries(counters.sets ?? {}).find(([, s]) => s?.list === list.id);
  if (!found) return { held: false, entries: null, hits: null, sinceLoad: false };
  const [, set] = found;
  const own = { packets: count(set.packets) ?? 0, bytes: count(set.bytes) ?? 0 };
  const hits = list.action === 'match' ? own : list.action === 'deny' || list.action === 'permit' ? counters.rules?.[`list:${list.id}`] ?? { packets: 0, bytes: 0 } : null;
  return { held: true, entries: count(set.entries), hits, sinceLoad: list.action === 'match' };
}

// The color of a list's action, and the directions its rule takes, as the lists' tables show them.
export const actionColor: Record<string, string> = { deny: 'red', permit: 'green', match: 'blue', alias: 'gray' };

// narrows says whether a direction's rule takes only part of its traffic.
export const narrows = (r?: PfbListRule) => Boolean(r && ((r.zones?.length ?? 0) + (r.addresses?.length ?? 0) + (r.ports?.length ?? 0) > 0));

export function directions(list: Pick<PfbIPList, 'action' | 'inbound' | 'outbound'>): string {
  if (list.action === 'alias') return t('pfb.lists.noRule');
  const both = Boolean(list.inbound && list.outbound);
  const base = both ? t('pfb.lists.dir.both') : list.inbound ? t('pfb.lists.dir.inbound') : list.outbound ? t('pfb.lists.dir.outbound') : t('pfb.lists.dir.none');
  return narrows(list.inbound) || narrows(list.outbound) ? t('pfb.lists.dir.narrowed', { directions: base }) : base;
}

// placedLists are the lists with a rule as Firewall › Rules shows them: those before the port forwards and own rules,
// and those after, as internal/render places them. Each part is in Core's order, by the resource of the set,
// ip-set/<name>/<family>; Match lines come first, then Permit, then Deny. A list that is off has no rule.
export function placedLists<L extends Pick<PfbIPList, 'name' | 'family' | 'enabled' | 'action' | 'inbound' | 'outbound'>>(lists: L[], place: string | undefined) {
  const id = (l: L) => `ip-set/${l.name}/${l.family}`;
  const ruled = lists.filter((l) => l.enabled && (l.inbound || l.outbound)).sort((a, b) => (id(a) < id(b) ? -1 : id(a) > id(b) ? 1 : 0));
  const [match, permit, deny] = (['match', 'permit', 'deny'] as const).map((a) => ruled.filter((l) => l.action === a));
  if (place === 'ownBeforeDeny') return { before: [...match, ...permit], after: deny };
  if (place === 'ownFirst') return { before: match, after: [...permit, ...deny] };
  return { before: [...match, ...permit, ...deny], after: [] };
}

const number = new Intl.NumberFormat(locale);

// entriesText is what a set holds, or that it is not known.
export const entriesText = (entries: number | null) => (entries === null ? t('pfb.lists.firewall.entriesUnknown') : t('pfb.lists.firewall.entries', { count: entries, number: number.format(entries) }));

// combinedEntries are the entries of each family's set of a combined list, in the loaded rules.
export function combinedEntries(counters: FirewallCounters | undefined, c: PfbClass): Array<{ family: PfbFamily; entries: number | null }> {
  return Object.entries(counters?.sets ?? {}).filter(([, s]) => s?.list === `combined:${c}`)
    .map(([name, s]) => ({ family: name.endsWith('_v6') ? 'ipv6' as const : 'ipv4' as const, entries: count(s.entries) }))
    .sort((a, b) => a.family.localeCompare(b.family));
}

// --- The list editor's draft.

export interface PfbRuleDraft { on: boolean; zones: string[]; addresses: string[]; not: boolean; ports: string[] }
export interface PfbHeaderDraft { key: number; name: string; value: string }
export interface PfbFeedDraft {
  key: number;
  name: string;
  source: string;
  format: PfbFormat;
  state: PfbFeedState;
  // Sign-in is on: credentials are chosen, or are still to be.
  signIn: boolean;
  credential: string;
  userField: string;
  passwordField: string;
  headers: PfbHeaderDraft[];
  script: string;
  // One that pfBlockerNG ships was chosen: its file name is typed.
  shipped: boolean;
}
export interface PfbListDraft {
  name: string;
  description: string;
  enabled: boolean;
  family: PfbFamily;
  action: PfbAction;
  contents: PfbClass;
  inbound: PfbRuleDraft;
  outbound: PfbRuleDraft;
  every: PfbEvery;
  ownTime: boolean;
  at: PfbSlot;
  downloadFrom: string;
  entries: string;
  resolveEntries: boolean;
  feeds: PfbFeedDraft[];
  countries: string[];
  suppressionLimit: number;
  killStates: boolean;
}

let lastKey = 0;
const nextKey = () => ++lastKey;

const ruleDraft = (r: PfbListRule | undefined, on: boolean): PfbRuleDraft => ({
  on, zones: r?.zones ?? [], addresses: r?.addresses ?? [], not: Boolean(r?.not), ports: r?.ports ?? [],
});

export function newFeedDraft(): PfbFeedDraft {
  return { key: nextKey(), name: '', source: '', format: 'auto', state: 'enabled', signIn: false, credential: '', userField: '', passwordField: '', headers: [], script: '', shipped: false };
}

export function newHeaderDraft(): PfbHeaderDraft {
  return { key: nextKey(), name: '', value: '' };
}

// listDraftOf is the form of a saved list, or of a new one of family: a new list blocks what arrives, as most do.
export function listDraftOf(list: PfbIPList | undefined, family: PfbFamily): PfbListDraft {
  const alias = list?.action === 'alias';
  return {
    name: list?.name ?? '',
    description: list?.description ?? '',
    enabled: list?.enabled ?? true,
    family: list?.family ?? family,
    action: list?.action ?? 'deny',
    contents: list?.contents ?? 'native',
    inbound: ruleDraft(list?.inbound, list ? Boolean(list.inbound) : true),
    outbound: ruleDraft(list?.outbound, list ? Boolean(list.outbound) && !alias : false),
    every: list?.update?.every ?? 'daily',
    ownTime: Boolean(list?.update?.at),
    at: list?.update?.at ?? { weekday: 1, hour: 0, minute: 0 },
    downloadFrom: list?.downloadFrom ?? '',
    entries: list?.entries ?? '',
    resolveEntries: Boolean(list?.resolveEntries),
    suppressionLimit: list?.suppressionLimit ?? 0,
    killStates: list?.killStates ?? true,
    countries: list?.countries ?? [],
    feeds: (list?.feeds ?? []).map((f) => ({
      key: nextKey(), name: f.name ?? '', source: f.source ?? '', format: f.format ?? 'auto', state: f.state ?? 'enabled', signIn: Boolean(f.credential), credential: f.credential ?? '',
      userField: f.userField ?? '', passwordField: f.passwordField ?? '', headers: (f.headers ?? []).map((h) => ({ key: nextKey(), name: h.name, value: h.value })),
      script: f.script ?? '', shipped: false,
    })),
  };
}

function rulePayload(r: PfbRuleDraft): PfbListRule {
  return {
    ...(r.zones.length > 0 ? { zones: r.zones } : {}),
    ...(r.addresses.length > 0 ? { addresses: r.addresses } : {}),
    ...(r.not && r.addresses.length > 0 ? { not: true } : {}),
    ...(r.ports.length > 0 ? { ports: r.ports } : {}),
  };
}

// listPayload is the list to write. What does not apply to its action or a feed's format is left out, but for an IPv4
// list's limit and Kill States, which are kept whatever the action.
export function listPayload(d: PfbListDraft): Omit<PfbIPList, 'id'> {
  const alias = d.action === 'alias';
  return {
    name: d.name.trim(),
    ...(d.description.trim() ? { description: d.description } : {}),
    enabled: d.enabled,
    family: d.family,
    action: d.action,
    ...(alias && d.contents !== 'native' ? { contents: d.contents } : {}),
    ...(!alias && d.inbound.on ? { inbound: rulePayload(d.inbound) } : {}),
    ...(!alias && d.outbound.on ? { outbound: rulePayload(d.outbound) } : {}),
    update: { every: d.every, ...(d.ownTime ? { at: d.at } : {}) },
    ...(d.downloadFrom.trim() ? { downloadFrom: d.downloadFrom.trim() } : {}),
    ...(d.entries.trim() ? { entries: d.entries } : {}),
    ...(d.resolveEntries ? { resolveEntries: true } : {}),
    // Kept whatever the action, as the other lists' settings are.
    ...(d.family === 'ipv4' && d.suppressionLimit > 0 ? { suppressionLimit: d.suppressionLimit } : {}),
    ...(!d.killStates ? { killStates: false } : {}),
    ...(d.countries.length > 0 ? { countries: d.countries } : {}),
    ...(d.feeds.length > 0 ? {
      feeds: d.feeds.map((f) => {
        const signs = signsIn(f) && f.signIn && f.credential !== '';
        const headers = f.headers.filter((h) => h.name.trim() || h.value);
        return {
          name: f.name.trim(), source: f.source.trim(), format: f.format, state: f.state,
          ...(signs ? { credential: f.credential } : {}),
          ...(signs && f.userField ? { userField: f.userField } : {}),
          ...(signs && f.passwordField ? { passwordField: f.passwordField } : {}),
          ...(signs && headers.length > 0 ? { headers: headers.map((h) => ({ name: h.name.trim(), value: h.value })) } : {}),
          ...(f.script ? { script: f.script } : {}),
        };
      }),
    } : {}),
  };
}

const listName = /^[A-Za-z0-9_]{1,24}$/;
const feedName = /^[A-Za-z0-9_]{1,128}$/;

// checkList catches what the browser can before the engine and Core judge the rest.
export function checkList(d: PfbListDraft): Map<string, string> {
  const found = new Map<string, string>();
  if (!listName.test(d.name.trim())) found.set('name', t('pfb.list.check.name'));
  if (d.action !== 'alias' && !d.inbound.on && !d.outbound.on) found.set('action', t('pfb.list.check.direction'));
  d.feeds.forEach((f, i) => {
    if (!feedName.test(f.name.trim())) found.set(`feeds/${i}/name`, t('pfb.list.check.feedName'));
    if (f.state !== 'disabled' && !f.source.trim()) found.set(`feeds/${i}/source`, t('pfb.list.check.source'));
    if (signsIn(f) && f.signIn && !f.credential) found.set(`feeds/${i}/credential`, t('pfb.list.check.credential'));
    if (f.shipped && !f.script) found.set(`feeds/${i}/script`, t('pfb.list.check.script'));
  });
  if (d.enabled && !d.entries.trim() && d.countries.length === 0 && !d.feeds.some((f) => f.state !== 'disabled')) found.set('feeds', t('pfb.list.check.empty'));
  return found;
}

// dropRowErrors is the refusals once row index of a collection (feeds, suppressed) is removed: its own go, and those of
// the rows after it move up with them.
export function dropRowErrors(errors: Map<string, string>, index: number, collection = 'feeds'): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, text] of errors) {
    const [name, row, ...rest] = key.split('/');
    const n = name === collection && row ? Number(row) : -1;
    if (n === index) continue;
    out.set(n > index ? [name, n - 1, ...rest].join('/') : key, text);
  }
  return out;
}

const listField = /^(name|description|enabled|family|action|contents|suppressionLimit|killStates|(?:inbound|outbound)\/(?:zones|addresses|not|ports)|(?:inbound|outbound)|update\/(?:every|at)|update|downloadFrom|entries|resolveEntries|feeds\/\d+\/(?:name|source|format|state|credential|userField|passwordField|headers\/\d+\/(?:name|value)|headers|script)|feeds|countries)(?:\/|$)/;

// pfbErrors maps the engine's and Core's refusals onto the fields of one object of a collection, or of the settings
// (index -1). Its own write answers paths below it; the validation of the whole configuration names the collection, and
// a refusal of another object is the form's.
export function pfbErrors(error: unknown, collection: string, index: number, field: RegExp): Map<string, string> {
  return fieldErrors(error, (path) => {
    const at = new RegExp(`^/pfblockerng/${collection}${index < 0 ? '' : '/(\\d+)'}(?=/|$)`).exec(path);
    if (at && index >= 0 && Number(at[1]) !== index) return '';
    if (!at && path.startsWith('/pfblockerng/')) return '';
    return field.exec(path.slice(at?.[0].length ?? 0).replace(/^\//, ''))?.[1] ?? '';
  });
}

export const listErrors = (error: unknown, index: number) => pfbErrors(error, 'ipLists', index, listField);

// --- Secrets that are written only: a value typed sets one, a blank one keeps what is stored.

// secretPayload is how a secret field is written: set to what was typed, kept as it is ({}), or left out (undefined).
export function secretPayload(typed: string, stored: SecretView | undefined, prefix: string): KeepOrSet | undefined {
  // Typed exactly: a secret may start or end with a space.
  if (typed) return { secret: stored?.secret || newSecretName(prefix), set: typed, expectedVersion: stored?.version || '0' };
  // Any stored reference is kept, also one whose value was not restored.
  return stored ? {} : undefined;
}

// settingsPayload is the saved settings to write back unchanged but for change: each secret kept as it is.
export function settingsPayload(saved: PfbIPSettings | null, change: Partial<PfbIPSettingsWrite>): PfbIPSettingsWrite {
  const base = saved ?? pfbDefaultSettings;
  const { proxy, ipinfoToken, maxmind, ...rest } = base;
  return {
    ...rest,
    ...(proxy ? { proxy: { url: proxy.url, ...(proxy.username ? { username: proxy.username } : {}), ...(proxy.password ? { password: {} } : {}) } } : {}),
    ...(ipinfoToken ? { ipinfoToken: {} } : {}),
    ...(maxmind ? { maxmind: { account: maxmind.account, licenseKey: {} } } : {}),
    ...change,
  };
}

const settingsField = /^(place|combined|scheduledUpdates|updateAt|applyWindow|maxFailures|checkText|blockPrivateHosts|allowedHosts|proxy\/(?:url|username|password)|proxy|ipinfoToken|maxmind\/(?:account|licenseKey)|maxmind|suppression|suppressed\/\d+\/(?:address|description)|suppressed\/\d+|suppressed|suppressionLimitV4|suppressionLimitV6|reputation\/(?:maxLimit|max|dMaxLimit|dMax|pMaxLimit|pMax|excludedCountries)|reputation|killStates)(?:\/|$)/;

// settingsErrors maps refusals of the settings onto their fields.
export const settingsErrors = (error: unknown) => pfbErrors(error, 'ipSettings', -1, settingsField);

// --- Times of the week

const pad = (n: number) => String(n).padStart(2, '0');

// weekdayName is the name of a weekday, 1 for Monday, in the reader's language: 2024-01-01 was a Monday.
export function weekdayName(weekday: number): string {
  return new Intl.DateTimeFormat(locale, { weekday: 'long', timeZone: 'UTC' }).format(new Date(Date.UTC(2024, 0, weekday)));
}

// slotLabel is a quarter hour of the week as a person reads it.
export function slotLabel(slot: PfbSlot | undefined): string {
  const s = slot && slot.weekday >= 1 && slot.weekday <= 7 ? slot : { weekday: 7, hour: 0, minute: 0 };
  return t('pfb.slot', { weekday: weekdayName(s.weekday), time: `${pad(s.hour)}:${pad(s.minute)}` });
}

export const weekdayOptions = () => [1, 2, 3, 4, 5, 6, 7].map((d) => ({ value: String(d), label: weekdayName(d) }));
export const hourOptions = Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: pad(h) }));
export const minuteOptions = [0, 15, 30, 45].map((m) => ({ value: String(m), label: pad(m) }));


// How long a temporary unlock can last, and what the page offers first, both as in pfBlockerNG on pfSense.
export const pfbUnlockDurations = ['1m', '5m', '15m', '1h', '24h'] as const;
export type PfbUnlockDuration = typeof pfbUnlockDurations[number];
export const pfbUnlockDefault: PfbUnlockDuration = '5m';

// A blocked address that is let through until remainingSeconds have passed, by the lists that would block it.
export interface PfbUnlock { address: string; expiresAt: string; remainingSeconds: number; lists: Array<{ id: string; name: string }> }

// The temporary unlocks, the one that ends first at the top. queued: Core has not carried out the last
// change yet.
export interface PfbUnlocks { enabled: boolean; queued: boolean; unlocks: PfbUnlock[] }
