import { fieldErrors } from './api';
import type { EngineMessage } from './i18n';
import { locale, t } from './i18n';
import { weekdayName, weekdays } from './schedules';
import type { PfbResponse } from './pfblockerng/dnsApi';
import { newSecretName } from './secrets';
import type { FirewallCounters, RuleCount, SecretView, SecretWrite } from './types';

// pfBlockerNG's part of the configuration, as the engine serves it.

export type PfbFamily = 'ipv4' | 'ipv6';
// What the feeds and groups of a kind are about: the addresses of a family, or names. The engine keeps those of names in
// collections of their own, without a family (pfblockerng/dnsApi).
export type PfbKind = PfbFamily | 'dns';
export type PfbAction = 'deny' | 'permit' | 'match' | 'alias' | 'exempt';
export type PfbClass = 'deny' | 'permit' | 'match' | 'native';
export type PfbEvery = 'never' | '1h' | '2h' | '3h' | '4h' | '6h' | '8h' | '12h' | 'daily' | 'weekly';
// What a Custom List of names holds, one on each line.
export type PfbContent = 'domains' | 'regex' | 'tlds';
export type PfbFormat = 'auto' | 'regex' | 'rsync';
export type PfbFeedState = 'enabled' | 'hold';
export type PfbPlace = 'listsFirst' | 'ownBeforeDeny' | 'ownFirst';

// A quarter hour of the week; weekday 1 is Monday.
export interface PfbSlot { weekday: number; hour: number; minute: number }

// The rule of one direction: none of its parts narrows nothing.
export interface PfbListRule { zones?: string[]; addresses?: string[]; not?: boolean; ports?: string[] }

// A feed is there once, for any number of lists. One of pfBlockerNG's catalog has the catalog's ID, and one made from such
// a feed names it in catalogFeed. A Custom Source (custom) has its content in text, and downloads nothing.
export interface PfbFeed {
  id: string;
  name: string;
  description?: string;
  family: PfbKind;
  kind: 'download' | 'custom';
  catalogFeed?: string;
  state?: PfbFeedState;
  skipCertificateCheck?: boolean;
  allowOldTls?: boolean;
  // How often it is downloaded, or how often the domain names of a Custom Source are looked up.
  update?: { every: PfbEvery; at?: PfbSlot };
  downloadFrom?: string;
  source?: string;
  // Tried in order when source fails. A feed with a credential has none.
  mirrors?: string[];
  format?: PfbFormat;
  credential?: string;
  userField?: string;
  passwordField?: string;
  headers?: Array<{ name: string; value: string }>;
  // The ID of a script of the administrator's own, or the file name of one that pfBlockerNG ships.
  script?: string;
  text?: string;
  content?: PfbContent;
}

// A person or a device, by its IP addresses, networks and MAC addresses.
export interface PfbUser { id: string; name: string; description?: string; identifiers: string[] }

// Whom a policy is for: users and address aliases by their IDs, and networks.
export interface PfbUserGroup { id: string; name: string; description?: string; users?: string[]; networks?: string[]; aliases?: string[] }

// What groups of addresses and of names have in common.
export interface PfbGroup { id: string; name: string; description?: string; enabled: boolean; family: PfbKind; entries?: Array<{ kind: string; ref: string; enabled: boolean }> }

// What pfB-DNS does otherwise for the members of the user groups, while the schedule is active, or always. What it leaves out is
// for the next policy of a client to decide, and at last for the settings.
export interface PfbPolicy {
  id: string; name: string; description?: string; enabled: boolean; userGroups: string[]; schedule?: string;
  bypass?: boolean;
  dnsLists?: string[];
  response?: PfbResponse;
  wildcard?: boolean; wildcardExclusions?: string[];
  tldAllow?: boolean; tlds?: string[];
  top1m?: boolean; top1mCount?: number; top1mTlds?: string[];
  idn?: 'off' | 'confusable' | 'all'; idnMalicious?: boolean; idnSuspicious?: boolean;
  cnameValidation?: boolean; safeSearch?: boolean;
  youtube?: 'off' | 'moderate' | 'strict';
  blockDoh?: boolean; dohServers?: string[];
  noAaaa?: false;
}

// ref is the ID of a feed, the two-letter code of a country, or an AS number such as AS64500.
export interface PfbEntry { kind: 'feed' | 'country' | 'asn'; ref: string; enabled: boolean }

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
  entries?: PfbEntry[];
  // An IPv4 list's own widest network from a feed, over the settings' limit.
  cidrLimit?: number;
  // Left out: on.
  killStates?: boolean;
  // Whether its rules write what they match to the firewall log; left out, they do.
  log?: boolean;
}

export interface PfbScript { id: string; name: string; description?: string; content: string }

export interface PfbCredentials { id: string; name: string; description?: string; secrets: Record<string, SecretView> }
export interface PfbCredentialsWrite { name: string; description?: string; secrets: Record<string, SecretWrite | Record<string, never>> }

interface PfbIPSettingsBase {
  place: PfbPlace;
  combined?: PfbClass[];
  scheduledUpdates: boolean;
  updateAt: PfbSlot;
  maxFailures?: number;
  checkText: boolean;
  blockPrivateHosts: boolean;
  allowedHosts?: string[];
  reservedFilter: boolean;
  cidrLimitV4?: number;
  cidrLimitV6?: number;
  reputation?: PfbReputation;
  killStates?: boolean;
  // Where the data of countries and of AS numbers comes from: MaxMind and IPinfo when left out.
  countrySource?: PfbSource;
  asnSource?: PfbASNSource;
}
export type PfbSource = 'maxmind' | PfbASNSource;
export type PfbASNSource = 'ipinfo' | 'ip2location';
export interface PfbReputation { max: boolean; maxLimit: number; dMax: boolean; dMaxLimit: number; pMax: boolean; pMaxLimit: number; excludedCountries?: string[] }
export type PfbCaptchaProvider = 'turnstile' | 'hcaptcha' | 'recaptcha';
export type PfbAppSecFailureAction = 'passthrough' | 'deny';
interface PfbCrowdSec<S> {
  enabled: boolean;
  url: string;
  key: S;
  log?: boolean;
  appsec?: { url: string; timeout?: string; failureAction?: PfbAppSecFailureAction };
  captcha?: { provider: PfbCaptchaProvider; siteKey: string; secret: S };
}
export interface PfbIPSettings extends PfbIPSettingsBase {
  proxy?: { url: string; username?: string; password?: SecretView };
  ipinfoToken?: SecretView;
  ip2locationToken?: SecretView;
  maxmind?: { account: string; licenseKey: SecretView };
  // The CrowdSec server whose banned addresses the firewall blocks, and the bouncer key for it.
  crowdsec?: PfbCrowdSec<SecretView>;
  // haproxy lets the HAProxy add-on ask pfBlockerNG about each client.
  haproxy?: boolean;
}
export type KeepOrSet = SecretWrite | Record<string, never>;
export interface PfbIPSettingsWrite extends PfbIPSettingsBase {
  proxy?: { url: string; username?: string; password?: KeepOrSet };
  ipinfoToken?: KeepOrSet;
  ip2locationToken?: KeepOrSet;
  maxmind?: { account: string; licenseKey: KeepOrSet };
  crowdsec?: PfbCrowdSec<KeepOrSet>;
  haproxy?: boolean;
}

export const pfbASNSources: PfbASNSource[] = ['ipinfo', 'ip2location'];
export const pfbCountrySources: PfbSource[] = ['maxmind', ...pfbASNSources];
export const sourceName: Record<PfbSource, string> = { maxmind: 'MaxMind', ipinfo: 'IPinfo', ip2location: 'IP2Location' };

// missingCountryAccess is the name of the source that country data is to come from, while the settings have no access to it
// whose secret is there.
export function missingCountryAccess(s: Pick<PfbIPSettings, 'countrySource' | 'maxmind' | 'ipinfoToken' | 'ip2locationToken'> | null | undefined): string | undefined {
  const source = s?.countrySource ?? 'maxmind';
  const secret = { maxmind: s?.maxmind?.account ? s.maxmind.licenseKey : undefined, ipinfo: s?.ipinfoToken, ip2location: s?.ip2locationToken }[source];
  return secret?.isSet ? undefined : sourceName[source];
}

// limitOptions is the widest network a feed may bring, for a select: none, or a prefix length of 1 to longest.
export const limitOptions = (none: string, longest: number) => Array.from({ length: longest + 1 }, (_, bits) => ({ value: String(bits), label: bits === 0 ? none : `/${bits}` }));

// The limits pfBlockerNG offers for Max, dMax and pMax, and their defaults on pfSense.
export const reputationLimits = [5, 10, 15, 20, 25, 50];
export const pfbDefaultReputation: PfbReputation = { max: false, maxLimit: 5, dMax: false, dMaxLimit: 5, pMax: false, pMaxLimit: 50 };

// What holds while no settings are saved (internal/pfblockerng, Read): Core's own defaults, and the limits of a fresh install on pfSense.
export const pfbDefaultSettings: PfbIPSettings = { place: 'listsFirst', scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, reservedFilter: true, cidrLimitV4: 8, cidrLimitV6: 32 };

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
  // The lists that are on, and the feeds.
  lists: Array<{ id: string; family?: PfbFamily | 'dns' }>;
  feeds: Array<{ id: string; checkedAt: string | null }>;
  failures: PfbFailure[];
  // What the CrowdSec connection does, absent while the running configuration has it off. running is null when
  // pfBlockerNG does not say.
  crowdsec?: { running: boolean | null; pulledAt: string | null; failedAt: string | null; bannedV4: number; bannedV6: number };
  // haproxy is what pfBlockerNG answers HAProxy, absent while the running configuration does not let it ask.
  haproxy?: { listening: boolean | null; asked: number; refused: number; errors: number };
}

export interface PfbFailure {
  kind: 'list' | 'combined' | 'feed' | 'country' | 'asn' | 'category' | 'shared';
  id: string;
  name: string;
  family: PfbFamily | 'dns' | '';
  // The country codes, AS numbers or categories that failed, when it is they.
  refs?: string[];
  since: string | null;
  reason: EngineMessage | null;
}

// listFailures are the failures of a list and of what it holds, with those of its countries, AS numbers and categories alone.
export function listFailures(status: PfbStatus | undefined, list: PfbGroup): PfbFailure[] {
  const refs = (list.entries ?? []).filter((e) => e.enabled).map((e) => e.ref);
  return (status?.failures ?? []).flatMap((f) => {
    if (f?.kind === 'list') return f.id === list.id ? [f] : [];
    if (f?.kind === 'feed') return refs.includes(f.id) ? [f] : [];
    if ((f?.kind !== 'country' && f?.kind !== 'asn' && f?.kind !== 'category') || f.family !== list.family) return [];
    const own = (f.refs ?? []).filter((ref) => refs.includes(ref));
    return own.length > 0 ? [{ ...f, refs: own }] : [];
  });
}

// countryDataFailure is why the country data could not be renewed, for the page that holds its access: the engine gives
// it no list, and a text of its own.
export const countryDataFailure = (status: PfbStatus | undefined) => status?.failures?.find((f) => f?.kind === 'shared' && f.reason?.key?.startsWith('pfblockerng.failed.country'));

export const familyName: Record<PfbKind, string> = { ipv4: 'IPv4', ipv6: 'IPv6', dns: 'DNS' };

// The values the engine takes, in the order a person reads them.
export const pfbActions: PfbAction[] = ['deny', 'permit', 'match', 'alias', 'exempt'];
export const pfbClasses: PfbClass[] = ['deny', 'permit', 'match', 'native'];
export const pfbEvery: PfbEvery[] = ['never', '1h', '2h', '3h', '4h', '6h', '8h', '12h', 'daily', 'weekly'];
export const pfbFormats: PfbFormat[] = ['auto', 'regex', 'rsync'];
export const pfbContents: PfbContent[] = ['domains', 'regex', 'tlds'];
export const pfbFeedStates: PfbFeedState[] = ['enabled', 'hold'];
export const pfbPlaces: PfbPlace[] = ['listsFirst', 'ownBeforeDeny', 'ownFirst'];

// The one folder local feeds may be read from.
export const localFeeds = 'file:///var/lib/andaru/pfblockerng/feeds/';

// A feed Core signs in to: rsync takes no credentials, nor does a local file.
export const signsIn = (f: { format: PfbFormat; source: string }) => (f.format === 'auto' || f.format === 'regex') && !/^file:/i.test(f.source.trim());

// authenticates says whether Authentication is on in the form of a feed that can sign in. Such a feed has no mirrors.
export const authenticates = (d: PfbFeedDraft) => signsIn(d) && d.signIn;

// hasCredentials says whether the feed of a form is saved with credentials.
export const hasCredentials = (d: PfbFeedDraft) => authenticates(d) && d.credential !== '';

// latestCheck is the last time a feed that is on in the list was checked with success, as the status says, or ''.
export function latestCheck(status: PfbStatus | undefined, list: PfbGroup): string {
  const refs = (list.entries ?? []).filter((e) => e.enabled).map((e) => e.ref);
  return (status?.feeds ?? []).filter((f) => refs.includes(f?.id)).map((f) => f.checkedAt ?? '').filter(Boolean).sort().at(-1) ?? '';
}

// The kinds of Update that do more than what is new or failed before.
export const pfbForced = ['scheduled', 'feeds', 'all', 'parse'] as const;
export type PfbForced = typeof pfbForced[number];

// feedAnchor is the place of a feed on the Feeds page, and feedPath the address that leads there.
export const feedAnchor = (id: string) => `feed-${id}`;
export const feedPath = (f: { id: string; family: string }) => `/pfblockerng/feeds?family=${f.family}#${feedAnchor(f.id)}`;

// feedCheck is the last time a feed was checked with success, or ''.
export const feedCheck = (status: PfbStatus | undefined, id: string) => status?.feeds?.find((f) => f?.id === id)?.checkedAt ?? '';

// What the firewall holds of a list now: whether its set is in the loaded rules, its entries (null when not known), and
// what its rules matched (null for an Alias and an Exempt list, which have none). Deny and Permit rules keep their totals over each
// load by the list's ID, as own rules do; Match rules count in the set's own counter, from the last load on (sinceLoad).
export interface PfbListFigures { held: boolean; entries: number | null; hits: RuleCount | null; sinceLoad: boolean }

const count = (n: unknown) => (typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : null);

export function listFigures(counters: FirewallCounters | undefined, list: { id: string; action: string }): PfbListFigures | undefined {
  if (!counters) return undefined;
  // A group has one set. CrowdSec has one of each family, counted together; unknown when either is.
  const sets = Object.values(counters.sets ?? {}).filter((s) => s?.list === list.id);
  if (sets.length === 0) return { held: false, entries: null, hits: null, sinceLoad: false };
  const sum = (of: unknown[]) => of.reduce<number | null>((total, n) => (total === null || count(n) === null ? null : total + count(n)!), 0);
  const own = { packets: sum(sets.map((s) => s.packets)) ?? 0, bytes: sum(sets.map((s) => s.bytes)) ?? 0 };
  const hits = list.action === 'match' ? own : list.action === 'deny' || list.action === 'permit' ? counters.rules?.[`list:${list.id}`] ?? { packets: 0, bytes: 0 } : null;
  return { held: true, entries: sum(sets.map((s) => s.entries)), hits, sinceLoad: list.action === 'match' };
}

// hasRule says whether an action has rules of its own: an Alias list has a set alone, and an Exempt list neither.
export const hasRule = (action: string) => action !== 'alias' && action !== 'exempt';

// narrows says whether a direction's rule takes only part of its traffic.
export const narrows = (r?: PfbListRule) => Boolean(r && ((r.zones?.length ?? 0) + (r.addresses?.length ?? 0) + (r.ports?.length ?? 0) > 0));

export function directions(list: Pick<PfbIPList, 'action' | 'inbound' | 'outbound'>): string {
  if (!hasRule(list.action)) return t('pfb.lists.noRule');
  const both = Boolean(list.inbound && list.outbound);
  const base = both ? t('pfb.lists.dir.both') : list.inbound ? t('pfb.lists.dir.inbound') : list.outbound ? t('pfb.lists.dir.outbound') : t('pfb.lists.dir.none');
  return narrows(list.inbound) || narrows(list.outbound) ? t('pfb.lists.dir.narrowed', { directions: base }) : base;
}

// crowdsecID is what the rules of CrowdSec's two sets are known by, where a group has its ID (pfblockerng.CrowdSecID).
export const crowdsecID = 'crowdsec';

// placedLists are the lists with a rule as Firewall › Rules shows them: those before the port forwards and own rules,
// and those after, as internal/render places them, with crowdsec, the row of CrowdSec's rules while it is on. Each part is in Core's order, by the resource of the set,
// ip-set/<name>/<family>; Match lines come first, then Permit, then Deny. A list that is off has no rule.
export function placedLists<L extends Pick<PfbIPList, 'name' | 'family' | 'enabled' | 'action' | 'inbound' | 'outbound'>>(lists: L[], place: string | undefined, crowdsec?: L) {
  const id = (l: L) => `ip-set/${l.name}/${l.family}`;
  const ruled = lists.filter((l) => l.enabled && (l.inbound || l.outbound)).sort((a, b) => (id(a) < id(b) ? -1 : id(a) > id(b) ? 1 : 0));
  const [match, permit, denied] = (['match', 'permit', 'deny'] as const).map((a) => ruled.filter((l) => l.action === a));
  // CrowdSec's rules block ahead of the Deny lists' rules.
  const deny = crowdsec ? [crowdsec, ...denied] : denied;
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

// --- The drafts of the list editor and the feed editor.

export interface PfbRuleDraft { on: boolean; zones: string[]; addresses: string[]; not: boolean; ports: string[] }
export interface PfbHeaderDraft { key: number; name: string; value: string }
export interface PfbMirrorDraft { key: number; url: string }
export interface PfbFeedDraft extends Required<Omit<PfbFeed, 'headers' | 'mirrors' | 'update' | 'state'>> {
  state: PfbFeedState;
  every: PfbEvery;
  ownTime: boolean;
  at: PfbSlot;
  // Sign-in is on: credentials are chosen, or are still to be.
  signIn: boolean;
  headers: PfbHeaderDraft[];
  mirrors: PfbMirrorDraft[];
  // A script that pfBlockerNG ships was chosen: its file name is typed.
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
  entries: PfbEntry[];
  cidrLimit: number;
  killStates: boolean;
  log: boolean;
}

let lastKey = 0;
const nextKey = () => ++lastKey;

const ruleDraft = (r: PfbListRule | undefined, on: boolean): PfbRuleDraft => ({
  on, zones: r?.zones ?? [], addresses: r?.addresses ?? [], not: Boolean(r?.not), ports: r?.ports ?? [],
});

// everyOf is how often a feed updates, or a new one of kind. Never is none for a Custom Source, whose names change.
function everyOf(feed: PfbFeed | undefined, kind: PfbFeed['kind']): PfbEvery {
  const every = feed?.update?.every;
  if ((feed?.kind ?? kind) !== 'custom') return every ?? 'daily';
  return every && every !== 'never' ? every : 'weekly';
}

// weakTlsSettings are for a server without a valid certificate, or without newer TLS. Neither goes with credentials.
export const weakTlsSettings = ['skipCertificateCheck', 'allowOldTls'] as const;

// feedDraftOf is the form of a feed, or of a new one of family, whose ID is made here so that lists can take it in the same save.
export function feedDraftOf(feed: PfbFeed | undefined, family: PfbKind, kind: PfbFeed['kind'] = 'download'): PfbFeedDraft {
  return {
    id: feed?.id ?? crypto.randomUUID(), name: feed?.name ?? '', description: feed?.description ?? '', family: feed?.family ?? family, kind: feed?.kind ?? kind, catalogFeed: feed?.catalogFeed ?? '',
    state: feed?.state ?? 'enabled', skipCertificateCheck: Boolean(feed?.skipCertificateCheck), allowOldTls: Boolean(feed?.allowOldTls), every: everyOf(feed, kind), ownTime: Boolean(feed?.update?.at), at: feed?.update?.at ?? { weekday: 1, hour: 0, minute: 0 },
    downloadFrom: feed?.downloadFrom ?? '', source: feed?.source ?? '', mirrors: (feed?.mirrors ?? []).map((url) => ({ key: nextKey(), url })), format: feed?.format ?? 'auto', signIn: Boolean(feed?.credential), credential: feed?.credential ?? '',
    userField: feed?.userField ?? '', passwordField: feed?.passwordField ?? '', headers: (feed?.headers ?? []).map((h) => ({ key: nextKey(), name: h.name, value: h.value })),
    script: feed?.script ?? '', shipped: false, text: feed?.text ?? '', content: feed?.content ?? 'domains',
  };
}

export function newHeaderDraft(): PfbHeaderDraft {
  return { key: nextKey(), name: '', value: '' };
}

export function newMirrorDraft(): PfbMirrorDraft {
  return { key: nextKey(), url: '' };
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
    entries: list?.entries ?? [],
    cidrLimit: list?.cidrLimit ?? 0,
    killStates: list?.killStates ?? true,
    log: list?.log ?? true,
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

// listPayload is the list to write. What does not apply to its action is left out, but for an IPv4 list's limit,
// Kill States and the log, which every list with a set keeps whatever the action.
export function listPayload(d: PfbListDraft): Omit<PfbIPList, 'id'> {
  const ruled = hasRule(d.action);
  return {
    name: d.name.trim(),
    ...(d.description.trim() ? { description: d.description.trim() } : {}),
    enabled: d.enabled,
    family: d.family,
    action: d.action,
    ...(d.action === 'alias' && d.contents !== 'native' ? { contents: d.contents } : {}),
    ...(ruled && d.inbound.on ? { inbound: rulePayload(d.inbound) } : {}),
    ...(ruled && d.outbound.on ? { outbound: rulePayload(d.outbound) } : {}),
    ...(d.entries.length > 0 ? { entries: d.entries } : {}),
    ...(d.action !== 'exempt' && d.family === 'ipv4' && d.cidrLimit > 0 ? { cidrLimit: d.cidrLimit } : {}),
    ...(d.action !== 'exempt' && !d.killStates ? { killStates: false } : {}),
    ...(d.action !== 'exempt' && !d.log ? { log: false } : {}),
  };
}

// holdsNames says whether a Custom Source's text holds a domain name, which is looked up: a word that is no address, network,
// range or AS number. Core judges the text.
export const holdsNames = (text: string) => text.split('\n').map((line) => line.split('#')[0].trim()).some((v) => /\p{L}/u.test(v) && !v.includes(':') && !/^AS\d+$/i.test(v));

// looksUp says whether a feed's names are looked up: those of a Custom List in a group of addresses.
export const looksUp = (f: Pick<PfbFeed, 'family' | 'kind' | 'text'>) => f.family !== 'dns' && f.kind === 'custom' && holdsNames(f.text ?? '');

// isSentHeader says whether a header row is saved: one with a name or a value. The engine's refusals count those only.
export const isSentHeader = (h: { name: string; value: string }) => Boolean(h.name.trim() || h.value);

// isSentMirror says the same for the row of a mirror.
export const isSentMirror = (m: PfbMirrorDraft) => Boolean(m.url.trim());

// feedPayload is the feed to write, with its ID. What does not apply to its kind or format is left out.
export function feedPayload(d: PfbFeedDraft): PfbFeed {
  const base = { id: d.id, name: d.name.trim(), ...(d.description.trim() ? { description: d.description.trim() } : {}), family: d.family, kind: d.kind };
  const update = { every: d.every, ...(d.ownTime && d.every !== 'never' ? { at: d.at } : {}) };
  const script = d.script ? { script: d.script } : {};
  if (d.kind === 'custom') return { ...base, ...(looksUp(d) ? { update } : {}), ...script, ...(d.family === 'dns' ? { content: d.content } : {}), text: d.text };
  const signs = hasCredentials(d);
  const headers = d.headers.filter(isSentHeader);
  const mirrors = authenticates(d) ? [] : d.mirrors.filter(isSentMirror).map((m) => m.url.trim());
  return {
    ...base, ...(d.catalogFeed ? { catalogFeed: d.catalogFeed } : {}), state: d.state,
    ...(d.skipCertificateCheck && !signs ? { skipCertificateCheck: true } : {}), ...(d.allowOldTls && !signs ? { allowOldTls: true } : {}), update, source: d.source.trim(), ...(mirrors.length > 0 ? { mirrors } : {}), format: d.format,
    ...(d.downloadFrom.trim() ? { downloadFrom: d.downloadFrom.trim() } : {}),
    ...(signs ? { credential: d.credential } : {}),
    ...(signs && d.userField ? { userField: d.userField } : {}),
    ...(signs && d.passwordField ? { passwordField: d.passwordField } : {}),
    ...(signs && headers.length > 0 ? { headers: headers.map((h) => ({ name: h.name.trim(), value: h.value })) } : {}),
    ...script,
  };
}

// placeFeed is a list's entries with the feed id in them: in the place of the feed it takes over from, else at the end, as added.
export const placeFeed = <E extends { ref: string }>(entries: E[], id: string, from: string, added: E): E[] => (entries.some((e) => e.ref === from)
  ? entries.map((e) => (e.ref === from ? { ...e, ref: id } : e)) : entries.some((e) => e.ref === id) ? entries : [...entries, added]);

// feedEntry is a feed as a new entry of a group of addresses.
export const feedEntry = (ref: string): PfbEntry => ({ kind: 'feed', ref, enabled: true });

// asNumber is an AS number as typed, with or without AS, in the form a list holds, or '' for none.
export function asNumber(typed: string): string {
  const digits = /^(?:AS)?([1-9]\d{0,9})$/i.exec(typed.trim())?.[1];
  return digits && Number(digits) <= 4294967295 ? `AS${digits}` : '';
}

const listName = /^[A-Za-z0-9_]{1,24}$/;
const feedName = /^[A-Za-z0-9_]{1,128}$/;
const dnsFeedName = /^(?!0$)[A-Za-z0-9_]{1,117}$/;

// checkList catches what the browser can before the engine and Core judge the rest.
export function checkList(d: PfbListDraft): Map<string, string> {
  const found = new Map<string, string>();
  if (!listName.test(d.name.trim())) found.set('name', t('pfb.list.check.name'));
  if (hasRule(d.action) && !d.inbound.on && !d.outbound.on) found.set('action', t('pfb.list.check.direction'));
  if (d.enabled && !d.entries.some((e) => e.enabled)) found.set('entries', t('pfb.list.check.empty'));
  return found;
}

// checkFeed does the same for a feed.
export function checkFeed(d: PfbFeedDraft): Map<string, string> {
  const found = new Map<string, string>();
  if (!(d.family === 'dns' ? dnsFeedName : feedName).test(d.name.trim())) found.set('name', t('pfb.feed.check.name'));
  if (d.kind === 'custom' && !d.text.trim()) found.set('text', t(d.family === 'dns' ? 'pfb.dns.feed.check.text' : 'pfb.feed.check.text'));
  if (d.kind === 'download' && !d.source.trim()) found.set('source', t('pfb.feed.check.source'));
  if (d.kind === 'download' && authenticates(d) && !d.credential) found.set('credential', t('pfb.feed.check.credential'));
  if (d.shipped && !d.script) found.set('script', t('pfb.feed.check.script'));
  return found;
}

// dropRowErrors is a list's refusals once the entry at index is removed: its own go, and those of the entries after it move
// up with them.
export function dropRowErrors(errors: Map<string, string>, index: number): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, text] of errors) {
    const [name, row, ...rest] = key.split('/');
    const n = name === 'entries' && row ? Number(row) : -1;
    if (n === index) continue;
    out.set(n > index ? [name, n - 1, ...rest].join('/') : key, text);
  }
  return out;
}

const listField = /^(name|description|enabled|family|action|contents|cidrLimit|killStates|log|(?:inbound|outbound)\/(?:zones|addresses|not|ports)|(?:inbound|outbound)|entries\/\d+|entries)(?:\/|$)/;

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

// listErrors are the refusals of a list, saved by itself or after the feeds added with it, whose refusals are those of their
// entries.
export function listErrors(error: unknown, index: number, entries: PfbEntry[], added: PfbFeed[]) {
  return added.length === 0 ? pfbErrors(error, 'ipLists', index, listField) : addedErrors(error, listField, entries, added);
}

// addedErrors are the refusals of a group that is the last operation of its save, after the feeds added with it.
export function addedErrors(error: unknown, field: RegExp, entries: Array<{ ref: string }>, added: PfbFeed[]) {
  return fieldErrors(error, (path) => {
    const [, op, rest] = /^\/operations\/(\d+)\/value\/?(.*)$/.exec(path) ?? [];
    if (op === undefined) return '';
    if (Number(op) === added.length) return field.exec(rest)?.[1] ?? '';
    const at = entries.findIndex((e) => e.ref === added[Number(op)]?.id);
    return at < 0 ? '' : `entries/${at}`;
  });
}

const feedField = /^(name|description|state|skipCertificateCheck|allowOldTls|update\/at|update|downloadFrom|source|mirrors\/\d+|mirrors|format|credential|userField|passwordField|headers\/\d+\/(?:name|value)|headers|script|text|content)(?:\/|$)/;

// feedErrors are the refusals of a feed, which is the first operation of its save; the lists that change with it follow. One of
// a field that is not shown is the form's.
export const feedErrors = (error: unknown, shown: (field: string) => boolean) => fieldErrors(error, (path) => {
  const [, op, rest] = /^\/operations\/(\d+)\/value\/?(.*)$/.exec(path) ?? [];
  const field = op === undefined ? '' : op === '0' ? feedField.exec(rest)?.[1] ?? '' : 'lists';
  return shown(field) ? field : '';
});

// --- Secrets that are written only: a value typed sets one, a blank one keeps what is stored.

// secretPayload is how a secret field is written: set to what was typed without the white space around it, kept as it is ({}), or left out (undefined).
export function secretPayload(typed: string, stored: SecretView | undefined, prefix: string): KeepOrSet | undefined {
  // Trimmed as the engine does. Blanks alone are sent as an empty value, which the engine refuses, rather than taken as no change.
  if (typed) return { secret: stored?.secret || newSecretName(prefix), set: typed.trim(), expectedVersion: stored?.version || '0' };
  // Any stored reference is kept, also one whose value was not restored.
  return stored ? {} : undefined;
}

// settingsPayload is the saved settings to write back unchanged but for change: each secret kept as it is.
export function settingsPayload(saved: PfbIPSettings | null, change: Partial<PfbIPSettingsWrite>): PfbIPSettingsWrite {
  const base = saved ?? pfbDefaultSettings;
  const { proxy, ipinfoToken, ip2locationToken, maxmind, crowdsec, ...rest } = base;
  return {
    ...rest,
    ...(proxy ? { proxy: { url: proxy.url, ...(proxy.username ? { username: proxy.username } : {}), ...(proxy.password ? { password: {} } : {}) } } : {}),
    ...(ipinfoToken ? { ipinfoToken: {} } : {}),
    ...(ip2locationToken ? { ip2locationToken: {} } : {}),
    ...(maxmind ? { maxmind: { account: maxmind.account, licenseKey: {} } } : {}),
    ...(crowdsec ? { crowdsec: { ...crowdsec, key: {}, log: crowdsec.log || undefined, captcha: crowdsec.captcha && { ...crowdsec.captcha, secret: {} } } } : {}),
    ...change,
  };
}

const settingsField = /^(haproxy|place|combined|scheduledUpdates|updateAt|maxFailures|checkText|blockPrivateHosts|allowedHosts|proxy\/(?:url|username|password)|proxy|countrySource|asnSource|ipinfoToken|ip2locationToken|maxmind\/(?:account|licenseKey)|maxmind|crowdsec\/(?:enabled|url|key|log|appsec\/(?:url|timeout|failureAction)|captcha\/(?:provider|siteKey|secret))|crowdsec|reservedFilter|cidrLimitV4|cidrLimitV6|reputation\/(?:maxLimit|max|dMaxLimit|dMax|pMaxLimit|pMax|excludedCountries)|reputation|killStates)(?:\/|$)/;

// settingsErrors maps refusals of the settings onto their fields.
export const settingsErrors = (error: unknown) => pfbErrors(error, 'ipSettings', -1, settingsField);

// --- Times of the week

const pad = (n: number) => String(n).padStart(2, '0');

// slotLabel is a quarter hour of the week as a person reads it.
export function slotLabel(slot: PfbSlot | undefined): string {
  const s = slot && slot.weekday >= 1 && slot.weekday <= 7 ? slot : { weekday: 7, hour: 0, minute: 0 };
  return t('pfb.slot', { weekday: weekdayName(s.weekday, 'long'), time: `${pad(s.hour)}:${pad(s.minute)}` });
}

export const weekdayOptions = () => weekdays.map((d) => ({ value: String(d), label: weekdayName(d, 'long') }));
export const hourOptions = Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: pad(h) }));
export const minuteOptions = [0, 15, 30, 45].map((m) => ({ value: String(m), label: pad(m) }));


// How long a temporary unlock can last, and what the page offers first, both as in pfBlockerNG on pfSense.
export const pfbUnlockDurations = ['1m', '5m', '15m', '1h', '24h'] as const;
export type PfbUnlockDuration = typeof pfbUnlockDurations[number];
export const pfbUnlockDefault: PfbUnlockDuration = '5m';

// A blocked address that is let through until remainingSeconds have passed, by the lists that would block it.
export interface PfbUnlock { address: string; expiresAt: string; remainingSeconds: number; lists: Array<{ id: string; name: string }> }

// What GET /api/v1/pfblockerng/addresses/{address} says.
export interface PfbAddress {
  enabled: boolean;
  known: boolean;
  country: string;
  asn: string;
  asName: string;
  // The address or network by which CrowdSec bans the address, if it does.
  crowdSec?: string;
  groups: Array<{
    id: string;
    name: string;
    action: Exclude<PfbAction, 'exempt'>;
    state: 'held' | 'unlocked' | 'exempt' | 'unknown';
    unlockedUntil?: string;
    pending: boolean;
    feeds: Array<{ feed: string; entry?: string }>;
    // The network that Reputation blocks as a whole, if it has the address. feeds are then those that list the address itself.
    reputation?: string;
  }>;
}

// The temporary unlocks, the one that ends first at the top. queued: Core has not carried out the last
// change yet.
export interface PfbUnlocks { enabled: boolean; queued: boolean; unlocks: PfbUnlock[] }
