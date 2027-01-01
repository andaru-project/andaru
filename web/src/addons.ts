import { t } from './i18n';
import { ApiError, type ApiClient } from './api';
import { newSecretName } from './secrets';
import type { AddonBusGrantDecision, AddonDetailResponse, AddonGrant, AddonManifest, AddonProperty, AddonSavedEntry, SecretView, SecretWrite } from './types';

export function safeExternalHttpUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function normalizeHostname(host: string): string {
  return host.trim().replace(/^\[/, '').replace(/\]$/, '').replace(/\.$/, '').toLowerCase();
}

export const healthBadgeColor: Record<string, string> = {
  healthy: 'green',
  running: 'green',
  starting: 'blue',
  stopped: 'gray',
  held: 'orange',
  unhealthy: 'red',
  none: 'gray',
  unknown: 'gray',
};

// versionLabel is an add-on's two versions: its software's, named only when the add-on has another name, and its manifest's.
export function versionLabel(name: string, application: { name: string; version: string } | undefined, version: string): string {
  // Without its software's version, the manifest's stands for both.
  const args = { application: application?.name || name, version: application?.version || version, manifest: version };
  return !application?.name || application.name === name ? t('addons.version', args) : t('addons.version.named', args);
}

export function healthLabel(health: string): string {
  switch (health) {
    case 'healthy':
      return t('addons.health.healthy');
    case 'running':
      return t('addons.health.running');
    case 'starting':
      return t('addons.health.starting');
    case 'stopped':
      return t('addons.health.stopped');
    case 'held':
      return t('addons.health.held');
    case 'unhealthy':
      return t('addons.health.unhealthy');
    case 'none':
      return t('addons.health.none');
    default:
      return health || t('addons.health.unknown');
  }
}

export interface AddonPropertyDraft {
  values: Record<string, unknown>;
  secretInputs: Record<string, string>;
  secretRemovals: Record<string, boolean>;
  existingSecrets: Record<string, SecretView>;
}

// AddonRowDraft is one row of an object-list as the form edits it; id keeps its place in tables while rows move.
export interface AddonRowDraft {
  id: number;
  values: Record<string, unknown>;
}

// AddonRowSecret is a row's secret as the form edits it: the name it is stored under, which stays with the row as rows
// move, what is stored now, and the new value typed or its removal.
export interface AddonRowSecret {
  secret: string;
  existing?: SecretView;
  input: string;
  removed: boolean;
}

let nextRowId = 1;

function isSecretView(value: unknown): value is SecretView {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { secret?: unknown }).secret === 'string' &&
    (value as { secret: string }).secret.trim() !== ''
  );
}

// storedSettings is saved settings as a write names them: each secret's view, in a list's rows too, becomes the
// reference to the stored secret. A row is never a view, though it may have a field named secret.
export function storedSettings(settings: Record<string, unknown>): Record<string, unknown> {
  const stored = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map((row: unknown) => (typeof row === 'object' && row !== null ? storedSettings(row as Record<string, unknown>) : row));
    return isSecretView(value) ? { secret: value.secret, ...(value.unresolved ? { unresolved: true } : {}) } : value;
  };
  return Object.fromEntries(Object.entries(settings).map(([name, value]) => [name, stored(value)]));
}

function stringArray(raw: unknown, fallback: unknown): string[] {
  const source = Array.isArray(raw) ? raw : Array.isArray(fallback) ? fallback : [];
  return source.filter((item): item is string => typeof item === 'string');
}

// draftValue is a saved value (or the property's default) in the form the editor works on.
function draftValue(prop: AddonProperty, raw: unknown): unknown {
  switch (prop.type) {
    case 'boolean':
      return typeof raw === 'boolean' ? raw : Boolean(prop.default);
    case 'integer':
      if (typeof raw === 'number' && Number.isInteger(raw)) return raw;
      if (typeof prop.default === 'number' && Number.isInteger(prop.default)) return prop.default;
      return '';
    case 'enum':
      return stringArray(raw, prop.default);
    case 'string-list':
      return stringArray(raw, prop.default).join('\n');
    case 'zone-reference':
    case 'certificate-reference':
    case 'reference':
      return typeof raw === 'string' ? raw : '';
    case 'secret-reference': {
      // A new row's secret is named once, so its name holds while the row is edited and moved: a secret name is up to
      // 64 characters, 13 of them the random part.
      const existing = isSecretView(raw) ? raw : undefined;
      const secret: AddonRowSecret = { secret: existing?.secret ?? newSecretName(prop.name.slice(0, 51)), input: '', removed: false };
      if (existing) secret.existing = existing;
      return secret;
    }
    case 'object-list': {
      const rows = Array.isArray(raw) ? raw : Array.isArray(prop.default) ? prop.default : [];
      return rows
        .filter((row): row is Record<string, unknown> => typeof row === 'object' && row !== null)
        .map((row) => rowDraft(prop.items ?? [], row));
    }
    case 'string':
    case 'text':
    default:
      if (typeof raw === 'string') return raw;
      if (typeof prop.default === 'string') return prop.default;
      return '';
  }
}

function rowDraft(items: AddonProperty[], saved: Record<string, unknown>): AddonRowDraft {
  const values: Record<string, unknown> = {};
  for (const item of items) values[item.name] = draftValue(item, Object.hasOwn(saved, item.name) ? saved[item.name] : undefined);
  return { id: nextRowId++, values };
}

// newRowDraft is an empty row of an object-list, with its items' defaults.
export function newRowDraft(items: AddonProperty[]): AddonRowDraft {
  return rowDraft(items, {});
}

export function initialPropertyDraft(
  properties: AddonProperty[] | undefined,
  savedSettings: Record<string, unknown> | undefined,
): AddonPropertyDraft {
  const values: Record<string, unknown> = {};
  const secretInputs: Record<string, string> = {};
  const secretRemovals: Record<string, boolean> = {};
  const existingSecrets: Record<string, SecretView> = {};

  for (const prop of properties ?? []) {
    const raw = savedSettings && Object.hasOwn(savedSettings, prop.name)
      ? savedSettings[prop.name]
      : undefined;
    if (prop.type === 'secret-reference') {
      secretInputs[prop.name] = '';
      secretRemovals[prop.name] = false;
      if (isSecretView(raw)) existingSecrets[prop.name] = raw;
    } else {
      values[prop.name] = draftValue(prop, raw);
    }
  }

  return { values, secretInputs, secretRemovals, existingSecrets };
}

// conditionHolds reports whether a draft value, a boolean or an enum's selection, has one of the values in.
function conditionHolds(value: unknown, values: string[]): boolean {
  if (Array.isArray(value)) return value.some((v) => values.includes(String(v)));
  return values.includes(String(Boolean(value)));
}

// propertyVisible holds every visibleWhen condition of prop against its siblings' draft values, as the engine does.
export function propertyVisible(prop: AddonProperty, siblings: Record<string, unknown>): boolean {
  if (!prop.visibleWhen) return true;
  const conditions = Array.isArray(prop.visibleWhen) ? prop.visibleWhen : [prop.visibleWhen];
  return conditions.every((c) => conditionHolds(siblings[c.property], c.in));
}

// unresolvedSecret says whether a secret a row shows is unresolved and not yet replaced.
export function unresolvedSecret(item: AddonProperty, values: Record<string, unknown>): boolean {
  if (item.type !== 'secret-reference' || !propertyVisible(item, values)) return false;
  const secret = values[item.name] as AddonRowSecret | undefined;
  return Boolean(secret && !secret.removed && secret.input === '' && secret.existing?.unresolved);
}

// holdsUnresolved says whether a row, its nested lists' rows included, holds a secret a restore left unresolved.
export function holdsUnresolved(items: AddonProperty[], values: Record<string, unknown>): boolean {
  return items.some((item) => unresolvedSecret(item, values) || (item.type === 'object-list' && propertyVisible(item, values) &&
    Array.isArray(values[item.name]) && (values[item.name] as AddonRowDraft[]).some((row) => holdsUnresolved(item.items ?? [], row.values))));
}

// referencedList is the top-level object-list a reference names.
export function referencedList(prop: AddonProperty, rootProperties: AddonProperty[]): AddonProperty | undefined {
  return rootProperties.find((p) => `/${p.name}` === prop.list && p.type === 'object-list');
}

// referenceOptions are the keys a reference may name: the referenced list's current rows, unsaved ones too,
// narrowed by where. As the engine sees them, a hidden list has no rows, and a row whose where field is hidden has no
// value for it.
export function referenceOptions(
  prop: AddonProperty,
  rootProperties: AddonProperty[],
  rootValues: Record<string, unknown>,
): string[] {
  const list = referencedList(prop, rootProperties);
  const key = list?.key;
  const rows = list ? rootValues[list.name] : undefined;
  if (!key || !Array.isArray(rows) || !propertyVisible(list, rootValues)) return [];
  const where = prop.where;
  const whereItem = where ? list.items?.find((item) => item.name === where.property) : undefined;
  const keys = (rows as AddonRowDraft[])
    .filter((row) => !where || (whereItem !== undefined && propertyVisible(whereItem, row.values) && conditionHolds(row.values[where.property], where.in)))
    .map((row) => row.values[key])
    .filter((value): value is string => typeof value === 'string' && value !== '');
  return [...new Set(keys)];
}

// followRenamedRows is after with every reference to a row whose key changed since before moved to its new key: in
// every list, nested and unsaved rows too. A key another row still holds, a key another row already has, or a key
// cleared, moves nothing.
export function followRenamedRows(
  properties: AddonProperty[],
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): Record<string, unknown> {
  const renames = new Map<string, Map<string, string>>();
  for (const list of properties) {
    const key = list.key;
    const old = before[list.name];
    const next = after[list.name];
    if (list.type !== 'object-list' || !key || old === next || !Array.isArray(old) || !Array.isArray(next)) continue;
    const rows = next as AddonRowDraft[];
    const oldKeys = new Map((old as AddonRowDraft[]).map((row) => [row.id, row.values[key]]));
    const holders = (k: unknown) => rows.filter((row) => row.values[key] === k).length;
    const moves = new Map<string, string>();
    for (const row of rows) {
      const from = oldKeys.get(row.id);
      const to = row.values[key];
      if (typeof from !== 'string' || typeof to !== 'string' || !from || !to || from === to) continue;
      if (holders(from) === 0 && holders(to) === 1) moves.set(from, to);
    }
    if (moves.size > 0) renames.set(`/${list.name}`, moves);
  }
  if (renames.size === 0) return after;
  const follow = (props: AddonProperty[], values: Record<string, unknown>): Record<string, unknown> => {
    const out = { ...values };
    for (const prop of props) {
      const value = values[prop.name];
      if (prop.type === 'reference' && typeof value === 'string') {
        const to = renames.get(prop.list ?? '')?.get(value);
        if (to !== undefined) out[prop.name] = to;
      } else if (prop.type === 'object-list' && Array.isArray(value)) {
        out[prop.name] = (value as AddonRowDraft[]).map((row) => ({ ...row, values: follow(prop.items ?? [], row.values) }));
      }
    }
    return out;
  };
  return follow(properties, after);
}

// hasErrorWithin reports whether an error sits at path or anywhere under it.
export function hasErrorWithin(errors: Map<string, string>, path: string): boolean {
  for (const key of errors.keys()) {
    if (key === path || key.startsWith(`${path}/`)) return true;
  }
  return false;
}

const followedErrors = new WeakSet<Map<string, string>>();

// errorsFollowingRows moves the errors on a list's rows to where those rows now are, and drops a deleted row's: an
// error names its row by index. When a row goes, so does the list's own error: it was about the rows as they were.
// The map it returns is one isNewErrors tells apart from a refused save's.
export function errorsFollowingRows(
  errors: Map<string, string>,
  path: string,
  before: AddonRowDraft[],
  after: AddonRowDraft[],
): Map<string, string> {
  const next = new Map<string, string>();
  for (const [key, message] of errors) {
    if (key === path && after.length !== before.length) continue;
    const row = key.startsWith(`${path}/`) ? /^(\d+)(.*)$/.exec(key.slice(path.length + 1)) : null;
    if (!row) {
      next.set(key, message);
      continue;
    }
    const index = after.findIndex((r) => r.id === before[Number(row[1])]?.id);
    if (index >= 0) next.set(`${path}/${index}${row[2]}`, message);
  }
  return editedErrors(next);
}

// editedErrors marks a map that only edits the errors on show (one cleared, rows moved) as not a refused save's: the
// focus stays where the user is.
export function editedErrors(errors: Map<string, string>): Map<string, string> {
  followedErrors.add(errors);
  return errors;
}

// isNewErrors reports whether errors came from a refused save rather than from rows moving.
export function isNewErrors(errors: Map<string, string>): boolean {
  return errors.size > 0 && !followedErrors.has(errors);
}

// settingsErrorPointer is the JSON Pointer within the settings that an engine error path names, or '' when the
// error is not about a setting.
export function settingsErrorPointer(path: string): string {
  return /^\/(?:addons\/\d+\/)?settings(\/.+)$/.exec(path)?.[1] ?? '';
}

// deprecationLabel names a setting at a JSON Pointer by its titles: a row by its key, an enum item by its option.
export function deprecationLabel(
  properties: AddonProperty[],
  settings: Record<string, unknown> | undefined,
  path: string,
): string {
  const parts: string[] = [];
  let props = properties;
  let obj: unknown = settings;
  const segments = path.split('/').slice(1);
  for (let i = 0; i < segments.length; i += 2) {
    const prop = props.find((p) => p.name === segments[i]);
    if (!prop) break;
    const value = (obj as Record<string, unknown> | undefined)?.[prop.name];
    parts.push(prop.title || prop.name);
    const index = segments[i + 1];
    if (index === undefined) break;
    const item = Array.isArray(value) ? value[Number(index)] : undefined;
    if (prop.type === 'enum') {
      const option = prop.options?.find((o) => o.value === item);
      return `${parts.join(' › ')}: ${option?.title || String(item ?? index)}`;
    }
    if (prop.type !== 'object-list') break;
    const key = prop.key ? (item as Record<string, unknown> | undefined)?.[prop.key] : undefined;
    parts.push(typeof key === 'string' && key ? key : `#${Number(index) + 1}`);
    props = prop.items ?? [];
    obj = item;
  }
  return parts.join(' › ');
}

// payloadValues turns the draft values of one object (the settings, or a row at base) into what the engine takes.
// A property its condition hides is left out; refused input is reported at its JSON Pointer.
function payloadValues(
  properties: AddonProperty[],
  values: Record<string, unknown>,
  draft: AddonPropertyDraft | undefined,
  base: string,
  clientErrors: Map<string, string>,
  complete: boolean,
): Record<string, unknown> {
  const settings: Record<string, unknown> = {};

  for (const prop of properties) {
    if (!propertyVisible(prop, values)) continue;
    const at = `${base}/${prop.name}`;
    // A disabled add-on may lack its required settings: an empty one is left out, as the engine allows, not sent empty.
    const required = prop.required && complete;
    switch (prop.type) {
      case 'boolean':
        settings[prop.name] = Boolean(values[prop.name]);
        break;
      case 'integer': {
        const raw = values[prop.name];
        if (raw === '' || raw === undefined || raw === null) {
          break;
        }
        if (typeof raw === 'number' && Number.isSafeInteger(raw)) {
          settings[prop.name] = raw;
        } else if (typeof raw === 'string') {
          const trimmed = raw.trim();
          if (trimmed === '') break;
          const parsed = Number(trimmed);
          if (/^-?\d+$/.test(trimmed) && Number.isSafeInteger(parsed)) {
            settings[prop.name] = parsed;
          } else {
            clientErrors.set(at, t('addons.error.wholeNumber'));
          }
        } else {
          clientErrors.set(at, t('addons.error.wholeNumber'));
        }
        break;
      }
      case 'enum': {
        const list = Array.isArray(values[prop.name])
          ? (values[prop.name] as string[]).filter(Boolean)
          : [];
        // An emptied enum with a default is sent empty: left out, the engine would take the default, and judge the
        // fields it shows differently from this form.
        const keepEmpty = prop.default !== undefined;
        if (list.length > 0 || required || keepEmpty) {
          settings[prop.name] = list;
        }
        break;
      }
      case 'string-list': {
        const text = typeof values[prop.name] === 'string' ? (values[prop.name] as string) : '';
        const list = text
          .split('\n')
          .map((line) => (prop.itemFormat ? line.trim() : line))
          .filter((line) => line.trim() !== '');
        const keepEmpty = prop.default !== undefined && (prop.minItems ?? 0) === 0;
        if (list.length > 0 || required || keepEmpty) {
          settings[prop.name] = list;
        }
        break;
      }
      case 'zone-reference':
      case 'certificate-reference': {
        const id = typeof values[prop.name] === 'string' ? (values[prop.name] as string).trim() : '';
        if (id) settings[prop.name] = id;
        break;
      }
      case 'reference': {
        // A row key is matched exactly, spaces included: it is sent as chosen.
        const key = typeof values[prop.name] === 'string' ? (values[prop.name] as string) : '';
        if (key) settings[prop.name] = key;
        break;
      }
      case 'object-list': {
        const rows = Array.isArray(values[prop.name]) ? (values[prop.name] as AddonRowDraft[]) : [];
        // As an emptied enum: left out, the engine would fill a list that has a default back in.
        if (rows.length > 0 || required || prop.default !== undefined) {
          settings[prop.name] = rows.map((row, index) => payloadValues(prop.items ?? [], row.values, undefined, `${at}/${index}`, clientErrors, complete));
        }
        break;
      }
      case 'secret-reference': {
        if (!draft) {
          // A row's secret: its value holds it.
          const row = values[prop.name] as AddonRowSecret | undefined;
          if (!row || row.removed) break;
          if (row.input !== '') {
            settings[prop.name] = { secret: row.secret, set: row.input, expectedVersion: row.existing?.version || '0' } satisfies SecretWrite;
          } else if (row.existing) {
            const keep: SecretWrite = { secret: row.existing.secret };
            if (row.existing.unresolved) keep.unresolved = true;
            settings[prop.name] = keep;
          }
          break;
        }
        const existing = Object.hasOwn(draft.existingSecrets, prop.name)
          ? draft.existingSecrets[prop.name]
          : undefined;
        const typed = Object.hasOwn(draft.secretInputs, prop.name)
          ? draft.secretInputs[prop.name]
          : '';
        const removed = Object.hasOwn(draft.secretRemovals, prop.name)
          ? Boolean(draft.secretRemovals[prop.name])
          : false;
        if (removed) break;
        if (typed !== '') {
          const write: SecretWrite = {
            secret: existing?.secret || prop.name,
            set: typed,
            expectedVersion: existing?.version || '0',
          };
          settings[prop.name] = write;
        } else if (existing) {
          const keep: SecretWrite = { secret: existing.secret };
          if (existing.unresolved) keep.unresolved = true;
          settings[prop.name] = keep;
        }
        break;
      }
      case 'string':
      case 'text':
      default: {
        const text = typeof values[prop.name] === 'string' ? (values[prop.name] as string) : '';
        const keepEmpty = prop.default !== undefined && !prop.format && (prop.minLength ?? 0) === 0;
        if (text !== '' || required || keepEmpty) {
          settings[prop.name] = text;
        }
        break;
      }
    }
  }

  return settings;
}

// buildSettingsPayload is the settings to save, of an add-on enabled or not; clientErrors are keyed by JSON Pointer, as
// the engine's are.
export function buildSettingsPayload(
  properties: AddonProperty[] | undefined,
  draft: AddonPropertyDraft,
  enabled: boolean,
): { settings?: Record<string, unknown>; clientErrors: Map<string, string> } {
  const clientErrors = new Map<string, string>();
  const settings = payloadValues(properties ?? [], draft.values, draft, '', clientErrors, enabled);
  return {
    settings: Object.keys(settings).length > 0 ? settings : undefined,
    clientErrors,
  };
}

// manifestGrants are the grants that a manifest declares.
export function manifestGrants(manifest: AddonManifest): AddonGrant[] {
  return (['systemAccess', 'journalAccess', 'pfblockerngAccess'] as const).filter((grant) => manifest[grant]);
}

// installAddon installs an add-on disabled: it is downloaded first when it is not yet (and the user may download it),
// and an add-on uninstalled with its settings kept starts from what of them its manifest still declares. Nothing is
// applied: the saved entry is a change. It says whether kept settings that no longer fit were left out. The save names
// the manifest that the install dialog showed and confirms its grants: the server refuses another one.
export async function installAddon(api: ApiClient, addon: AddonDetailResponse, canManage: boolean): Promise<boolean> {
  if (!addon.staged.present && !addon.staged.staging && canManage) {
    try {
      await api.stageAddon(addon.slug);
    } catch (err) {
      // Someone else started it meanwhile: it downloads all the same.
      if (!(err instanceof ApiError && err.code === 'STAGE_IN_PROGRESS')) throw err;
    }
  }
  if (!addon.settingsKept) {
    await api.createAddonConfig({ id: addon.id, enabled: false }, addon.manifestDigest, manifestGrants(addon.manifest));
    return false;
  }
  const saved = await api.addonConfig(addon.id);
  // Someone installed it meanwhile: it is installed.
  if (saved.value.installed !== false) return false;
  const { manifest } = addon;
  const entry: AddonSavedEntry = { id: addon.id, enabled: false };
  // Kept secrets are read as views; they are written back as references to the stored ones.
  const { settings } = buildSettingsPayload(manifest.properties, initialPropertyDraft(manifest.properties, saved.value.settings), false);
  if (settings) entry.settings = settings;
  const interfaces = (saved.value.interfaces ?? []).filter((i) => manifest.interfaces?.some((spec) => spec.name === i.name));
  if (interfaces.length > 0) entry.interfaces = interfaces;
  const grants = (kept: Record<string, AddonBusGrantDecision> | undefined, specs: { topic: string }[] | undefined) =>
    Object.fromEntries(Object.entries(kept ?? {}).filter(([topic]) => specs?.some((spec) => spec.topic === topic)));
  const publish = grants(saved.value.busGrants?.publish, manifest.bus?.publish);
  const subscribe = grants(saved.value.busGrants?.subscribe, manifest.bus?.subscribe);
  if (Object.keys(publish).length + Object.keys(subscribe).length > 0) {
    entry.busGrants = {
      ...(Object.keys(publish).length > 0 ? { publish } : {}),
      ...(Object.keys(subscribe).length > 0 ? { subscribe } : {}),
    };
  }
  const ports = (saved.value.ports ?? []).filter((port) => manifest.ports?.userDefined || manifest.ports?.fixed?.some((spec) => spec.name === port.name));
  if (ports.length > 0) entry.ports = ports;
  // Kept settings that no longer fit, such as a zone deleted meanwhile, are left out: the form cannot show them before
  // the add-on is installed, and the user configures them again once it is. Leaving one out can refuse another that
  // refers to it, so it goes on while each try leaves something out.
  for (let leftOut = false; ; leftOut = true) {
    try {
      await api.replaceAddonConfig(addon.id, entry, saved.version, addon.manifestDigest, manifestGrants(addon.manifest));
      return leftOut;
    } catch (err) {
      if (!(err instanceof ApiError && err.code === 'VALIDATION_FAILED')) throw err;
      const before = JSON.stringify(entry);
      for (const detail of err.details) leaveOut(entry, detail.path ?? '');
      if (JSON.stringify(entry) === before) throw err;
    }
  }
}

// leaveOut removes what a JSON Pointer from a refused save names: a setting, a field of a list's row, or a whole list
// one of whose items is refused; anything else under the entry, such as an interface, takes its whole collection.
function leaveOut(entry: AddonSavedEntry, path: string) {
  const [top, ...rest] = path.split('/').slice(1);
  if (top !== 'settings' || rest.length === 0) {
    if (top && top !== 'id' && top !== 'enabled') delete (entry as unknown as Record<string, unknown>)[top];
    return;
  }
  let owner = entry.settings;
  let key = rest[0];
  for (let i = 1; i < rest.length; i += 2) {
    const value = owner?.[key];
    const row: unknown = Array.isArray(value) ? value[Number(rest[i])] : undefined;
    // A whole row, an item of a list of values, or part of a value: what holds it goes.
    if (i + 1 >= rest.length || !row || typeof row !== 'object' || Array.isArray(row)) break;
    owner = row as Record<string, unknown>;
    key = rest[i + 1];
  }
  if (owner) delete owner[key];
}
