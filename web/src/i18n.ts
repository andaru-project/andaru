import type { CatalogArgs } from './catalogArgs';
import en from './locales/en.json';

// The catalogs Andaru ships, by locale. en holds every key; another locale may lack some, which fall back to en.
const catalogs: Record<string, Record<string, string>> = { en };

/** The locales Andaru ships. */
export const locales = Object.keys(catalogs);

/** Where the login screen's language pick is kept: in this browser, on no account. */
export const localeStorageKey = 'andaru.locale';

/** pickLocale is the stored pick when available holds it, else the first browser language it holds, else en. */
export function pickLocale(stored: string | null, languages: readonly string[], available: readonly string[] = locales): string {
  const base = (tag: string) => tag.toLowerCase().split('-')[0];
  const exact = (tag: string) => available.find((l) => l.toLowerCase() === tag.toLowerCase());
  const pick = stored ? exact(stored) : undefined;
  if (pick) return pick;
  for (const language of languages) {
    // An exact tag first, then the same base language either way: de-AT finds de, and pt finds pt-BR.
    const match = exact(language) ?? available.find((l) => base(l) === base(language));
    if (match) return match;
  }
  return 'en';
}

function storedLocale(): string | null {
  try {
    return localStorage.getItem(localeStorageKey);
  } catch {
    return null; // storage blocked: the browser's languages decide
  }
}

// The locale holds for the page's life: a new pick takes effect on the next load.
export const locale = pickLocale(storedLocale(), typeof navigator === 'undefined' ? [] : navigator.languages ?? []);
if (typeof document !== 'undefined') document.documentElement.lang = locale;

/** languageName is a locale's name in that language, as a language picker lists it: English, Deutsch. */
export function languageName(tag: string): string {
  return new Intl.DisplayNames([tag], { type: 'language' }).of(tag) ?? tag;
}

/**
 * chooseLocale keeps a shipped locale as this browser's pick and reloads the page in it. It does nothing for the
 * current locale, or when the browser blocks storage: the reload would come back in the same locale, and again.
 */
export function chooseLocale(tag: string, reload = () => window.location.reload(), available: readonly string[] = locales) {
  if (tag === locale || !available.includes(tag)) return;
  try {
    localStorage.setItem(localeStorageKey, tag);
  } catch {
    return;
  }
  reload();
}

function forms(key: string, count: string | number | undefined, l: string): string[] {
  return typeof count === 'number' ? [`${key}.${new Intl.PluralRules(l).select(count)}`, `${key}.other`, key] : [key];
}

const placeholder = /\{([A-Za-z][A-Za-z0-9_]*)\}/g;

// own is a catalog's own entry: a key such as toString is never Object.prototype's.
function own(catalog: Record<string, string> | undefined, key: string): string | undefined {
  return catalog && Object.hasOwn(catalog, key) ? catalog[key] : undefined;
}

/** EngineMessage is a message the engine sends: its English, and the catalog key and values to show it in the locale. */
export interface EngineMessage {
  message: string;
  key?: string;
  params?: Record<string, string | number | boolean>;
}

/**
 * engineText is an engine message in the chosen locale: the catalog's engine.<key> filled from its params, or the
 * English it came with when the catalog lacks the key or the message lacks a value its text names, as an engine newer
 * than this page may send.
 */
export function engineText(m: EngineMessage): string {
  if (!m.key) return m.message;
  const key = `engine.${m.key}`;
  const args: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(m.params ?? {})) {
    if (typeof value === 'string' || typeof value === 'number') args[name] = value;
    else if (typeof value === 'boolean') args[name] = String(value);
  }
  const english = forms(key, args.count, 'en').map((form) => own(catalogs.en, form)).find((v) => v !== undefined);
  if (english === undefined || [...english.matchAll(placeholder)].some(([, name]) => !Object.hasOwn(args, name))) return m.message;
  return lookup(key, args);
}

/** localized is an engine message with its text in the chosen locale. */
export function localized<T extends EngineMessage>(m: T): T {
  return { ...m, message: engineText(m) };
}

/** CatalogKey is a key of en.json, or the base of a plural family such as x for x.one and x.other. */
type CatalogKey = keyof CatalogArgs;

// HasArgs is true when K, or any key of a union K, has placeholders.
type HasArgs<K extends CatalogKey> = K extends CatalogKey ? ([keyof CatalogArgs[K]] extends [never] ? never : true) : never;

// A key whose text has no placeholder takes no arguments. A union of keys, as a ternary builds, must be given arguments
// when any of them has placeholders, and is checked against any one key's: requiring every one's (an intersection) made
// the type check four times slower.
type Args<K extends CatalogKey> = [HasArgs<K>] extends [never] ? [args?: Record<string, never>] : [args: CatalogArgs[K]];

/**
 * t is the text of key in the chosen locale, its {name} placeholders filled from args. With a numeric count, it takes
 * the plural form key.one, key.few and so on that the locale's rules pick, falling back to key.other. The compiler
 * holds key to the catalog and args to its placeholders, from catalogArgs.ts that scripts/catalog-types.mjs writes.
 */
export function t<K extends CatalogKey>(key: K, ...args: Args<K>): string;
export function t(key: CatalogKey, args?: Record<string, string | number>): string {
  return lookup(key, args);
}

// lookup is t for a key known only at runtime, such as an engine message's. A key missing everywhere renders as itself,
// so a gap shows on the page instead of an empty space.
function lookup(key: string, args: Record<string, string | number> = {}): string {
  // Each catalog is read whole, with its own language's plural rules, before en's: a count never mixes languages.
  const text = [locale, 'en'].flatMap((l) => forms(key, args.count, l).map((form) => own(catalogs[l], form))).find((v) => v !== undefined);
  if (text === undefined) return key;
  return text.replace(placeholder, (written, name: string) => (Object.hasOwn(args, name) ? String(args[name]) : written));
}
