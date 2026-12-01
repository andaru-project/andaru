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
const locale = pickLocale(storedLocale(), typeof navigator === 'undefined' ? [] : navigator.languages ?? []);
if (typeof document !== 'undefined') document.documentElement.lang = locale;

function forms(key: string, count: string | number | undefined, l: string): string[] {
  return typeof count === 'number' ? [`${key}.${new Intl.PluralRules(l).select(count)}`, `${key}.other`, key] : [key];
}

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
 * English it came with when it carries no key the catalog knows, as an engine newer than this page may send.
 */
export function engineText(m: EngineMessage): string {
  if (!m.key || own(catalogs.en, `engine.${m.key}`) === undefined) return m.message;
  const args = Object.fromEntries(Object.entries(m.params ?? {}).map(([k, v]) => [k, typeof v === 'boolean' ? String(v) : v]));
  return t(`engine.${m.key}`, args);
}

/** localized is an engine message with its text in the chosen locale. */
export function localized<T extends EngineMessage>(m: T): T {
  return { ...m, message: engineText(m) };
}

/**
 * t is the text of key in the chosen locale, its {name} placeholders filled from args. With a numeric count, it takes
 * the plural form key.one, key.few and so on that the locale's rules pick, falling back to key.other. A key missing
 * everywhere renders as itself, so a gap shows on the page instead of an empty space.
 */
export function t(key: string, args: Record<string, string | number> = {}): string {
  // Each catalog is read whole, with its own language's plural rules, before en's: a count never mixes languages.
  const text = [locale, 'en'].flatMap((l) => forms(key, args.count, l).map((form) => own(catalogs[l], form))).find((v) => v !== undefined);
  if (text === undefined) return key;
  return text.replace(/\{([A-Za-z][A-Za-z0-9_]*)\}/g, (placeholder, name: string) => (Object.hasOwn(args, name) ? String(args[name]) : placeholder));
}
