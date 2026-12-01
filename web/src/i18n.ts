import en from './locales/en.json';

// The catalogs Andaru ships, by locale. en holds every key; another locale may lack some, which fall back to en.
const catalogs: Record<string, Record<string, string>> = { en };

/** The locales Andaru ships. */
export const locales = Object.keys(catalogs);

/** Where the login screen's language pick is kept: in this browser, on no account. */
export const localeStorageKey = 'andaru.locale';

/** pickLocale is the stored pick when Andaru ships it, else the first browser language it ships, else en. */
export function pickLocale(stored: string | null, languages: readonly string[]): string {
  if (stored && locales.includes(stored)) return stored;
  for (const language of languages) {
    const tag = language.toLowerCase();
    const match = locales.find((l) => l.toLowerCase() === tag) ?? locales.find((l) => l.toLowerCase() === tag.split('-')[0]);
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

const locale = pickLocale(storedLocale(), typeof navigator === 'undefined' ? [] : navigator.languages ?? []);
const plurals = new Intl.PluralRules(locale);

function lookup(key: string): string | undefined {
  return catalogs[locale]?.[key] ?? catalogs.en[key];
}

/**
 * t is the text of key in the chosen locale, its {name} placeholders filled from args. With a numeric count, it takes
 * the plural form key.one, key.few and so on that the locale's rules pick, falling back to key.other. A key missing
 * everywhere renders as itself, so a gap shows on the page instead of an empty space.
 */
export function t(key: string, args: Record<string, string | number> = {}): string {
  let text: string | undefined;
  if (typeof args.count === 'number') {
    text = lookup(`${key}.${plurals.select(args.count)}`) ?? lookup(`${key}.other`);
  }
  text ??= lookup(key);
  if (text === undefined) return key;
  return text.replace(/\{([A-Za-z][A-Za-z0-9_]*)\}/g, (placeholder, name: string) => (name in args ? String(args[name]) : placeholder));
}
