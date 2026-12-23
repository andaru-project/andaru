import { locale, t } from './i18n';

// The countries a list can hold, as GET /api/v1/pfblockerng/countries serves them: codes, sorted by continent only.
export const continents = ['africa', 'antarctica', 'asia', 'europe', 'northAmerica', 'oceania', 'southAmerica'] as const;
export type Continent = typeof continents[number];
export interface PfbCountry { code: string; continent: Continent }

// The browser names the countries, in the page's language. Not the continents: Chromium has no names for their codes.
const display = new Intl.DisplayNames([locale], { type: 'region' });

// countryName is a country's name in the page's language, or its code when the browser has no name for it.
export function countryName(code: string): string {
  try {
    return display.of(code) ?? code;
  } catch {
    return code; // not a well-formed code, such as one of a newer engine
  }
}

export const continentName = (c: Continent) => t(`pfb.continent.${c}`);

const byName = new Intl.Collator(locale).compare;
const sortCountries = (codes: string[]) => [...codes].sort((a, b) => byName(countryName(a), countryName(b)));

// countryNames names countries in one text: all of them, or the first most and how many more.
export function countryNames(codes: string[], most = Infinity): string {
  return someNames(sortCountries(codes).map(countryName), most);
}

// someNames is names in one text: all of them, or the first most and how many more.
export function someNames(names: string[], most: number): string {
  if (names.length <= most) return new Intl.ListFormat(locale).format(names);
  return t('pfb.countries.more', { names: new Intl.ListFormat(locale, { type: 'unit' }).format(names.slice(0, most)), count: names.length - most });
}

// fold is a text as a search compares it: without case and accents, and with a straight apostrophe.
const fold = (text: string) => text.normalize('NFD').replace(/\p{M}/gu, '').replace(/[‘’ʼ]/g, "'").toLowerCase();

// countryGroups are the continents with their countries, by name, those that match search only: a name of the country or
// the continent, or the code. Chosen codes that the table lacks come last, without a continent, so they can be left out.
export function countryGroups(table: PfbCountry[], chosen: string[], search: string): Array<{ continent?: Continent; codes: string[] }> {
  const wanted = fold(search.trim());
  const matches = (code: string, continent?: Continent) => !wanted || code.toLowerCase() === wanted || fold(countryName(code)).includes(wanted)
    || Boolean(continent && fold(continentName(continent)).includes(wanted));
  const groups: Array<{ continent?: Continent; codes: string[] }> = [...continents].sort((a, b) => byName(continentName(a), continentName(b)))
    .map((continent) => ({ continent, codes: sortCountries(table.filter((c) => c.continent === continent && matches(c.code, continent)).map((c) => c.code)) }));
  groups.push({ codes: sortCountries(chosen.filter((code) => matches(code) && !table.some((c) => c.code === code && continents.includes(c.continent)))) });
  return groups.filter((g) => g.codes.length > 0);
}
