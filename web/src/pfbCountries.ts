import { locale, t } from './i18n';

// The countries a list can hold, as GET /api/v1/pfblockerng/countries serves them: codes, sorted by continent only.
export const continents = ['africa', 'antarctica', 'asia', 'europe', 'northAmerica', 'oceania', 'southAmerica'] as const;
export type Continent = typeof continents[number];
export interface PfbCountry { code: string; continent: Continent }

// The browser names countries by their codes, and continents by those of the United Nations, in the page's language.
const regions: Record<Continent, string> = { africa: '002', antarctica: 'AQ', asia: '142', europe: '150', northAmerica: '003', oceania: '009', southAmerica: '005' };
const display = new Intl.DisplayNames([locale], { type: 'region' });

// countryName is a country's name in the page's language, or its code when the browser has no name for it.
export function countryName(code: string): string {
  try {
    return display.of(code) ?? code;
  } catch {
    return code; // not a well-formed code, such as one of a newer engine
  }
}

export const continentName = (c: Continent) => countryName(regions[c]);

const byName = new Intl.Collator(locale).compare;
export const sortCountries = (codes: string[]) => [...codes].sort((a, b) => byName(countryName(a), countryName(b)));

// countryNames names countries in one text: all of them, or the first most and how many more.
export function countryNames(codes: string[], most = Infinity): string {
  const names = sortCountries(codes).map(countryName);
  if (names.length <= most) return new Intl.ListFormat(locale).format(names);
  return t('pfb.countries.more', { names: new Intl.ListFormat(locale, { type: 'unit' }).format(names.slice(0, most)), count: names.length - most });
}

// countryGroups are the continents with their countries, by name, those that match search only: a name of the country or
// the continent, or the code. Chosen codes that the table lacks come last, without a continent, so they can be left out.
export function countryGroups(table: PfbCountry[], chosen: string[], search: string): Array<{ continent?: Continent; codes: string[] }> {
  const wanted = search.trim().toLocaleLowerCase(locale);
  const matches = (code: string, continent?: Continent) => !wanted || code.toLowerCase() === wanted || countryName(code).toLocaleLowerCase(locale).includes(wanted)
    || Boolean(continent && continentName(continent).toLocaleLowerCase(locale).includes(wanted));
  const groups: Array<{ continent?: Continent; codes: string[] }> = [...continents].sort((a, b) => byName(continentName(a), continentName(b)))
    .map((continent) => ({ continent, codes: sortCountries(table.filter((c) => c.continent === continent && matches(c.code, continent)).map((c) => c.code)) }));
  groups.push({ codes: sortCountries(chosen.filter((code) => matches(code) && !table.some((c) => c.code === code && continents.includes(c.continent)))) });
  return groups.filter((g) => g.codes.length > 0);
}
