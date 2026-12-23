import { describe, expect, it } from 'vitest';
import { continentName, continents, countryGroups, countryName, countryNames, type PfbCountry } from './pfbCountries';

const table: PfbCountry[] = [
  { code: 'BR', continent: 'southAmerica' }, { code: 'DE', continent: 'europe' }, { code: 'FR', continent: 'europe' }, { code: 'XK', continent: 'europe' }, { code: 'JP', continent: 'asia' },
];

describe('countries', () => {
  it('names countries and continents, and shows a code it cannot name as it is', () => {
    expect(countryName('DE')).toBe('Germany');
    expect(countryName('XK')).toBe('Kosovo');
    expect(countryName('not a code')).toBe('not a code');
    expect(continents.map(continentName)).toEqual(['Africa', 'Antarctica', 'Asia', 'Europe', 'North America', 'Oceania', 'South America']);
  });

  it('names several by name, and counts those past the most', () => {
    expect(countryNames([])).toBe('');
    expect(countryNames(['JP', 'DE'])).toBe('Germany and Japan');
    expect(countryNames(['JP', 'DE', 'BR', 'FR', 'XK'], 3)).toBe('Brazil, France, Germany and 2 more');
  });

  it('groups the countries by continent, both by name', () => {
    expect(countryGroups(table, [], '')).toEqual([
      { continent: 'asia', codes: ['JP'] }, { continent: 'europe', codes: ['FR', 'DE', 'XK'] }, { continent: 'southAmerica', codes: ['BR'] },
    ]);
  });

  it('finds a country by its name, its code or its continent', () => {
    expect(countryGroups(table, [], 'germ')).toEqual([{ continent: 'europe', codes: ['DE'] }]);
    expect(countryGroups(table, [], ' xk ')).toEqual([{ continent: 'europe', codes: ['XK'] }]);
    expect(countryGroups(table, [], 'europe')).toEqual([{ continent: 'europe', codes: ['FR', 'DE', 'XK'] }]);
    expect(countryGroups(table, [], 'nowhere')).toEqual([]);
  });

  it('finds a name typed without its accents, and with a straight apostrophe', () => {
    const codes = (search: string) => countryGroups([{ code: 'TR', continent: 'asia' }, { code: 'CW', continent: 'northAmerica' }, { code: 'CI', continent: 'africa' }], [], search).flatMap((g) => g.codes);
    expect(codes('curacao')).toEqual(['CW']);
    expect(codes('Curaçao')).toEqual(['CW']);
    expect(codes("cote d'ivoire")).toEqual(['CI']);
    expect(codes('CÔTE D’IVOIRE')).toEqual(['CI']);
    expect(codes('turk')).toEqual(['TR']);
  });

  it('keeps chosen codes that the table lacks, or has on a continent it does not know', () => {
    expect(countryGroups([...table, { code: 'US', continent: 'atlantis' as never }], ['DE', 'US', 'ZZ'], '').at(-1)).toEqual({ codes: expect.arrayContaining(['US', 'ZZ']) });
    expect(countryGroups([], ['DE'], '')).toEqual([{ codes: ['DE'] }]);
  });
});
