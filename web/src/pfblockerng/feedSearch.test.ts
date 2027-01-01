import { describe, expect, it } from 'vitest';
import type { PfbCatalogFeed } from '../pfbCatalog';
import { factValues, searchFeeds, sortFeeds } from './feedSearch';

const feed = (name: string, more: Partial<PfbCatalogFeed> = {}): PfbCatalogFeed => ({ id: name, name, shortName: '', categories: [], source: '', ...more });
const names = (feeds: PfbCatalogFeed[]) => feeds.map((f) => f.name);

describe('the search of the feeds catalog', () => {
  const feeds = [feed('blocklist.de - All', { shortName: 'BlockListDE_All' }), feed('CINS Army', { shortName: 'CINS_badguys' }), feed('Spamhaus - DROP'), feed('Spamhaus - EDROP')];

  it.each([
    ['', names(feeds), false],
    ['army cins', ['CINS Army'], false],
    ['badguys', ['CINS Army'], false],
    ['Block List', ['blocklist.de - All'], false],
    ['listde_all', ['blocklist.de - All'], false],
    ['drop spamhaus', ['Spamhaus - DROP', 'Spamhaus - EDROP'], false],
    // A wrong, a missing and an extra letter, and two swapped ones.
    ['spemhaus', ['Spamhaus - DROP', 'Spamhaus - EDROP'], true],
    ['spmhaus', ['Spamhaus - DROP', 'Spamhaus - EDROP'], true],
    ['spammhaus', ['Spamhaus - DROP', 'Spamhaus - EDROP'], true],
    ['spahmaus', ['Spamhaus - DROP', 'Spamhaus - EDROP'], true],
    // Two mistakes, and a word too short to guess at.
    ['spemhous', [], false],
    ['amry', [], false],
  ])('finds for %j', (query, found, similar) => {
    const result = searchFeeds(feeds, query);
    expect([names(result.found), result.similar]).toEqual([found, similar]);
  });
});

describe('the order and the filters of the feeds catalog', () => {
  it('sorts by name, and by first publication with what is unknown last', () => {
    const feeds = [feed('b', { firstPublished: '2010-05' }), feed('List 10'), feed('List 9'), feed('a', { firstPublished: '2010' }), feed('c', { firstPublished: '< 2010' })];
    expect(names(sortFeeds(feeds, 'name'))).toEqual(['a', 'b', 'c', 'List 9', 'List 10']);
    expect(names(sortFeeds(feeds, 'first'))).toEqual(['c', 'a', 'b', 'List 9', 'List 10']);
  });

  it('finds a license of several by each, and what is not known as unknown', () => {
    expect(factValues(feed('a', { license: 'MIT OR GPL-2.0-only' }), 'license')).toEqual(['MIT', 'GPL-2.0-only']);
    expect(factValues(feed('a', { license: 'MIT AND BSD-3-Clause' }), 'license')).toEqual(['MIT', 'BSD-3-Clause']);
    expect(factValues(feed('a'), 'license')).toEqual(['unknown']);
    expect(factValues(feed('a'), 'languages')).toEqual([]);
    expect(factValues(feed('a', { languages: ['de', 'fr'] }), 'languages')).toEqual(['de', 'fr']);
    expect(factValues(feed('a', { credential: 'x' }), 'account')).toEqual(['yes']);
  });
});
