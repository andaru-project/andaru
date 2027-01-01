import { locale } from '../i18n';
import type { PfbCatalogFeed } from '../pfbCatalog';

// The search, the order and the filters of pfBlockerNG's catalog of feeds, as on pfSense: adapted, with changes, from
// pfBlockerNG's pfblockerng_feeds_catalog.js, which is licensed under the Apache License, Version 2.0
// (http://www.apache.org/licenses/LICENSE-2.0).
// Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
// Copyright (c) 2015-2024 BBcan177@gmail.com

// holdsSimilar says whether text holds word, or with one mistake in it: a wrong, missing or extra letter, or two swapped ones.
function holdsSimilar(text: string, word: string) {
  const near = (a: string, b: string) => {
    let i = 0;
    while (i < a.length && a[i] === b[i]) i++;
    const [x, y] = [a.slice(i), b.slice(i)];
    return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
  };
  for (let from = 0; from < text.length; from++) {
    for (const length of [word.length - 1, word.length, word.length + 1]) {
      if (from + length <= text.length && near(word, text.slice(from, from + length))) return true;
    }
  }
  return false;
}

// plain is text in lower case, without punctuation.
export const plain = (text: string) => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

// searchFeeds are the feeds whose name or short name has every word of query, in any order; when none has, those with names
// similar to it.
export function searchFeeds(feeds: PfbCatalogFeed[], query: string): { found: PfbCatalogFeed[]; similar: boolean } {
  const words = plain(query).split(' ');
  // Without blanks, "block list" finds "Blocklist".
  const texts = feeds.map((f) => [f.name, f.shortName].map((name) => plain(name).replaceAll(' ', '')).join(' '));
  const matching = (holds: (text: string, word: string) => boolean) => feeds.filter((_, i) => words.every((word) => holds(texts[i], word)));
  const exact = matching((text, word) => text.includes(word));
  if (exact.length > 0) return { found: exact, similar: false };
  const near = matching((text, word) => text.includes(word) || (word.length >= 5 && holdsSimilar(text, word)));
  return { found: near, similar: near.length > 0 };
}

export type FeedOrder = 'name' | 'first';

// day is the first publication as a number to sort by: 2010-05, or < 2010, which is just before that year.
function day(written = '') {
  const [, before, date] = /^(<)?\D*([\d-]+)$/.exec(written) ?? [];
  return date === undefined ? Infinity : Date.parse(date) - (before ? 1 : 0);
}

// sortFeeds are the feeds by name, or by first publication, where those without a date come last.
export function sortFeeds(feeds: PfbCatalogFeed[], by: FeedOrder): PfbCatalogFeed[] {
  const names = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' });
  // Of two without a date the difference is NaN, and the names decide.
  return [...feeds].sort((a, b) => (by === 'first' ? day(a.firstPublished) - day(b.firstPublished) : 0) || names.compare(a.name, b.name));
}

export const feedFacts = ['languages', 'license', 'commercialUse', 'account'] as const;
export type FeedFact = typeof feedFacts[number];
export const unknownFact = 'unknown';

// factValues are what a feed can be filtered by for a fact. A license of several is found by each.
export function factValues(feed: PfbCatalogFeed, fact: FeedFact): string[] {
  if (fact === 'languages') return feed.languages ?? [];
  if (fact === 'account') return [feed.credential ? 'yes' : 'no'];
  return (feed[fact] ?? unknownFact).split(/ (?:OR|AND) /);
}
