import { highlightTree } from '@lezer/highlight';
import { describe, expect, it } from 'vitest';
import type { PfbContent } from '../pfblockerng';
import { languageOf, partClasses } from './lineEditor';

// The parts of a text, each with what its colour says it is.
function parts(text: string, content?: PfbContent) {
  const out: Array<[string, string]> = [];
  highlightTree(languageOf(content).parser.parse(text), partClasses, (from, to, name) => out.push([text.slice(from, to), name.replace('line-', '')]));
  return out;
}

describe('the parts of a Custom List', () => {
  it.each<[string, Array<[string, string]>]>([
    ['example.com', [['example.com', 'name']]],
    ['example.com # note', [['example.com', 'name'], ['# note', 'comment']]],
    ['.example.net', [['.', 'mark'], ['example.net', 'name']]],
    ['||example.org^', [['||', 'mark'], ['example.org', 'name'], ['^', 'mark']]],
    ['  @@||ok.example.org^$important', [['@@||', 'mark'], ['ok.example.org', 'name'], ['^', 'mark'], ['$important', 'options']]],
    ['||*.ads.example^ # note', [['||*.', 'mark'], ['ads.example', 'name'], ['^', 'mark'], ['# note', 'comment']]],
    ['/^a b#c$/', [['/^a b#c$/', 'regex']]],
    ['@@/^ok[0-9]/$important', [['@@', 'mark'], ['/^ok[0-9]/', 'regex'], ['$important', 'options']]],
    ['/^ads #[0-9]/ # see /b/ # c', [['/^ads #[0-9]/', 'regex'], ['# see /b/ # c', 'comment']]],
    ['! note', [['! note', 'comment']]],
    ['[Adblock Plus 2.0]', [['[Adblock Plus 2.0]', 'comment']]],
    ['[2001:db8::1]', [['[2001:db8::1]', 'name']]],
    ['', []],
  ])('of domains: %j, alone and among others', (line, want) => {
    expect(parts(line, 'domains')).toEqual(want);
    expect(parts(`||before.example^\n${line}\nafter.example`, 'domains').slice(3, -1)).toEqual(want);
  });

  it('tells an entry from a comment in the other lists', () => {
    expect(parts('^ads\\#1\\. # note', 'regex')).toEqual([['^ads\\#1\\.', 'regex'], ['# note', 'comment']]);
    expect(parts('^ads#1\\.\nads\\\\#2\\', 'regex')).toEqual([['^ads', 'regex'], ['#1\\.', 'comment'], ['ads\\\\', 'regex'], ['#2\\', 'comment']]);
    expect(parts('zip\n# note', 'tlds')).toEqual([['zip', 'name'], ['# note', 'comment']]);
    expect(parts('192.0.2.0/24#net')).toEqual([['192.0.2.0/24', 'name'], ['#net', 'comment']]);
  });

  it('gives a line that is longer than any entry no colours', () => {
    expect(parts(`/${'a'.repeat(2000)}\nexample.com`, 'domains')).toEqual([['example.com', 'name']]);
  });
});
