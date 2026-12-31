import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseSync, Visitor } from 'vite';
import { expect, it } from 'vitest';
import en from './locales/en.json';

const web = resolve(import.meta.dirname, '..');

// catalogArgs.ts types every t() call, so it must follow en.json: npm run catalog:types rewrites it.
it('has catalogArgs.ts as scripts/catalog-types.mjs writes it', () => {
  const fresh = execFileSync(process.execPath, [resolve(web, 'scripts/catalog-types.mjs'), '--print'], { encoding: 'utf8' });
  expect(readFileSync(resolve(import.meta.dirname, 'catalogArgs.ts'), 'utf8') === fresh, 'catalogArgs.ts is stale: run npm run catalog:types').toBe(true);
});

// literals are the strings a source file writes, and as patterns its templates that start as a key does (area.…), each
// ${…} matching within one dotted segment; a template such as `${name}.one` would match every key.
function literals(file: string, strings: Set<string>, patterns: RegExp[]) {
  const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const source = parseSync(file, readFileSync(file, 'utf8'));
  expect(source.errors, file).toEqual([]);
  new Visitor({
    Literal(node) {
      if (typeof node.value === 'string') strings.add(node.value);
    },
    TemplateLiteral(node) {
      const [head, ...rest] = node.quasis.map((part) => part.value.cooked ?? part.value.raw);
      if (rest.length === 0) strings.add(head);
      else if (/^[a-z][A-Za-z0-9]*\./.test(head)) patterns.push(new RegExp(`^${[head, ...rest].map(escape).join('[^.]*')}$`));
    },
  }).visit(source.program);
}

// A key no code names is dead weight a translator still translates. A key counts as used when a string in the source
// is the key, or the base of its plural family, or a template could build it. engine.* keys are the engine's, which
// internal/catalogcheck guards.
it('has no key the web UI does not use', () => {
  const strings = new Set<string>();
  const patterns: RegExp[] = [];
  // catalogArgs.ts names every key, so it proves no use.
  for (const file of readdirSync(import.meta.dirname, { recursive: true }) as string[]) {
    // Tests and their helpers prove no use: a key only a test names is still dead on the page.
    if (/\.tsx?$/.test(file) && file !== 'catalogArgs.ts' && !/\.test\.tsx?$/.test(file) && !file.startsWith('test/')) literals(resolve(import.meta.dirname, file), strings, patterns);
  }
  const used = (key: string) => strings.has(key) || patterns.some((pattern) => pattern.test(key));
  const plural = /\.(zero|one|two|few|many|other)$/;
  // A family has both forms en always has; a lone x.other (a label "Other") is a key of its own.
  const family = (key: string) => plural.test(key) && Object.hasOwn(en, key.replace(plural, '.one')) && Object.hasOwn(en, key.replace(plural, '.other'));
  const unused = Object.keys(en).filter((key) => !key.startsWith('engine.') && !used(key) && !(family(key) && used(key.replace(plural, ''))));
  expect(unused).toEqual([]);
});

const catalogOf = (file: string) => JSON.parse(readFileSync(resolve(import.meta.dirname, 'locales', file), 'utf8')) as Record<string, string>;
const placeholdersOf = (text: string) => [...new Set(text.match(/\{[A-Za-z][A-Za-z0-9_]*\}/g))].sort();
const pluralForm = /\.(zero|one|two|few|many|other)$/;

// faults are what a translation may not have: a key English lacks, an empty text, and placeholders that are not its English's.
// A plural form may have those of the same form or of x.other, as the languages differ in their forms and what each counts.
// A key the translation lacks is no fault: the page shows its English, or for a missing plural form the translation's x.other.
function faults(translation: Record<string, string>, english: Record<string, string>): string[] {
  return Object.entries(translation).flatMap(([key, text]) => {
    const sources = [key, ...(pluralForm.test(key) ? [key.replace(pluralForm, '.other')] : [])].filter((k) => Object.hasOwn(english, k));
    if (sources.length === 0) return [`${key}: not in en.json`];
    if (!text.trim()) return [`${key}: empty`];
    const [got, ...want] = [text, ...sources.map((k) => english[k])].map((s) => placeholdersOf(s).join(' '));
    return want.includes(got) ? [] : [`${key}: has ${got || 'no placeholder'}, English has ${want[0] || 'none'}`];
  });
}

it('finds what is wrong in a translation', () => {
  const english = { a: 'Save {name}', b: 'Close', 'n.one': '{count} file', 'n.other': '{count} files' };
  expect(faults({ a: '{name} enregistrer', 'n.one': '{count} fichier', 'n.many': '{count} de fichiers', 'n.other': '{count} fichiers' }, english)).toEqual([]);
  expect(faults({ a: 'Enregistrer {nom}', b: ' ', c: 'Quoi', 'n.one': 'Un fichier' }, english)).toEqual([
    'a: has {nom}, English has {name}', 'b: empty', 'c: not in en.json', 'n.one: has no placeholder, English has {count}']);
});

it.each(readdirSync(resolve(import.meta.dirname, 'locales')).filter((file) => file.endsWith('.json') && file !== 'en.json'))('has nothing wrong in %s', (file) => {
  const translation = catalogOf(file);
  expect(faults(translation, en)).toEqual([]);
  expect(Object.keys(translation), 'the keys are sorted').toEqual(Object.keys(translation).sort());
});
