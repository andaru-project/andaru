import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

// Nothing turns the guard off for a file: no disable comment names it or disables every rule, and the config turns it
// on once, for every source file but tests.
it('has no way around the guard', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const text = (f) => readFileSync(resolve(web, 'src', f), 'utf8');
  expect(sources.filter((f) => text(f).includes('no-literal-text')), 'eslint-disable of andaru/no-literal-text').toEqual([]);
  expect(sources.filter((f) => /eslint-disable(-next-line|-line)?\s*(\*\/|$)/m.test(text(f))), 'eslint-disable of every rule').toEqual([]);
  const config = readFileSync(resolve(web, 'eslint.config.js'), 'utf8');
  expect(config.match(/'andaru\/no-literal-text'/g)).toEqual(["'andaru/no-literal-text'"]);
  expect(config).toContain("rules: { 'andaru/no-literal-text': 'error' }");
  expect(config).toContain("ignores: ['src/test/**', 'src/**/*.test.{ts,tsx}'],");
});
