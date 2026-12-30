import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

// Nothing turns the guard off for a file: no disable comment names it or disables every rule, and the config turns it
// on once, for every source file but tests.
it('has no way around the guard', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const text = (f) => readFileSync(resolve(web, 'src', f), 'utf8');
  expect(sources.filter((f) => text(f).includes('no-literal-text')), 'a disable comment of andaru/no-literal-text').toEqual([]);
  expect(sources.filter((f) => /(eslint|oxlint)-disable(-next-line|-line)?\s*(\*\/|$)/m.test(text(f))), 'a disable comment of every rule').toEqual([]);
  const config = readFileSync(resolve(web, '.oxlintrc.json'), 'utf8');
  expect(config.match(/andaru\/no-literal-text/g)).toHaveLength(1);
  expect(JSON.parse(config).overrides).toContainEqual({
    files: ['src/**/*.{ts,tsx}'],
    excludeFiles: ['src/test/**', 'src/**/*.test.{ts,tsx}'],
    rules: { 'andaru/no-literal-text': 'error' },
  });
});
