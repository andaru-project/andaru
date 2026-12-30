import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

// Nothing turns the guard off for a file: no disable comment names it or disables every rule, and the config turns it
// on once, for every source file but tests, ignores only what is built, and has no other config or ignore file below it.
it('has no way around the guard', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const text = (f) => readFileSync(resolve(web, 'src', f), 'utf8');
  expect(sources.filter((f) => text(f).includes('no-literal-text')), 'a disable comment of andaru/no-literal-text').toEqual([]);
  expect(sources.filter((f) => /(eslint|oxlint)-disable(-next-line|-line)?(?![-\w])(?![ \t]+[@a-z])/.test(text(f))), 'a disable comment of every rule').toEqual([]);
  const config = readFileSync(resolve(web, '.oxlintrc.json'), 'utf8');
  expect(JSON.parse(config).ignorePatterns).toEqual(['dist', 'dist-*']);
  expect(readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /oxlint/.test(f))).toEqual([]);
  // oxlint also skips what .eslintignore and git's ignore files name.
  expect(existsSync(resolve(web, '.eslintignore'))).toBe(false);
  expect(execFileSync('git', ['ls-files', '-ci', '--exclude-standard', '--', 'src'], { cwd: web, encoding: 'utf8' })).toBe('');
  expect(readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.gitignore$/.test(f))).toEqual([]);
  expect(config.match(/andaru\/no-literal-text/g)).toHaveLength(1);
  expect(JSON.parse(config).overrides).toContainEqual({
    files: ['src/**/*.{ts,tsx}'],
    excludeFiles: ['src/test/**', 'src/**/*.test.{ts,tsx}'],
    rules: { 'andaru/no-literal-text': 'error' },
  });
});
