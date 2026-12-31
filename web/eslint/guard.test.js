import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

// Nothing turns the guard off for a file: no disable comment names it or disables every rule, and the config turns it
// on once, for every source file but tests, ignores only what is built, and has no other config below it nor a file of suppressions.
it('has no way around the guard', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const text = (f) => readFileSync(resolve(web, 'src', f), 'utf8');
  expect(sources.filter((f) => text(f).includes('no-literal-text')), 'a disable comment of andaru/no-literal-text').toEqual([]);
  expect(sources.filter((f) => /(eslint|oxlint)-disable(-next-line|-line)?(?![-\w])(?![ \t]+[@a-z])/.test(text(f))), 'a disable comment of every rule').toEqual([]);
  const config = readFileSync(resolve(web, '.oxlintrc.json'), 'utf8').replace(/^ *\/\/.*$/gm, '');
  expect(JSON.parse(config).ignorePatterns).toEqual(['/dist', '/dist-*']);
  expect(readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /oxlint/.test(f))).toEqual([]);
  expect(existsSync(resolve(web, 'oxlint-suppressions.json'))).toBe(false);
  expect(config.match(/andaru\/no-literal-text/g)).toHaveLength(1);
  expect(JSON.parse(config).overrides).toContainEqual({
    files: ['src/**/*.{ts,tsx}'],
    excludeFiles: ['src/test/**', 'src/**/*.test.{ts,tsx}'],
    rules: { 'andaru/no-literal-text': 'error' },
  });
});

// oxlint leaves files out on its own: what an ignore file names (.eslintignore, git's), and names it takes for
// minified code (x.min.ts). Its own list of the files it reads shows that none under src is left out.
it('has oxlint read every source file', () => {
  const read = execFileSync(process.execPath, [resolve(web, 'node_modules/oxlint/bin/oxlint'), '--debug', 'files'], { cwd: web, encoding: 'utf8' }).split('\n');
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f)).map((f) => join('src', f));
  expect(sources.filter((f) => !read.includes(f))).toEqual([]);
});
