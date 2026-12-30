import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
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
  const config = readFileSync(resolve(web, '.oxlintrc.json'), 'utf8');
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
// minified code (x.min.ts). A rule that reports every file it is given shows that none under src is left out.
it('has oxlint read every source file', () => {
  const folder = mkdtempSync(join(tmpdir(), 'oxlint-seen-'));
  try {
    writeFileSync(join(folder, 'seen.js'), "export default { meta: { name: 'seen' }, rules: { file: { create: (context) => ({ Program: (node) => context.report({ node, message: 'seen' }) }) } } };");
    writeFileSync(join(folder, 'config.json'), JSON.stringify({ jsPlugins: [join(folder, 'seen.js')], categories: { correctness: 'off' }, rules: { 'seen/file': 'error' } }));
    const run = spawnSync(resolve(web, 'node_modules/.bin/oxlint'), ['--config', join(folder, 'config.json'), '--format', 'json', 'src'], { cwd: web, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    const seen = new Set(JSON.parse(run.stdout).diagnostics.map((d) => d.filename));
    const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f)).map((f) => join('src', f));
    expect(sources.filter((f) => !seen.has(f))).toEqual([]);
  } finally {
    rmSync(folder, { recursive: true });
  }
});
