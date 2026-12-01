import { ESLint } from 'eslint';
import tseslint from 'typescript-eslint';
import rule from './no-literal-text.js';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import untranslated from './untranslated.json' with { type: 'json' };

const web = resolve(import.meta.dirname, '..');

// The list holds only files that still show untranslated text: one translated leaves it, so the guard covers it.
it('lists only files that still have untranslated text', async () => {
  expect(untranslated).toEqual([...new Set(untranslated)].sort());
  for (const file of untranslated) expect(existsSync(resolve(web, file)), file).toBe(true);
  // The rule alone, on the listed files the project config leaves out.
  const eslint = new ESLint({
    cwd: web,
    overrideConfigFile: true,
    overrideConfig: {
      files: ['**/*.{ts,tsx}'],
      languageOptions: { parser: tseslint.parser },
      linterOptions: { reportUnusedDisableDirectives: 'off' },
      plugins: { andaru: { rules: { 'no-literal-text': rule } } },
      rules: { 'andaru/no-literal-text': 'error' },
    },
  });
  const results = await eslint.lintFiles(untranslated);
  // A file that does not parse would look translated: it fails here instead.
  expect(results.filter((r) => r.fatalErrorCount > 0).map((r) => r.filePath)).toEqual([]);
  const clean = results.filter((r) => !r.messages.some((m) => m.ruleId === 'andaru/no-literal-text')).map((r) => r.filePath);
  expect(clean, 'translated: remove from eslint/untranslated.json').toEqual([]);
}, 120_000);

// Nothing turns the guard off for a file: no disable comment names it, and the config exempts tests alone.
it('has no way around the guard but the list', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const disabled = sources.filter((f) => readFileSync(resolve(web, 'src', f), 'utf8').includes('no-literal-text'));
  expect(disabled, 'eslint-disable of andaru/no-literal-text').toEqual([]);
  const config = readFileSync(resolve(web, 'eslint.config.js'), 'utf8');
  expect(config).toContain("ignores: ['src/test/**', 'src/**/*.test.{ts,tsx}', ...untranslated]");
});
