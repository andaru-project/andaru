import { ESLint } from 'eslint';
import tseslint from 'typescript-eslint';
import rule from './no-literal-text.js';
import { existsSync } from 'node:fs';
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
  const clean = results.filter((r) => !r.messages.some((m) => m.ruleId === 'andaru/no-literal-text')).map((r) => r.filePath);
  expect(clean, 'translated: remove from eslint/untranslated.json').toEqual([]);
}, 120_000);
