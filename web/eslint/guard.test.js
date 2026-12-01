import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

// Nothing turns the guard off for a file: no disable comment names it, and the config exempts tests alone.
it('has no way around the guard', () => {
  const sources = readdirSync(resolve(web, 'src'), { recursive: true }).filter((f) => /\.tsx?$/.test(f));
  const disabled = sources.filter((f) => readFileSync(resolve(web, 'src', f), 'utf8').includes('no-literal-text'));
  expect(disabled, 'eslint-disable of andaru/no-literal-text').toEqual([]);
  const config = readFileSync(resolve(web, 'eslint.config.js'), 'utf8');
  expect(config).toContain("ignores: ['src/test/**', 'src/**/*.test.{ts,tsx}'],");
});
