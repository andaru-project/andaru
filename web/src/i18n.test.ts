import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import untranslated from '../eslint/untranslated.json';
import { pickLocale, t } from './i18n';
import en from './locales/en.json';

describe('t', () => {
  it('fills placeholders and picks plural forms', () => {
    expect(t('frame.timeZone.preview', { time: '12:00' })).toBe('Preview: 12:00');
    expect(t('shell.notifications.count', { count: 1, severity: 'warning' })).toBe('1 notification, highest severity warning');
    expect(t('shell.notifications.count', { count: 3, severity: 'critical' })).toBe('3 notifications, highest severity critical');
  });

  it('shows a missing key or argument as itself', () => {
    expect(t('no.such.key')).toBe('no.such.key');
    expect(t('toString')).toBe('toString');
    expect(t('frame.timeZone.preview')).toBe('Preview: {time}');
    expect(t('frame.timeZone.preview', {})).not.toContain('function');
  });
});

describe('pickLocale', () => {
  it('takes the stored pick, then the browser languages Andaru ships, then en', () => {
    expect(pickLocale('en', ['de'])).toBe('en');
    expect(pickLocale('xx', ['de-DE', 'en-GB'])).toBe('en');
    expect(pickLocale(null, ['de'])).toBe('en');
    expect(pickLocale('EN', [])).toBe('en');
    const shipped = ['en', 'de', 'pt-BR'];
    expect(pickLocale('DE', ['pt'], shipped)).toBe('de');
    expect(pickLocale('xx', ['fr', 'de-AT', 'pt'], shipped)).toBe('de');
    expect(pickLocale(null, ['pt'], shipped)).toBe('pt-BR');
    expect(pickLocale(null, ['pt-br'], shipped)).toBe('pt-BR');
    expect(pickLocale(null, ['fr'], shipped)).toBe('en');
  });
});

// Every key the guarded files ask for is in en.json, so no screen shows a key instead of its text.
it('has every key the moved files use', () => {
  const catalog = en as Record<string, string>;
  const web = resolve(import.meta.dirname, '..');
  // readdirSync, not globSync: CI runs Node 20.
  const guarded = (readdirSync(resolve(web, 'src'), { recursive: true }) as string[])
    .map((file) => `src/${file}`)
    .filter((file) => /\.tsx?$/.test(file) && !file.includes('.test.') && !file.startsWith('src/test/') && !(untranslated as string[]).includes(file));
  expect(guarded).toContain('src/Shell.tsx');
  for (const file of guarded) {
    for (const [, , key] of readFileSync(resolve(web, file), 'utf8').replace(/^\s*\/\/.*$/gm, '').matchAll(/\bt\((['"])([^'"]+)\1/g)) {
      expect(catalog[key] ?? catalog[`${key}.other`], `${file}: ${key}`).toBeDefined();
    }
  }
});
