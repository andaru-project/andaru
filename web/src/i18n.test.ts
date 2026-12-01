import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import translated from '../eslint/translated.json';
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
    expect(t('frame.timeZone.preview')).toBe('Preview: {time}');
  });
});

describe('pickLocale', () => {
  it('takes the stored pick, then the browser languages Andaru ships, then en', () => {
    expect(pickLocale('en', ['de'])).toBe('en');
    expect(pickLocale('xx', ['de-DE', 'en-GB'])).toBe('en');
    expect(pickLocale(null, ['de'])).toBe('en');
  });
});

// Every key the translated files ask for is in en.json, so no screen shows a key instead of its text.
it('has every key the moved files use', () => {
  const catalog = en as Record<string, string>;
  for (const file of translated) {
    for (const [, key] of readFileSync(file, 'utf8').matchAll(/\bt\('([^']+)'/g)) {
      expect(catalog[key] ?? catalog[`${key}.other`], `${file}: ${key}`).toBeDefined();
    }
  }
});
