import { describe, expect, it, vi } from 'vitest';

vi.mock('./locales/en.json', () => ({
  default: {
    'engine.x.named': 'Object {name} is {state}.',
    'engine.x.rules.one': '{count} rule',
    'engine.x.rules.other': '{count} rules',
  },
}));

const { engineText, localized } = await import('./i18n');

describe('engineText with params', () => {
  it('fills params, booleans included, and picks plural forms', () => {
    expect(engineText({ message: 'English', key: 'x.named', params: { name: 'lan', state: true } })).toBe('Object lan is true.');
    expect(engineText({ message: 'English', key: 'x.rules', params: { count: 1 } })).toBe('1 rule');
    expect(engineText({ message: 'English', key: 'x.rules', params: { count: 3 } })).toBe('3 rules');
  });

  it('keeps the English when a value its text names is missing or not a scalar', () => {
    expect(engineText({ message: 'English', key: 'x.named', params: { name: 'lan' } })).toBe('English');
    const nested = { name: { deep: 1 }, state: 'up' } as unknown as Record<string, string>;
    expect(engineText({ message: 'English', key: 'x.named', params: nested })).toBe('English');
    expect(engineText({ message: 'English', key: 'x.rules' })).toBe('English');
    expect(engineText({ message: 'English', key: 'toString' })).toBe('English');
  });

  it('localizes a copy, keeping its other fields', () => {
    const finding = { message: 'English', key: 'x.rules', params: { count: 2 }, path: '/a' };
    expect(localized(finding)).toEqual({ ...finding, message: '2 rules' });
    expect(finding.message).toBe('English');
  });
});
