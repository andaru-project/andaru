import { beforeEach, expect, it, vi } from 'vitest';
import { keepReturnPath, openReturnPath } from './pages';

let stored: Map<string, string>;

beforeEach(() => {
  stored = new Map();
  // jsdom here has no storage.
  vi.stubGlobal('sessionStorage', {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => { stored.set(key, value); },
    removeItem: (key: string) => { stored.delete(key); },
  });
  window.history.replaceState(null, '', '/');
});

const here = () => window.location.pathname + window.location.search + window.location.hash;

it('opens the page wanted before the sign-in, once', () => {
  window.history.replaceState(null, '', '/system/audit?category=protected#last');
  keepReturnPath();
  window.history.replaceState(null, '', '/');
  openReturnPath();
  expect(here()).toBe('/system/audit?category=protected#last');
  window.history.replaceState(null, '', '/');
  openReturnPath();
  expect(here()).toBe('/');
});

it('keeps the page wanted when a failed sign-in is tried again from the front page', () => {
  window.history.replaceState(null, '', '/system/addons/unifi');
  keepReturnPath();
  window.history.replaceState(null, '', '/');
  keepReturnPath();
  openReturnPath();
  expect(here()).toBe('/system/addons/unifi');
});

it('leaves a page opened meanwhile alone', () => {
  window.history.replaceState(null, '', '/system/audit');
  keepReturnPath();
  window.history.replaceState(null, '', '/changes');
  openReturnPath();
  expect(here()).toBe('/changes');
  expect(stored.size).toBe(0);
});

it.each([
  'https://evil.example/changes', '//evil.example/changes', '/\\evil.example/changes', '\\\\evil.example/changes', '/\t/evil.example/changes',
  '//[', 'javascript:alert(1)', 'changes', '/.//evil.example/changes', '/api/v1/session', '/unknown', '',
])('does not open %j, which is not one of its pages', (path) => {
  stored.set('andaru.returnPath', path);
  const replace = vi.spyOn(window.history, 'replaceState');
  openReturnPath();
  expect(replace).not.toHaveBeenCalled();
  expect(here()).toBe('/');
  expect(stored.size).toBe(0);
  replace.mockRestore();
});

it('signs in without storage', () => {
  vi.stubGlobal('sessionStorage', { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } });
  window.history.replaceState(null, '', '/changes');
  expect(keepReturnPath).not.toThrow();
  window.history.replaceState(null, '', '/');
  expect(openReturnPath).not.toThrow();
});
