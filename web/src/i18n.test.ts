import { describe, expect, it, vi } from 'vitest';
import { addonTexts, chooseLocale, engineText, languageName, pickLocale, t } from './i18n';
import en from './locales/en.json';

describe('t', () => {
  it('fills placeholders and picks plural forms', () => {
    expect(t('frame.timeZone.preview', { time: '12:00' })).toBe('Preview: 12:00');
    expect(t('shell.notifications.count', { count: 1, severity: 'warning' })).toBe('1 notification, highest severity warning');
    expect(t('shell.notifications.count', { count: 3, severity: 'critical' })).toBe('3 notifications, highest severity critical');
  });

  it('shows a missing key or argument as itself', () => {
    // @ts-expect-error the compiler refuses a key en.json lacks
    expect(t('no.such.key')).toBe('no.such.key');
    // @ts-expect-error even one of Object.prototype's
    expect(t('toString')).toBe('toString');
    // @ts-expect-error and a missing argument
    expect(t('frame.timeZone.preview')).toBe('Preview: {time}');
    // @ts-expect-error or an empty one
    expect(t('frame.timeZone.preview', {})).not.toContain('function');
  });

  it('holds arguments to the placeholders of the text', () => {
    // @ts-expect-error a misspelt name
    t('frame.timeZone.preview', { tme: '12:00' });
    // @ts-expect-error an extra name
    t('frame.timeZone.preview', { time: '12:00', zone: 'UTC' });
    // @ts-expect-error any name for a text without placeholders
    t('common.save', { time: '12:00' });
    // @ts-expect-error a plural family without its count
    t('shell.notifications.count', { severity: 'warning' });
    // @ts-expect-error a plural form by its own key
    t('shell.notifications.count.one', { count: 1, severity: 'warning' });
    // @ts-expect-error a count that is not a number
    t('shell.notifications.count', { count: '1', severity: 'warning' });
    const wide: string = 'common.save';
    // @ts-expect-error a key the compiler cannot see
    t(wide);
    const c = Math.random() > 1;
    // @ts-expect-error a union of keys, one with placeholders, without arguments
    t(c ? 'common.save' : 'frame.timeZone.preview');
    expect(t('interfaces.lldp.capability.other')).toBe('Other'); // a lone .other is no plural family
    expect(t('common.save', {})).toBe(t('common.save'));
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
    expect(pickLocale(null, ['zh-Hant-TW'], ['en', 'zh-Hans', 'zh-Hant'])).toBe('zh-Hant');
    expect(pickLocale(null, ['sr-Latn-RS'], ['en', 'sr-Cyrl', 'sr-Latn'])).toBe('sr-Latn');
    expect(pickLocale('xx', ['fr', 'de-AT', 'pt'], shipped)).toBe('de');
    expect(pickLocale(null, ['pt'], shipped)).toBe('pt-BR');
    expect(pickLocale(null, ['pt-br'], shipped)).toBe('pt-BR');
    expect(pickLocale(null, ['fr'], shipped)).toBe('en');
  });
});

describe('engineText', () => {
  it('shows a keyed engine message from the catalog, and its English otherwise', () => {
    expect(engineText({ message: 'English', key: 'openvpn.notRunning' })).toBe(en['engine.openvpn.notRunning']);
    expect(engineText({ message: 'From a newer engine', key: 'no.such.key' })).toBe('From a newer engine');
    expect(engineText({ message: 'Unkeyed' })).toBe('Unkeyed');
  });

  it('gives no text, rather than throwing, for a message the engine sent malformed', () => {
    expect(engineText(null as never)).toBe('');
    expect(engineText('text' as never)).toBe('');
    expect(engineText({ message: 7 as never })).toBe('');
    expect(engineText({ message: 7 as never, key: 'no.such.key' })).toBe('');
    expect(engineText({ message: 'Sent English', key: 'openvpn.notRunning', params: [] as never })).toBe(en['engine.openvpn.notRunning']);
    expect(engineText({ message: 'Sent English', key: 'common.detail', params: 'detail' as never })).toBe('Sent English');
  });
});

describe('languageName', () => {
  it('names a tag it cannot read as the tag itself', () => {
    expect(languageName('not a tag!')).toBe('not a tag!');
  });
});

describe('chooseLocale', () => {
  it('reloads only for a shipped locale other than the current one', () => {
    const reload = vi.fn();
    const stored = new Map<string, string>();
    vi.stubGlobal('localStorage', { setItem: (key: string, value: string) => { stored.set(key, value); } });
    chooseLocale('en', reload, ['en', 'de']);
    chooseLocale('xx', reload, ['en', 'de']);
    expect(reload).not.toHaveBeenCalled();
    chooseLocale('de', reload, ['en', 'de']);
    expect(stored.get('andaru.locale')).toBe('de');
    expect(reload).toHaveBeenCalledTimes(1);
    vi.unstubAllGlobals();
  });

  it('does not reload when the browser blocks storage', () => {
    const reload = vi.fn();
    vi.stubGlobal('localStorage', { setItem: () => { throw new Error('blocked'); } });
    chooseLocale('de', reload, ['en', 'de']);
    expect(reload).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});

describe('addonTexts', () => {
  it('resolves each key from the nearest catalogs the engine shipped, and leaves everything else', () => {
    const manifest = {
      title: { i18n: 'title' },
      pages: [{ title: { i18n: 'page' }, note: 'as is', count: 2 }],
      i18n: { en: { title: 'Proxy', page: 'Sites' }, de: { title: 'Proxy (de)' } },
      update: { i18n: { en: { title: 'Proxy 2' } }, title: { i18n: 'title' } },
    };
    expect(addonTexts(manifest)).toEqual({
      title: 'Proxy',
      pages: [{ title: 'Sites', note: 'as is', count: 2 }],
      i18n: manifest.i18n,
      update: { i18n: { en: { title: 'Proxy 2' } }, title: 'Proxy 2' },
    });
  });

  it('shows the key when no catalog holds it, and keeps an object that is more than a key', () => {
    expect(addonTexts({ a: { i18n: 'missing' }, b: { i18n: 'x', other: 1 } }, { en: {} })).toEqual({ a: 'missing', b: { i18n: 'x', other: 1 } });
  });
});

describe('engineText for an add-on message', () => {
  it('fills the text of the closest locale with the script arguments', () => {
    expect(engineText({ message: 'No site x.', key: 'render.addons.scriptMessage', params: { detail: 'No site x.', texts: { en: 'Site {site} is unknown' }, args: { site: 'x' } } })).toBe('Site x is unknown');
    expect(engineText({ message: 'English', key: 'render.addons.scriptMessage', params: { detail: 'English', texts: { en: 'Site {site} on {port}' }, args: { site: 'x' } } })).toBe('English');
  });
});
