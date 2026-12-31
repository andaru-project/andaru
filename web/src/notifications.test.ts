import { createElement } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearNotificationToasts,
  defaultNotificationPrefs,
  diffNotifications,
  dismissNotificationToast,
  getBrowserNotificationSupport,
  getNotificationPrefs,
  highestSeverity,
  isSafeAppLink,
  severityLabel,
  pauseNotificationToast,
  pushNotificationToast,
  requestBrowserNotificationPermission,
  resumeHeldNotificationToasts,
  resumeNotificationToast,
  setNotificationPrefs,
  notificationTexts,
  notificationToast,
  showBrowserNotification,
  useNotificationPrefs,
  useNotificationToasts,
} from './notifications';
import { plain } from './test/fixtures';
import { act, render, screen } from './test/render';
import type { Notification } from './types';

const originalNotification = window.Notification;
const originalIsSecureContext = Object.getOwnPropertyDescriptor(window, 'isSecureContext');

const item = (overrides: Partial<Notification> = {}): Notification => ({
  id: 1,
  source: 'applies',
  key: 'apply/1',
  severity: 'warning',
  subject: plain('Apply awaiting confirmation'),
  detail: plain('Confirm within 60 seconds.'),
  link: '/changes',
  raised: '2026-11-27T08:00:00Z',
  updated: '2026-11-27T08:00:00Z',
  ...overrides,
});

function setSecureContext(secure: boolean) {
  Object.defineProperty(window, 'isSecureContext', { configurable: true, value: secure });
}

function stubNotification(options: {
  permission?: NotificationPermission;
  requestResult?: NotificationPermission;
  throws?: boolean;
} = {}) {
  const instances: Array<{
    title: string;
    options?: NotificationOptions;
    close: ReturnType<typeof vi.fn>;
    onclick: ((this: globalThis.Notification, ev: Event) => unknown) | null;
    onclose: ((this: globalThis.Notification, ev: Event) => unknown) | null;
  }> = [];
  let permission: NotificationPermission = options.permission ?? 'default';
  const requestPermission = vi.fn(async () => {
    permission = options.requestResult ?? permission;
    return permission;
  });

  class FakeNotification {
    title: string;
    options?: NotificationOptions;
    close = vi.fn();
    onclick: ((this: globalThis.Notification, ev: Event) => unknown) | null = null;
    onclose: ((this: globalThis.Notification, ev: Event) => unknown) | null = null;

    constructor(title: string, opts?: NotificationOptions) {
      if (options.throws) throw new TypeError('Illegal constructor');
      this.title = title;
      this.options = opts;
      instances.push(this);
    }

    static get permission(): NotificationPermission {
      return permission;
    }

    static requestPermission = requestPermission;
  }

  Object.defineProperty(window, 'Notification', { configurable: true, writable: true, value: FakeNotification });
  return { instances, requestPermission, setPermission: (next: NotificationPermission) => { permission = next; } };
}

afterEach(() => {
  vi.useRealTimers();
  clearNotificationToasts();
  setNotificationPrefs(defaultNotificationPrefs);
  if (originalIsSecureContext) Object.defineProperty(window, 'isSecureContext', originalIsSecureContext);
  else Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });
  Object.defineProperty(window, 'Notification', { configurable: true, writable: true, value: originalNotification });
});

describe('notifications helpers', () => {
  it('writes a known severity from the catalog and an unknown one as sent', () => {
    expect(severityLabel('critical')).toBe('critical');
    expect(severityLabel('emergency')).toBe('emergency');
  });

  it('picks highestSeverity and validates in-app links', () => {
    expect(highestSeverity([])).toBeUndefined();
    expect(highestSeverity([item({ severity: 'info' }), item({ id: 2, severity: 'critical' }), item({ id: 3, severity: 'warning' })])).toBe('critical');

    expect(isSafeAppLink('/changes')).toBe(true);
    expect(isSafeAppLink('/system/notifications?tab=active')).toBe(true);
    expect(isSafeAppLink(undefined)).toBe(false);
    expect(isSafeAppLink('https://example.com')).toBe(false);
    expect(isSafeAppLink('//evil.example/path')).toBe(false);
    expect(isSafeAppLink(`//${window.location.host}/changes`)).toBe(false);
    expect(isSafeAppLink('/\\evil.example')).toBe(false);
    expect(isSafeAppLink('/\t/evil.example')).toBe(false);
  });

  it('renders a notification in the user\'s language: subject, then the detail and each line, empty ones left out', () => {
    const keyed = item({
      subject: { message: 'English fallback', key: 'notify.upnp.subject' },
      detail: { message: 'English fallback', key: 'notify.upnp.detail' },
      lines: [
        { message: 'English fallback', key: 'notify.alias.name', params: { name: 'a.example', reason: { key: 'common.detail', params: { detail: 'SERVFAIL' } } } },
        plain(''),
      ],
    });
    expect(notificationTexts(keyed)).toEqual({
      subject: 'UPnP and NAT-PMP wait for addresses',
      detail: 'miniupnpd starts once each listen segment has its configured addresses and the uplink has an IPv4 address.\na.example: SERVFAIL',
    });
    const empty = notificationToast(item({ subject: plain(''), detail: plain('') }));
    expect(empty.subject).toBe('');
    expect(empty.detail).toBeUndefined();
    const missing = notificationTexts(item({ subject: undefined as never }));
    expect(missing.subject).toBe('');
  });

  it('trims the texts, leaves out blank ones, and reads malformed lines and messages as no text', () => {
    expect(notificationTexts(item({ subject: plain('  Disk full \n'), detail: plain('   '), lines: [plain(' one '), plain('\t'), 7 as never] }))).toEqual({ subject: 'Disk full', detail: 'one' });
    expect(notificationTexts(item({ subject: { message: 9 as never }, detail: plain('Sent detail'), lines: 'not a list' as never }))).toEqual({ subject: '', detail: 'Sent detail' });
  });

  it('diffs newly raised and updated notifications against a previous snapshot', () => {
    const previous = new Map<number, string>([
      [1, '2026-11-27T08:00:00Z'],
      [2, '2026-11-27T08:01:00Z'],
    ]);
    const next = [
      item({ id: 3, updated: '2026-11-27T08:05:00Z' }),
      item({ id: 2, updated: '2026-11-27T08:04:00Z' }),
      item({ id: 1, updated: '2026-11-27T08:00:00Z' }),
    ];
    expect(diffNotifications(previous, next).map((n) => n.id)).toEqual([3, 2]);
  });

  it('stores notification preferences in localStorage, syncs across storage events, and ignores malformed JSON', () => {
    const store = new Map<string, string>();
    const memoryStorage = {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => { store.set(key, value); },
      removeItem: (key: string) => { store.delete(key); },
      clear: () => { store.clear(); },
    };
    const originalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: memoryStorage });
    try {
      function PrefsProbe() {
        const prefs = useNotificationPrefs();
        return createElement('span', { 'data-testid': 'prefs' }, `${prefs.toasts}:${prefs.browser}`);
      }
      render(createElement(PrefsProbe));
      expect(screen.getByTestId('prefs')).toHaveTextContent('true:false');

      act(() => { setNotificationPrefs({ browser: true }); });
      expect(getNotificationPrefs()).toEqual({ toasts: true, browser: true });
      expect(store.get('andaru.notifications.prefs')).toBe(JSON.stringify({ toasts: true, browser: true }));
      expect(screen.getByTestId('prefs')).toHaveTextContent('true:true');

      // Another tab updates storage -> listener updates hook state.
      store.set('andaru.notifications.prefs', JSON.stringify({ toasts: false, browser: true }));
      act(() => { window.dispatchEvent(new StorageEvent('storage', { key: 'andaru.notifications.prefs' })); });
      expect(getNotificationPrefs()).toEqual({ toasts: false, browser: true });
      expect(screen.getByTestId('prefs')).toHaveTextContent('false:true');

      // Malformed JSON falls back to defaults.
      store.set('andaru.notifications.prefs', '{not-json');
      act(() => { window.dispatchEvent(new StorageEvent('storage', { key: 'andaru.notifications.prefs' })); });
      expect(getNotificationPrefs()).toEqual(defaultNotificationPrefs);
      expect(screen.getByTestId('prefs')).toHaveTextContent('true:false');

      act(() => { setNotificationPrefs({ browser: true }); });
      act(() => { setNotificationPrefs({ browser: false }); });
      expect(store.has('andaru.notifications.prefs')).toBe(false);
    } finally {
      if (originalStorage) Object.defineProperty(globalThis, 'localStorage', originalStorage);
    }
  });

  it('reports browser notification support across insecure, unsupported, denied, default and granted states', async () => {
    setSecureContext(false);
    expect(getBrowserNotificationSupport()).toBe('insecure');

    setSecureContext(true);
    Object.defineProperty(window, 'Notification', { configurable: true, writable: true, value: undefined });
    expect(getBrowserNotificationSupport()).toBe('unsupported');

    const stub = stubNotification({ permission: 'denied' });
    expect(getBrowserNotificationSupport()).toBe('denied');
    expect(await requestBrowserNotificationPermission()).toBe('denied');
    expect(stub.requestPermission).not.toHaveBeenCalled();

    const promptStub = stubNotification({ permission: 'default', requestResult: 'granted' });
    expect(getBrowserNotificationSupport()).toBe('default');
    expect(await requestBrowserNotificationPermission()).toBe('granted');
    expect(promptStub.requestPermission).toHaveBeenCalledTimes(1);
    expect(getBrowserNotificationSupport()).toBe('granted');
  });

  it('shows native browser notifications with focus/navigation on click and returns null when blocked or throwing', () => {
    setSecureContext(true);
    const focusSpy = vi.spyOn(window, 'focus').mockImplementation(() => {});
    const onOpen = vi.fn();

    stubNotification({ permission: 'default' });
    expect(showBrowserNotification(notificationToast(item()), { hostname: 'gw01', onOpen })).toBeNull();

    const granted = stubNotification({ permission: 'granted' });
    const notice = showBrowserNotification(notificationToast(item({ detail: undefined, link: '//evil.example' })), { hostname: 'gw01', onOpen });
    expect(notice).not.toBeNull();
    expect(granted.instances).toHaveLength(1);
    expect(granted.instances[0].title).toBe('Apply awaiting confirmation — gw01');
    expect(granted.instances[0].options?.body).toBe('warning · applies');
    expect(granted.instances[0].options?.tag).toBe('andaru-notification-1');

    granted.instances[0].onclick?.call(notice!, new Event('click'));
    expect(granted.instances[0].close).toHaveBeenCalledTimes(1);
    expect(focusSpy).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenCalledWith('/system/notifications');

    // A blank subject takes the severity, so that the title is never blank.
    showBrowserNotification({ id: 2, severity: 'critical', subject: '  ', detail: ' ' }, { hostname: 'gw01' });
    expect(granted.instances[1].title).toBe('critical — gw01');
    expect(granted.instances[1].options?.body).toBe('critical');

    stubNotification({ permission: 'granted', throws: true });
    expect(showBrowserNotification(notificationToast(item()), { onOpen })).toBeNull();
    focusSpy.mockRestore();
  });

  it('auto-dismisses queued toasts, respects pause/resume across updates, and caps the stack at 4', () => {
    vi.useFakeTimers();
    function QueueProbe() {
      const toasts = useNotificationToasts();
      return createElement('span', { 'data-testid': 'queue' }, toasts.map((t) => `${t.id}:${t.subject}`).join(','));
    }
    render(createElement(QueueProbe));
    expect(screen.getByTestId('queue')).toHaveTextContent('');

    act(() => { pushNotificationToast({ id: 1, severity: 'info', subject: 'Disk almost full' }); });
    expect(screen.getByTestId('queue')).toHaveTextContent('1:Disk almost full');

    // Pausing holds the toast even across same-ID updates.
    act(() => {
      pauseNotificationToast(1);
      pushNotificationToast({ id: 1, severity: 'info', subject: 'Disk still full' });
      vi.advanceTimersByTime(20_000);
    });
    expect(screen.getByTestId('queue')).toHaveTextContent('1:Disk still full');

    // Resuming starts the 6s timeout cleanly.
    act(() => {
      resumeNotificationToast(1);
      vi.advanceTimersByTime(5_999);
    });
    expect(screen.getByTestId('queue')).toHaveTextContent('1:Disk still full');

    act(() => { vi.advanceTimersByTime(1); });
    expect(screen.getByTestId('queue')).toHaveTextContent('');

    // Evicts oldest past 4 items and deduplicates matching IDs.
    act(() => {
      for (const id of [1, 2, 3, 4, 5]) pushNotificationToast({ id, severity: 'info', subject: `N${id}` });
    });
    expect(screen.getByTestId('queue')).toHaveTextContent('2:N2,3:N3,4:N4,5:N5');

    act(() => { dismissNotificationToast(3); });
    expect(screen.getByTestId('queue')).toHaveTextContent('2:N2,4:N4,5:N5');
  });

  it('clears an earlier visible timer when a toast is updated while the tab is hidden', () => {
    vi.useFakeTimers();
    let visibility: DocumentVisibilityState = 'visible';
    const originalVisibility = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
    try {
      function QueueProbe() {
        const toasts = useNotificationToasts();
        return createElement('span', { 'data-testid': 'queue' }, toasts.map((t) => `${t.id}:${t.subject}`).join(','));
      }
      render(createElement(QueueProbe));

      act(() => { pushNotificationToast({ id: 7, severity: 'info', subject: 'Initial' }); });
      visibility = 'hidden';
      act(() => {
        pushNotificationToast({ id: 7, severity: 'info', subject: 'Updated while hidden' });
        vi.advanceTimersByTime(10_000);
      });
      // Old visible timer was cleared so the updated toast waits until the tab returns.
      expect(screen.getByTestId('queue')).toHaveTextContent('7:Updated while hidden');

      // Resuming a paused toast while still hidden does not arm its timer until the tab returns.
      act(() => {
        pauseNotificationToast(7);
        resumeNotificationToast(7);
        vi.advanceTimersByTime(10_000);
      });
      expect(screen.getByTestId('queue')).toHaveTextContent('7:Updated while hidden');

      // Nor does the tab's return, or a pointer that leaves the toast, while a panel hides it.
      visibility = 'visible';
      const panel = document.body.appendChild(document.createElement('div'));
      panel.setAttribute('aria-modal', 'true');
      act(() => {
        resumeHeldNotificationToasts();
        resumeNotificationToast(7);
        vi.advanceTimersByTime(10_000);
      });
      expect(screen.getByTestId('queue')).toHaveTextContent('7:Updated while hidden');
      panel.remove();

      act(() => {
        resumeHeldNotificationToasts();
        vi.advanceTimersByTime(6_000);
      });
      expect(screen.getByTestId('queue')).toHaveTextContent('');
    } finally {
      if (originalVisibility) Object.defineProperty(document, 'visibilityState', originalVisibility);
      else Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
    }
  });
});
