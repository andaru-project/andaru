import { Anchor, Badge, CloseButton, Group, Text, VisuallyHidden } from '@mantine/core';
import { useEffect, useRef, type MouseEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { focusOn } from './focusOn';
import { t } from './i18n';
import {
  clearNotificationToasts,
  diffNotifications,
  dismissNotificationToast,
  getBrowserNotificationSupport,
  getNotificationPrefs,
  holdNotificationToasts,
  isSafeAppLink,
  maxVisibleToasts,
  notificationToast,
  pauseNotificationToast,
  pushNotificationToast,
  resumeHeldNotificationToasts,
  resumeNotificationToast,
  severityColor,
  severityLabel,
  showBrowserNotification,
  syncBrowserNotificationSupport,
  toastsCovered,
  useNotificationToasts,
  type ToastMessage,
} from './notifications';
import type { Notification, NotificationList } from './types';

interface NotificationToasterProps {
  notifications?: NotificationList;
  hostname?: string;
}

const activeIdleMs = 3 * 60_000;
const maxBrowserBatch = 3;

function isHovered(element: HTMLElement): boolean {
  try {
    return element.matches(':hover');
  } catch {
    return false;
  }
}

// A held Enter presses whatever has the focus again and again: what gets the focus next must not be pressed with it.
function ignoreHeldEnter() {
  const ignore = (event: KeyboardEvent) => {
    if (event.key !== 'Enter') return;
    if (event.type === 'keydown' && event.repeat) event.preventDefault();
    else for (const type of ['keydown', 'keyup'] as const) window.removeEventListener(type, ignore, true);
  };
  for (const type of ['keydown', 'keyup'] as const) window.addEventListener(type, ignore, true);
}

function toastName(toast: ToastMessage): string {
  return toast.subject.trim() || severityLabel(toast.severity);
}

function toastAnnouncement(toast: ToastMessage): string {
  return [severityLabel(toast.severity), toast.subject.trim(), toast.detail?.trim()].filter(Boolean).join(': ');
}

export function NotificationToaster({ notifications, hostname }: NotificationToasterProps) {
  const navigate = useNavigate();
  const navigateRef = useRef(navigate);
  const toasts = useNotificationToasts();
  const seenRef = useRef<Map<number, string> | null>(null);
  const nativeRef = useRef<Map<number, globalThis.Notification>>(new Map());
  const lastActivityRef = useRef(0);
  // What had the focus before the notifications.
  const cameFrom = useRef<HTMLElement | null>(null);

  useEffect(() => {
    navigateRef.current = navigate;
  }, [navigate]);

  // Track recent interaction in this tab so active viewers get in-page toasts while backgrounded/idle tabs use OS alerts.
  // Returning to a visible tab also starts timers for any fallback toasts queued while hidden.
  useEffect(() => {
    lastActivityRef.current = Date.now();
    const markActive = () => { lastActivityRef.current = Date.now(); };
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        markActive();
        resumeHeldNotificationToasts();
      }
    };
    window.addEventListener('pointerdown', markActive, { passive: true });
    window.addEventListener('keydown', markActive, { passive: true });
    window.addEventListener('focus', markActive);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.removeEventListener('pointerdown', markActive);
      window.removeEventListener('keydown', markActive);
      window.removeEventListener('focus', markActive);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  // The style sheet hides the stack while a side panel, a dialog or a phone's navigation is open. Only the document tells,
  // and the width: a turned tablet can have the navigation of a phone or not.
  const anyToast = toasts.length > 0;
  useEffect(() => {
    if (!anyToast) return;
    const sync = () => {
      if (toastsCovered()) holdNotificationToasts();
      else resumeHeldNotificationToasts();
    };
    const observer = new MutationObserver(sync);
    observer.observe(document.body, { attributeFilter: ['data-nav-open'], childList: true, subtree: true });
    window.addEventListener('resize', sync);
    return () => {
      observer.disconnect();
      window.removeEventListener('resize', sync);
    };
  }, [anyToast]);

  // Clear open toasts and OS notification handles on unmount (e.g. sign-out).
  useEffect(() => {
    const openNative = nativeRef.current;
    return () => {
      clearNotificationToasts();
      for (const notice of openNative.values()) notice.close();
      openNative.clear();
    };
  }, []);

  // Diff each notifications snapshot against the previous one. The first loaded snapshot seeds seenRef silently so
  // refreshing or signing in never replays alerts that were already active.
  useEffect(() => {
    if (!notifications) return;
    const nextSeen = new Map(notifications.items.map((item) => [item.id, item.updated]));
    const previous = seenRef.current;
    seenRef.current = nextSeen;

    if (previous === null) return;

    const closeNative = (id: number) => {
      const notice = nativeRef.current.get(id);
      if (notice) {
        notice.close();
        nativeRef.current.delete(id);
      }
    };

    for (const id of previous.keys()) {
      if (!nextSeen.has(id)) {
        closeNative(id);
        dismissNotificationToast(id);
      }
    }

    const prefs = getNotificationPrefs();
    const browserGranted = getBrowserNotificationSupport() === 'granted';
    if (prefs.browser && !browserGranted) {
      // Sync subscribers immediately when permission was revoked while the tab stayed hidden or focused.
      syncBrowserNotificationSupport();
    }

    const changed = diffNotifications(previous, notifications.items);
    if (changed.length === 0) return;

    const activeInTab = document.visibilityState === 'visible' && Date.now() - lastActivityRef.current < activeIdleMs;
    const useBrowser = prefs.browser && browserGranted && !activeInTab;

    if (!useBrowser && !prefs.toasts) return;

    // The critical ones go into the capped batch first. Iterate it oldest-to-newest: the stack shows the newest first.
    const limit = useBrowser ? maxBrowserBatch : maxVisibleToasts;
    const isCritical = (item: Notification) => item.severity === 'critical';
    const chosen = [...changed.filter(isCritical), ...changed.filter((item) => !isCritical(item))].slice(0, limit);
    const batch = changed.filter((item) => chosen.includes(item)).reverse();
    for (const item of batch) {
      const toast = notificationToast(item);
      closeNative(item.id);
      if (useBrowser) {
        const notice = showBrowserNotification(toast, {
          hostname,
          onOpen: (target) => { void navigateRef.current(target); },
        });
        if (notice) {
          nativeRef.current.set(item.id, notice);
          notice.onclose = () => {
            if (nativeRef.current.get(item.id) === notice) nativeRef.current.delete(item.id);
          };
          dismissNotificationToast(item.id);
          continue;
        }
      }
      if (prefs.toasts) pushNotificationToast(toast);
    }
  }, [notifications, hostname]);

  // The button that closes a notification goes with it, and a keyboard's focus would be lost: it goes to another
  // notification, or back to where it was. Not after a click with a pointer: the focus would keep the next one open.
  const dismiss = (id: ToastMessage['id'], event: MouseEvent<HTMLElement>) => {
    const toast = event.currentTarget.closest('.notification-toast');
    const other = (toast?.nextElementSibling ?? toast?.previousElementSibling)?.querySelector<HTMLElement>('.notification-toast-close');
    const back = cameFrom.current?.isConnected ? cameFrom.current : document.querySelector<HTMLElement>('main h2');
    if (event.detail === 0) {
      if (other) other.focus();
      else if (back) focusOn(back);
      ignoreHeldEnter();
    }
    dismissNotificationToast(id);
  };

  const politeToasts = toasts.filter((toast) => toast.severity !== 'critical');
  const assertiveToasts = toasts.filter((toast) => toast.severity === 'critical');
  // The stack hangs from the top, so on a short screen its end is cut off: the critical ones and the newest come first.
  const shownToasts = [...politeToasts, ...assertiveToasts].reverse();

  return (
    <div className="notification-toasts">
      {/* Persistent visually-hidden live regions ensure AT announces every new toast without reading CloseButton labels. */}
      <VisuallyHidden component="div" aria-live="polite" aria-atomic="false">
        {politeToasts.map((toast) => <div key={toast.id}>{toastAnnouncement(toast)}</div>)}
      </VisuallyHidden>
      <VisuallyHidden component="div" aria-live="assertive" aria-atomic="false">
        {assertiveToasts.map((toast) => <div key={toast.id}>{toastAnnouncement(toast)}</div>)}
      </VisuallyHidden>
      {toasts.length > 0 && (
        <section className="notification-toast-stack" aria-label={t('notifications.toasts.label')}>
          {shownToasts.map((toast) => (
            <div
              key={toast.id}
              className="notification-toast"
              data-severity={toast.severity}
              onMouseEnter={() => pauseNotificationToast(toast.id)}
              onMouseLeave={(event) => {
                if (!event.currentTarget.contains(document.activeElement)) {
                  resumeNotificationToast(toast.id);
                }
              }}
              onFocus={(event) => {
                pauseNotificationToast(toast.id);
                // A window that gets the focus back gives it to the same button again, from nowhere.
                if (event.relatedTarget && !event.currentTarget.parentElement?.contains(event.relatedTarget)) cameFrom.current = event.relatedTarget as HTMLElement;
              }}
              onBlur={(event) => {
                if (
                  !event.currentTarget.contains(event.relatedTarget as Node | null) &&
                  !isHovered(event.currentTarget)
                ) {
                  resumeNotificationToast(toast.id);
                }
              }}
            >
              <div className="notification-toast-body">
                <Group gap="xs" wrap="nowrap" align="center">
                  <Badge
                    size="xs"
                    flex="none"
                    className="plain-badge"
                    color={severityColor[toast.severity]}
                    variant={toast.severity === 'critical' ? 'filled' : 'light'}
                  >
                    {severityLabel(toast.severity)}
                  </Badge>
                  {toast.subject.trim() && <Text size="sm" fw={600} className="notification-toast-subject">{toast.subject}</Text>}
                </Group>
                {toast.detail?.trim() && <Text size="xs" c="dimmed" className="notification-toast-detail">{toast.detail}</Text>}
                {toast.source && <Text size="xs" c="dimmed" className="notification-toast-source">{toast.source}</Text>}
                {/* Only this leaves the page: a press beside it, meant for what the notification covers, does nothing. */}
                <Anchor
                  component={Link}
                  to={isSafeAppLink(toast.link) ? toast.link : '/system/notifications'}
                  size="xs"
                  className="notification-toast-open"
                  aria-label={t('notifications.openLabel', { subject: toastName(toast) })}
                  onClick={(event) => dismiss(toast.id, event)}
                >
                  {t('notifications.open')} <span aria-hidden="true">→</span>
                </Anchor>
              </div>
              <CloseButton
                size="sm"
                className="notification-toast-close"
                aria-label={t('notifications.toasts.close', { subject: toastName(toast) })}
                onClick={(event) => dismiss(toast.id, event)}
              />
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
