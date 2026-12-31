import { Alert, Anchor, Badge, Button, Group, Loader, Paper, Stack, Switch, Tabs, Text, Title } from '@mantine/core';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { t } from '../i18n';
import {
  isSafeAppLink,
  mostSevereFirst,
  notificationTexts,
  pushNotificationToast,
  requestBrowserNotificationPermission,
  setNotificationPrefs,
  severityColor,
  severityLabel,
  showBrowserNotification,
  useBrowserNotificationSupport,
  useNotificationPrefs,
  type BrowserNotificationSupport,
} from '../notifications';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Notification, NotificationList, NotificationSeverity, Session } from '../types';
import { useConnected, type Resource } from '../useResource';
import { NotificationChannelsPanel } from './NotificationChannelsPanel';
import { SaveAlert } from './SaveAlert';

interface NotificationsScreenProps {
  api: ApiClient;
  session: Session;
  notifications: Resource<NotificationList | undefined>;
  hostname?: string;
  onSaved?(): void;
  onSessionLost(): void;
}

const attentionLimit = 5;

const browserSupportHint: Partial<Record<BrowserNotificationSupport, string>> = {
  insecure: t('notifications.browser.insecure'),
  unsupported: t('notifications.browser.unsupported'),
  denied: t('notifications.browser.denied'),
};

function SeverityBadge({ severity }: { severity: NotificationSeverity }) {
  return <Badge size="sm" className="plain-badge no-shrink" color={severityColor[severity]} variant={severity === 'critical' ? 'filled' : 'light'}>{severityLabel(severity)}</Badge>;
}

function ReadFailed({ notifications }: { notifications: Resource<NotificationList | undefined> }) {
  const connected = useConnected();
  if (!notifications.error || (!connected && notifications.data !== undefined)) return null;
  return <Alert color="orange" role="alert" title={t('notifications.readFailed')}>{notifications.error}</Alert>;
}

function BrowserAlertsCard({ hostname }: { hostname?: string }) {
  const navigate = useNavigate();
  const prefs = useNotificationPrefs();
  const support = useBrowserNotificationSupport();
  const [requesting, setRequesting] = useState(false);
  const [testNote, setTestNote] = useState('');

  const browserEnabled = prefs.browser && support === 'granted';
  const hint = browserSupportHint[support];

  async function toggleBrowser(enabled: boolean) {
    setTestNote('');
    if (!enabled) {
      setNotificationPrefs({ browser: false });
      return;
    }
    setRequesting(true);
    try {
      // Request permission directly inside the click handler so Safari allows the prompt.
      const next = await requestBrowserNotificationPermission();
      setNotificationPrefs({ browser: next === 'granted' });
    } finally {
      setRequesting(false);
    }
  }

  function sendTest() {
    setTestNote('');
    const item = {
      id: `test-${Date.now()}`,
      severity: 'info' as const,
      source: 'browser', // an identifier, like the engine's sources
      subject: t('notifications.test.subject'),
      detail: t('notifications.test.detail'),
      link: '/system/notifications',
    };
    if (browserEnabled) {
      const notice = showBrowserNotification(item, {
        hostname,
        onOpen: (target) => { void navigate(target); },
      });
      if (notice) {
        if (prefs.toasts) {
          pushNotificationToast({ ...item, detail: t('notifications.test.sentToast') });
        } else {
          setTestNote(t('notifications.test.sent'));
        }
        return;
      }
      setTestNote(
        prefs.toasts
          ? t('notifications.test.blockedToasts')
          : t('notifications.test.blocked'),
      );
    }
    if (prefs.toasts) {
      pushNotificationToast(item);
    }
  }

  return (
    <Paper withBorder p="md">
      <Stack gap="xs">
        <Group justify="space-between" align="center" wrap="wrap" gap="xs">
          <Text fw={600} size="sm">{t('notifications.browser.title')}</Text>
          <Button
            size="xs"
            variant="default"
            disabled={!prefs.toasts && !browserEnabled}
            onClick={sendTest}
          >
            {t('notifications.test.send')}
          </Button>
        </Group>
        <Group gap="lg" wrap="wrap" align="flex-start">
          <Switch
            label={t('notifications.browser.toasts')}
            description={t('notifications.browser.toastsDescription')}
            checked={prefs.toasts}
            onChange={(event) => {
              setTestNote('');
              setNotificationPrefs({ toasts: event.currentTarget.checked });
            }}
          />
          <Switch
            label={t('notifications.browser.native')}
            description={t('notifications.browser.nativeDescription')}
            checked={browserEnabled}
            disabled={requesting || hint !== undefined}
            onChange={(event) => void toggleBrowser(event.currentTarget.checked)}
          />
        </Group>
        {hint && <Text size="xs" c={support === 'denied' ? undefined : 'dimmed'} className={support === 'denied' ? 'warning-text' : undefined}>{hint}</Text>}
        {testNote && <Text size="xs" c="dimmed" role="status">{testNote}</Text>}
      </Stack>
    </Paper>
  );
}

export function NotificationsScreen({ api, session, notifications, hostname, onSaved, onSessionLost }: NotificationsScreenProps) {
  const timeZone = useTimeZone();
  const canReadActive = session.capabilities.includes('notifications.read');
  const canReadChannels = session.capabilities.includes('configuration.read');
  const canManage = session.capabilities.includes('notifications.manage');
  const [tab, setTab] = useState<'active' | 'channels'>(canReadActive ? 'active' : 'channels');
  const [dismissing, setDismissing] = useState<number | null>(null);
  const [dismissError, setDismissError] = useState('');
  const items = notifications.data?.items ?? [];

  async function dismiss(item: Notification) {
    setDismissing(item.id);
    setDismissError('');
    try {
      await api.dismissNotification(item.id);
    } catch (error) {
      // Not found is gone already, or no longer the caller's to see: the list read next says which.
      if (!(error instanceof ApiError && error.status === 404)) {
        reportError(error, onSessionLost, setDismissError);
        if (error instanceof ApiError && error.status === 401) {
          setDismissing(null);
          return;
        }
      }
    }
    // The change event reloads the list too, but the stream may be down. The button stays busy until the list is read,
    // so a dismissed notification is not offered again.
    await notifications.reload();
    setDismissing(null);
  }

  const activeContent = (
    <Stack>
      <BrowserAlertsCard hostname={hostname} />
      <ReadFailed notifications={notifications} />
      {dismissError && <SaveAlert title={t('notifications.dismissFailed')}>{dismissError}</SaveAlert>}
      {notifications.data === undefined
        ? (!notifications.error && <Loader aria-label={t('notifications.loading')} />)
        : items.length === 0
          ? <Alert role="status">{t('notifications.none')}</Alert>
          : (
            <Stack gap="sm">
              {items.map((item) => {
                const { subject, detail } = notificationTexts(item);
                const name = subject || severityLabel(item.severity);
                return (
                <Paper key={item.id} component="article" withBorder p="md" style={{ overflowWrap: 'anywhere' }}>
                  <Stack gap="xs">
                    <Group justify="space-between" align="flex-start" wrap="nowrap">
                      <Group gap="xs" wrap="wrap">
                        <SeverityBadge severity={item.severity} />
                        {subject && <Text fw={600}>{subject}</Text>}
                      </Group>
                      {canManage && (
                        <Button
                          size="xs"
                          variant="default"
                          loading={dismissing === item.id}
                          disabled={dismissing !== null}
                          aria-label={t('notifications.dismissLabel', { subject: name })}
                          onClick={() => void dismiss(item)}
                        >
                          {t('notifications.dismiss')}
                        </Button>
                      )}
                    </Group>
                    <Group gap="xs" wrap="wrap">
                      <Text size="xs" c="dimmed" className="tabular">{formatTimestamp(item.updated, timeZone)} · {item.source}</Text>
                      {isSafeAppLink(item.link) && (
                        <Anchor component={Link} to={item.link} size="xs" aria-label={t('notifications.openLabel', { subject: name })}>
                          {t('notifications.open')} <span aria-hidden="true">→</span>
                        </Anchor>
                      )}
                    </Group>
                    {detail && <Text size="sm" className="notification-detail">{detail}</Text>}
                  </Stack>
                </Paper>
                );
              })}
            </Stack>
          )}
    </Stack>
  );

  const showTabs = canReadActive && canReadChannels;
  const activeTab = showTabs ? tab : canReadActive ? 'active' : 'channels';

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div>
          <Title order={2}>{t('page.system.notifications')}</Title>
          <Text c="dimmed">
            {activeTab === 'channels'
              ? t('notifications.channels.description')
              : t('notifications.description')}
          </Text>
        </div>
        {activeTab === 'active' && (
          <Button size="xs" variant="default" loading={notifications.loading && items.length > 0} onClick={() => { setDismissError(''); void notifications.reload(); }}>{t('notifications.refresh')}</Button>
        )}
      </Group>

      {showTabs ? (
        <Tabs value={tab} onChange={(value) => setTab(value === 'channels' ? 'channels' : 'active')}>
          <Tabs.List mb="md">
            <Tabs.Tab value="active">{t('notifications.tab.active')}</Tabs.Tab>
            <Tabs.Tab value="channels">{t('notifications.tab.channels')}</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="active">{activeContent}</Tabs.Panel>
          <Tabs.Panel value="channels">
            {tab === 'channels' && (
              <NotificationChannelsPanel api={api} canManage={canManage} onSaved={onSaved} onSessionLost={onSessionLost} />
            )}
          </Tabs.Panel>
        </Tabs>
      ) : canReadChannels && !canReadActive ? (
        <NotificationChannelsPanel api={api} canManage={canManage} onSaved={onSaved} onSessionLost={onSessionLost} />
      ) : (
        activeContent
      )}
    </Stack>
  );
}

// NeedsAttention is what the dashboard opens with: the active notifications, the most severe first. Without one it shows
// nothing, as that does not prove that all is well.
export function NeedsAttention({ notifications }: { notifications: Resource<NotificationList | undefined> }) {
  const items = mostSevereFirst(notifications.data?.items ?? []);
  const rest = items.length - attentionLimit;
  return (
    <>
      <ReadFailed notifications={notifications} />
      {items.length > 0 && (
        <Paper component="section" withBorder p="md" aria-labelledby="needs-attention" style={{ overflowWrap: 'anywhere' }}>
          <Title order={3} size="h5" mb="sm" id="needs-attention">{t('dashboard.attention.title')}</Title>
          <ul className="plain-list">
            {items.slice(0, attentionLimit).map((item) => {
              const { subject, detail } = notificationTexts(item);
              return (
                <li key={item.id}>
                  <Group gap="xs" wrap="nowrap" align="baseline">
                    <SeverityBadge severity={item.severity} />
                    {isSafeAppLink(item.link)
                      ? <Anchor component={Link} to={item.link} size="sm" fw={600}>{subject || t('notifications.open')} <span aria-hidden="true">→</span></Anchor>
                      : subject && <Text size="sm" fw={600}>{subject}</Text>}
                  </Group>
                  {/* The lines that name what failed come after a sentence about all of them. */}
                  {detail && <Text size="sm" className="notification-detail" lineClamp={6}>{detail}</Text>}
                </li>
              );
            })}
          </ul>
          {rest > 0 && <Group mt="sm"><Anchor component={Link} to="/system/notifications" size="sm">{t('dashboard.attention.all', { count: rest })} <span aria-hidden="true">→</span></Anchor></Group>}
        </Paper>
      )}
    </>
  );
}
