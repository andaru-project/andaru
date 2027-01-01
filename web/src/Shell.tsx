import { Alert, Anchor, Badge, Button, Menu, Stack, Text } from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, Navigate, Route, Routes, useLocation, useMatch, useNavigate } from 'react-router';
import { ApiClient, reportError } from './api';
import { t } from './i18n';
import { AppFrame } from './AppFrame';
import { liveApply, loadChangeState, pendingNotice } from './changes';
import { highestSeverity, severityColor, useBrowserNotificationsActive } from './notifications';
import { NotificationToaster } from './NotificationToaster';
import { pageTitles } from './pages';
import { ProviderAccountContext } from './providerAccount';
import { PendingNotice } from './PendingNotice';
import { OpenTrafficSimulation, trafficSimulatorPath, type TrafficPrefill } from './trafficPrefill';
import { FleetWorkspace } from './netplane/FleetWorkspace';
import { AddonDetailScreen } from './screens/AddonDetailScreen';
import { AddonsScreen } from './screens/AddonsScreen';
import { AliasesScreen } from './screens/AliasesScreen';
import { AuditScreen } from './screens/AuditScreen';
import { BackupScreen } from './screens/BackupScreen';
import { CertificatesScreen } from './screens/CertificatesScreen';
import { ChangesScreen } from './screens/ChangesScreen';
import { ConnectionsScreen } from './screens/ConnectionsScreen';
import { DashboardScreen } from './screens/DashboardScreen';
import { DhcpScreen } from './screens/DhcpScreen';
import { DnsScreen } from './screens/DnsScreen';
import { UpnpScreen } from './screens/UpnpScreen';
import { DdnsScreen } from './screens/DdnsScreen';
import { InterfacesScreen } from './screens/InterfacesScreen';
import { IPsecScreen } from './screens/IPsecScreen';
import { Bell } from './screens/Marks';
import { LogsScreen } from './screens/LogsScreen';
import { MetricsScreen } from './screens/MetricsScreen';
import { NatScreen } from './screens/NatScreen';
import { OpenVPNScreen } from './screens/OpenVPNScreen';
import { PfbFeedsScreen } from './screens/PfbFeedsScreen';
import { PfbGeneralScreen } from './screens/PfbGeneralScreen';
import { DnsScreen as PfbDnsScreen } from './pfblockerng/DnsScreen';
import { PfbIPScreen } from './screens/PfbIPScreen';
import { PfbPoliciesScreen } from './pfblockerng/PoliciesScreen';
import { PfbUsersScreen } from './pfblockerng/UsersScreen';
import { PfbUpdateScreen } from './screens/PfbUpdateScreen';
import { NotificationsScreen } from './screens/NotificationsScreen';
import { PasswordDialog } from './screens/PasswordDialog';
import { RolesScreen } from './screens/RolesScreen';
import { RoutesScreen } from './screens/RoutesScreen';
import { RulesScreen } from './screens/RulesScreen';
import { SchedulesScreen } from './screens/SchedulesScreen';
import { SessionScreen } from './screens/SessionScreen';
import { TokensScreen } from './screens/TokensScreen';
import { TrafficFlowScreen } from './screens/TrafficFlowScreen';
import { UpgradeScreen } from './screens/UpgradeScreen';
import { UpdatesScreen } from './screens/UpdatesScreen';
import { formatSafeModeReasons, SystemDetailsScreen, updateNotice } from './screens/SystemWidget';
import { UsersScreen } from './screens/UsersScreen';
import { VirtualIpsScreen } from './screens/VirtualIpsScreen';
import { WireGuardScreen } from './screens/WireGuardScreen';
import { ZonesScreen } from './screens/ZonesScreen';
import type { NotificationList, Session, User } from './types';
import type { FactoryResetStarted } from './screens/FactoryResetPanel';
import { ConnectionContext, useEvents, useResource, useVisiblePoll, type Resource } from './useResource';

interface ShellProps {
  api: ApiClient;
  session: Session;
  connected: boolean;
  onLogout(): Promise<void>;
  onSessionLost(): void;
  // onFactoryReset ends the session of a box that started resetting.
  onFactoryReset(reset: FactoryResetStarted): void;
}

const systemPollMilliseconds = 60_000;
const retryMilliseconds = 15_000;
const trialPollMilliseconds = 5_000;

const pendingBadges: Record<NonNullable<ReturnType<typeof pendingNotice>>['kind'], { color: string; variant: 'light' | 'filled'; label: string }> = {
  unapplied: { color: 'yellow', variant: 'light', label: t('shell.pending.unapplied') },
  activating: { color: 'blue', variant: 'light', label: t('shell.pending.activating') },
  awaiting: { color: 'orange', variant: 'filled', label: t('shell.pending.awaiting') },
  failed: { color: 'red', variant: 'light', label: t('shell.pending.failed') },
  rolled_back: { color: 'red', variant: 'light', label: t('shell.pending.rolled_back') },
};

function HeaderNotifications({ notifications }: { notifications: Resource<NotificationList | undefined> }) {
  const items = notifications.data?.items;
  const count = items?.length;
  const highest = items ? highestSeverity(items) : undefined;
  // A read that fails after one that answered leaves the count out of date: it is not shown as if it were current.
  const unavailable = notifications.error !== '';
  const active = !unavailable && highest !== undefined;
  const label = unavailable
    ? t('shell.notifications.unavailable')
    : count === undefined
      ? t('shell.notifications.label')
      : active
        ? t('shell.notifications.count', { count, severity: t(`notifications.severity.${highest}`) })
        : t('shell.notifications.none');
  return (
    <Button
      component={Link}
      to="/system/notifications"
      size="xs"
      variant={active ? 'filled' : 'default'}
      color={active ? severityColor[highest] : undefined}
      className={active ? 'notification-button' : 'notification-button notification-neutral'}
      leftSection={<Bell />}
      aria-label={label}
      data-severity={active ? highest : unavailable ? 'unavailable' : 'none'}
    >
      {unavailable ? '—' : count !== undefined ? <span className="tabular">{count}</span> : null}
    </Button>
  );
}

export function Shell(props: ShellProps) {
  return (
    <ConnectionContext.Provider value={props.connected}>
      <ProviderAccountContext.Provider value={Boolean(props.session.account.external)}>
        <ShellBody {...props} />
      </ProviderAccountContext.Provider>
    </ConnectionContext.Provider>
  );
}

function ShellBody({ api, session, connected, onLogout, onSessionLost, onFactoryReset }: ShellProps) {
  const capabilities = useMemo(() => new Set(session.capabilities), [session.capabilities]);
  const { pathname } = useLocation();
  const onChangesPage = useMatch('/changes') !== null;
  const navigate = useNavigate();
  const [trafficPrefill, setTrafficPrefill] = useState<TrafficPrefill>();
  const openTrafficSimulation = useCallback((prefill: TrafficPrefill) => {
    setTrafficPrefill(prefill);
    void navigate(trafficSimulatorPath);
  }, [navigate]);
  useEffect(() => {
    if (pathname !== trafficSimulatorPath) return;
    // A later visit starts fresh, even if the user goes back through browser history.
    return () => setTrafficPrefill(undefined);
  }, [pathname]);
  const [passwordUser, setPasswordUser] = useState<User | null>(null);
  const [accountError, setAccountError] = useState('');
  const [signOutError, setSignOutError] = useState('');
  // WireGuard client private keys generated in this authenticated session stay strictly in memory (never persisted or sent to the appliance) and are cleared on logout/session loss.
  const [wgClientPrivateKeys, setWgClientPrivateKeys] = useState<Record<string, string>>({});

  const canReadChanges = capabilities.has('configuration.read');
  const loadChanges = useCallback(() => (canReadChanges ? loadChangeState(api) : Promise.resolve(undefined)), [api, canReadChanges]);
  const changes = useResource(loadChanges, onSessionLost, true);
  const reloadChanges = changes.reload;
  const activeApply = changes.data && liveApply(changes.data.applies);
  const appliedVersion = activeApply && !activeApply.standby ? activeApply.savedVersion : undefined;

  const canReadNotifications = capabilities.has('notifications.read');
  const browserAlertsActive = useBrowserNotificationsActive();
  const loadNotifications = useCallback(() => (canReadNotifications ? api.notifications() : Promise.resolve(undefined)), [api, canReadNotifications]);
  const notifications = useResource(loadNotifications, onSessionLost, true);
  const reloadNotifications = notifications.reload;

  // What the box is, for the header and the dashboard, with the browser's clock when it arrived so its time and
  // uptime can run on. It changes with a reboot or an upgrade, which do happen behind an open tab, so it is read
  // again each minute: often enough for that, and for a first read that failed.
  const canReadStatus = capabilities.has('status.read');
  const loadSystem = useCallback(async () => (canReadStatus ? { info: await api.system(), loadedAt: Date.now() } : undefined), [api, canReadStatus]);
  const system = useResource(loadSystem, onSessionLost, true);
  useVisiblePoll(system.refresh, systemPollMilliseconds, canReadStatus);

  const loadUpdate = useCallback(() => (canReadStatus ? api.updateStatus() : Promise.resolve(undefined)), [api, canReadStatus]);
  const update = useResource(loadUpdate, onSessionLost, true);
  useVisiblePoll(update.refresh, systemPollMilliseconds, canReadStatus);

  // Whether an update is on trial, for everyone who is signed in. A trial begins with a start of the box, which ends every
  // session, so the page reads it once and then polls until the trial is over.
  const loadTrial = useCallback(() => api.updateOnTrial(), [api]);
  const trial = useResource(loadTrial, onSessionLost, true);
  const onTrial = trial.data === true;
  useVisiblePoll(trial.refresh, trialPollMilliseconds, onTrial || trial.error !== '');

  // Saves, applies and notification changes reach the shell on one event stream, dispatched by event type so each
  // change reloads only its own resource. With no type (the stream opened or failed) or one it does not know, every
  // resource reloads: a reader without the capability reads nothing.
  const handleEvent = useCallback((type?: string) => {
    const changed = type === 'config.head.changed' || type === 'apply.changed';
    const noticed = type === 'notifications.changed';
    if (!noticed) void reloadChanges();
    if (!changed) void reloadNotifications();
  }, [reloadChanges, reloadNotifications]);
  useEvents(handleEvent, canReadChanges || canReadNotifications, canReadNotifications && browserAlertsActive);
  // The change state is read again every 15 seconds while a read has failed, until one answers, and while an apply is
  // activating or awaits confirmation: a healthy stream may bring no other event, and the events are not durable, so
  // a lost one must not hide the confirmation an apply waits for.
  const latestState = changes.data?.applies.items[0]?.state;
  const applying = latestState === 'activating' || latestState === 'awaiting_confirmation';
  useVisiblePoll(changes.refresh, retryMilliseconds, canReadChanges && (changes.error !== '' || applying));
  useVisiblePoll(notifications.refresh, retryMilliseconds, canReadNotifications && notifications.error !== '', browserAlertsActive);

  // Whether the saved settings wait for decisions after an upgrade (settings safe mode). It changes only with a new
  // saved head (an upgrade, a restore, the answers), so it is read again when the head moves, never on a timer:
  // the preview is a POST, and polling it would count as activity and keep an idle session alive.
  // An upgrade that brings decisions for the same saved head moves no head, so a new build or boot reads it again too.
  const head = changes.data?.head;
  const build = system.data ? `${system.data.info.version} ${system.data.info.bootedAt ?? ''}` : '';
  const loadUpgrade = useCallback(() => (canReadChanges && head !== undefined ? api.upgradePreview() : Promise.resolve(undefined)), [api, canReadChanges, head, build]); // eslint-disable-line react/exhaustive-deps
  const upgrade = useResource(loadUpgrade, onSessionLost);
  const upgradeError = upgrade.error;
  const refreshUpgrade = upgrade.refresh;
  const reloadUpgrade = upgrade.reload;
  // A check that failed is tried again every 15 seconds, and with each answered read of the change state, until it
  // reads: a healthy stream may bring no other event.
  useVisiblePoll(upgrade.refresh, retryMilliseconds, upgradeError !== '');
  const read = changes.data;
  useEffect(() => {
    if (upgradeError && read) refreshUpgrade();
  }, [read, upgradeError, refreshUpgrade]);
  const upgradePending = (upgrade.data?.questions.length ?? 0) > 0;
  // Once upgrade decisions are confirmed clear, addons-release-hold removes /run/andaru-boot/addons-held
  // asynchronously; refresh system status promptly until settingsHold disappears.
  const waitingHoldRelease = upgrade.data !== undefined && upgrade.data.questions.length === 0
    && (system.data?.info.safeMode?.reasons.includes('settingsHold') ?? false);
  useVisiblePoll(system.refresh, 2_000, canReadStatus && connected && waitingHoldRelease);
  const onUpgradePage = useMatch('/system/upgrade') !== null;
  // The visit opens on the questions once, so the dashboard stays reachable for those who cannot answer.
  const openedUpgrade = useRef(false);
  useEffect(() => {
    if (!upgradePending || openedUpgrade.current) return;
    openedUpgrade.current = true;
    if (pathname === '/') navigate('/system/upgrade', { replace: true });
  }, [upgradePending, pathname, navigate]);

  const groups = [
    {
      label: t('nav.group.network'),
      items: [
        { to: '/network/interfaces', label: t('nav.network.interfaces'), visible: canReadStatus },
        { to: '/network/dhcp', label: t('nav.network.dhcp'), visible: canReadChanges || canReadStatus },
        { to: '/network/dns', label: t('nav.network.dns'), visible: canReadChanges },
        { to: '/network/virtual-ips', label: t('nav.network.virtual_ips'), visible: canReadChanges },
        { to: '/network/routes', label: t('nav.network.routes'), visible: canReadChanges },
        { to: '/network/topology', label: t('nav.network.topology'), visible: canReadStatus },
        { to: '/network/vlans', label: t('nav.network.vlans'), visible: canReadStatus },
        { to: '/network/vlans/flow', label: t('nav.network.vlans.flow'), visible: canReadStatus },
        { to: '/network/devices', label: t('nav.network.devices'), visible: canReadStatus },
        { to: '/network/clients', label: t('nav.network.clients'), visible: canReadStatus },
      ],
    },
    { label: t('nav.group.firewall'), items: [{ to: '/firewall/rules', label: t('nav.firewall.rules'), visible: canReadChanges }, { to: '/firewall/nat', label: t('nav.firewall.nat'), visible: canReadChanges }, { to: '/firewall/aliases', label: t('nav.firewall.aliases'), visible: canReadChanges }, { to: '/firewall/schedules', label: t('nav.firewall.schedules'), visible: canReadChanges }, { to: '/firewall/zones', label: t('nav.firewall.zones'), visible: canReadChanges }] },
    {
      label: t('nav.group.pfblockerng'),
      items: [
        { to: '/pfblockerng/general', label: t('nav.pfblockerng.general'), visible: canReadChanges },
        { to: '/pfblockerng/ip', label: t('nav.pfblockerng.ip'), visible: canReadChanges },
        { to: '/pfblockerng/dns', label: t('nav.pfblockerng.dns'), visible: canReadChanges },
        { to: '/pfblockerng/policies', label: t('nav.pfblockerng.policies'), visible: canReadChanges },
        { to: '/pfblockerng/users', label: t('nav.pfblockerng.users'), visible: canReadChanges },
        { to: '/pfblockerng/update', label: t('nav.pfblockerng.update'), visible: canReadChanges || canReadStatus },
        { to: '/pfblockerng/feeds', label: t('nav.pfblockerng.feeds'), visible: canReadChanges },
      ],
    },
    {
      label: t('nav.group.vpn'),
      items: [
        { to: '/vpn/wireguard', label: t('nav.vpn.wireguard'), visible: canReadChanges || capabilities.has('vpn.read') },
        { to: '/vpn/ipsec', label: t('nav.vpn.ipsec'), visible: canReadChanges || capabilities.has('vpn.read') },
        { to: '/vpn/openvpn', label: t('nav.vpn.openvpn'), visible: canReadChanges || capabilities.has('vpn.read') },
      ],
    },
    {
      label: t('nav.group.services'),
      items: [
        { to: '/services/ddns', label: t('nav.services.ddns'), visible: canReadChanges },
        { to: '/services/upnp', label: t('nav.services.upnp'), visible: canReadChanges },
      ],
    },
    {
      label: t('nav.group.diagnostics'),
      items: [
        { to: '/diagnostics/traffic-flow', label: t('nav.diagnostics.traffic_flow'), visible: canReadChanges },
        { to: '/diagnostics/connections', label: t('nav.diagnostics.connections'), visible: canReadStatus },
        { to: '/network/diagnostics', label: t('nav.network.diagnostics'), visible: canReadStatus },
      ],
    },
    { label: t('nav.group.changes'), items: [{ to: '/changes', label: t('nav.changes'), visible: canReadChanges }] },
    {
      label: t('nav.group.system'),
      items: [
        { to: '/system/details', label: t('nav.system.details'), visible: canReadStatus },
        { to: '/system/certificates', label: t('nav.system.certificates'), visible: canReadChanges },
        { to: '/system/addons', label: t('nav.system.addons'), visible: capabilities.has('addons.read') },
        { to: '/system/updates', label: t('nav.system.updates'), visible: canReadStatus },
        { to: '/system/backups', label: t('nav.system.backups'), visible: capabilities.has('backups.create') || capabilities.has('backups.restore') },
        { to: '/system/metrics', label: t('nav.system.metrics'), visible: canReadChanges },
        { to: '/system/notifications', label: t('nav.system.notifications'), visible: canReadNotifications || canReadChanges },
        { to: '/system/users', label: t('nav.system.users'), visible: capabilities.has('users.read') },
        { to: '/system/roles', label: t('nav.system.roles'), visible: capabilities.has('users.read') || canReadChanges },
        { to: '/system/tokens', label: t('nav.system.tokens'), visible: capabilities.has('tokens.manageSelf') || capabilities.has('tokens.manageAll') },
        { to: '/system/audit', label: t('nav.system.audit'), visible: capabilities.has('audit.read') },
        { to: '/system/logs', label: t('nav.system.logs'), visible: capabilities.has('logs.read') || canReadChanges },
      ],
    },
  ].map((group) => ({ ...group, items: group.items.filter((item) => item.visible) })).filter((group) => group.items.length > 0);
  const visible = new Set(groups.flatMap((group) => group.items.map((item) => item.to)));
  const hostname = system.data?.info.hostname;

  const pending = changes.data ? pendingNotice(changes.data) : null;
  const badge = pending ? pendingBadges[pending.kind] : undefined;
  const changesBadge = badge ? <Badge size="xs" color={badge.color} variant={badge.variant}>{badge.label}</Badge> : undefined;
  const updNotice = updateNotice(update.data);
  const updateBadge = updNotice?.navLabel
    ? <Badge size="xs" color={updNotice.color} variant={updNotice.variant}>{updNotice.navLabel}</Badge>
    : undefined;
  const navBadges: Record<string, ReactNode> = {
    '/changes': changesBadge,
    '/system/updates': updateBadge,
  };

  async function signOut() {
    setSignOutError('');
    try {
      await onLogout();
    } catch (error) {
      reportError(error, onSessionLost, setSignOutError);
      window.scrollTo(0, 0); // the message is at the top of the page, the menu at hand everywhere
    }
  }

  async function changePassword() {
    setAccountError('');
    try {
      setPasswordUser(await api.getUser(session.account.id));
    } catch (error) {
      reportError(error, onSessionLost, setAccountError);
    }
  }

  const pages: Record<string, ReactNode> = {
    '/network/interfaces': <InterfacesScreen api={api} session={session} webCertificateSha256={system.data?.info.webCertificateSha256} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/network/dhcp': <DhcpScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/network/dns': <DnsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/network/virtual-ips': <VirtualIpsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/network/routes': <RoutesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/firewall/rules': <RulesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/firewall/nat': <NatScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/firewall/schedules': <SchedulesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/firewall/aliases': <AliasesScreen api={api} session={session} appliedVersion={appliedVersion} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/firewall/zones': <ZonesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/general': <PfbGeneralScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/ip': <PfbIPScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/dns': <PfbDnsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/policies': <PfbPoliciesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/users': <PfbUsersScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/pfblockerng/update': <PfbUpdateScreen api={api} session={session} changes={changes.data} onSessionLost={onSessionLost} />,
    '/pfblockerng/feeds': <PfbFeedsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/vpn/wireguard': <WireGuardScreen api={api} session={session} clientPrivateKeys={wgClientPrivateKeys} onClientPrivateKeysChange={setWgClientPrivateKeys} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/vpn/ipsec': <IPsecScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/services/ddns': <DdnsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/services/upnp': <UpnpScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/vpn/openvpn': <OpenVPNScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/diagnostics/connections': <ConnectionsScreen api={api} canReadConfig={canReadChanges} onSessionLost={onSessionLost} />,
    [trafficSimulatorPath]: <TrafficFlowScreen api={api} prefill={trafficPrefill} canWrite={capabilities.has('configuration.write')} onSessionLost={onSessionLost} />,
    '/changes': <ChangesScreen api={api} session={session} state={changes.data} stateError={changes.error} connected={connected} onChanged={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/details': <SystemDetailsScreen system={system} api={api} canRename={capabilities.has('configuration.apply')} onSessionLost={onSessionLost} />,
    '/system/certificates': <CertificatesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/addons': <AddonsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/updates': <UpdatesScreen api={api} session={session} update={update} onSessionLost={onSessionLost} />,
    '/system/backups': <BackupScreen api={api} session={session} hostname={hostname} onRestored={() => { void reloadChanges(); void reloadNotifications(); void system.reload(); }} onFactoryReset={onFactoryReset} onSessionLost={onSessionLost} />,
    '/system/metrics': <MetricsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/notifications': <NotificationsScreen api={api} session={session} notifications={notifications} hostname={hostname} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/users': <UsersScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/roles': <RolesScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
    '/system/tokens': <TokensScreen api={api} session={session} onSessionLost={onSessionLost} />,
    '/system/audit': <AuditScreen api={api} onSessionLost={onSessionLost} />,
    '/system/logs': <LogsScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />,
  };

  return (
    <AppFrame
      product="Andaru"
      // The host name says which firewall this is, at every width, except on a phone while the connection is lost. The version is on the dashboard and the details page.
      subtitle={hostname}
      baseTitle={t('shell.title')}
      pageTitles={pageTitles}
      connected={connected}
      headerActions={canReadNotifications && <HeaderNotifications notifications={notifications} />}
      accountLabel={t('shell.account', { login: session.account.login })}
      accountTitle={session.account.login}
      accountItems={
        <>
          {(() => {
            const display = session.account.displayName?.trim() ?? '';
            return (
              <div className="account-menu-header" role="presentation">
                <Text component="div" size="sm" fw={600} truncate="end" title={session.account.login}>{session.account.login}</Text>
                {display && display !== session.account.login && (
                  <Text component="div" size="xs" c="dimmed" truncate="end" title={display}>{display}</Text>
                )}
              </div>
            );
          })()}
          <Menu.Divider />
          <Menu.Item onClick={() => void navigate('/system/session')}>{t('shell.sessionDetails')}</Menu.Item>
          {capabilities.has('users.read') && !session.account.external && <Menu.Item onClick={() => void changePassword()}>{t('shell.changePassword')}</Menu.Item>}
        </>
      }
      timeZoneNote={t('shell.timeZoneNote')}
      onSignOut={() => void signOut()}
      homeLabel={t('nav.root')}
      groups={groups}
      navBadges={navBadges}
    >
      <Stack>
        {signOutError && <Alert color="red" role="alert" title={t('shell.signOutFailed')}>{signOutError}</Alert>}
        {accountError && <Alert color="red" role="alert" title={t('shell.accountFailed')}>{accountError}</Alert>}
        {/* Review and apply owns these controls on its own page. */}
        {/* While disconnected, the header indicator already owns the offline state; only show server read failures while connected. */}
        {connected && !onChangesPage && changes.error && <Alert color="orange" role="alert" title={t('shell.changesFailed')}>{changes.error}</Alert>}
        {connected && upgrade.error && !onUpgradePage && <Alert color="orange" role="alert" title={t('shell.upgradeFailed')}>{upgrade.error}</Alert>}
        {onTrial && <Alert color="blue" role="status" title={t('shell.trial.title')}>{t('shell.trial.text')}</Alert>}
        {upgradePending && !onUpgradePage && <Alert color="orange" role="status" title={t('shell.upgrade.title')}>{t('shell.upgrade.text')} <Anchor component={Link} to="/system/upgrade">{t('shell.upgrade.link')}</Anchor></Alert>}
        {system.data?.info.recovery?.active && (
          <Alert color="red" role="alert" title={t('shell.recovery.title')}>
            {t('shell.recovery.text')} <Anchor component={Link} to="/network/interfaces">{t('shell.recovery.link')}</Anchor>
          </Alert>
        )}
        {system.data?.info.safeMode?.active && (() => {
          const reasons = formatSafeModeReasons(system.data.info.safeMode);
          return (
            <Alert color="orange" role="status" title={t('shell.safeMode.title')}>
              {reasons ? t('shell.safeMode.textReasons', { reasons }) : t('shell.safeMode.text')}
            </Alert>
          );
        })()}
        {!onChangesPage && <PendingNotice api={api} session={session} state={changes.data} onChanged={() => void reloadChanges()} onSessionLost={onSessionLost} />}
        {/* Here, so that a toast covers neither the notice nor its button. */}
        {canReadNotifications && <NotificationToaster notifications={notifications.data} hostname={hostname} />}
        <OpenTrafficSimulation value={openTrafficSimulation}>
          <Routes>
            <Route path="/" element={<DashboardScreen api={api} session={session} system={system} notifications={notifications} update={update.data} changes={changes.data} onSessionLost={onSessionLost} />} />
            {canReadChanges && <Route path="/system/upgrade" element={<UpgradeScreen api={api} session={session} onFinished={() => { void reloadUpgrade(); void reloadChanges(); void system.reload(); }} onSessionLost={onSessionLost} />} />}
            {Object.entries(pages).filter(([path]) => visible.has(path)).map(([path, element]) => <Route key={path} path={path} element={element} />)}
            {capabilities.has('addons.read') && (
              <Route
                path="/system/addons/:slug"
                element={<AddonDetailScreen api={api} session={session} onSaved={() => void reloadChanges()} onSessionLost={onSessionLost} />}
              />
            )}
            {canReadStatus && (
              <Route
                path="/network/*"
                element={
                  <FleetWorkspace
                    csrfToken={session.csrfToken}
                    canReadTargets={canReadChanges}
                    canWrite={capabilities.has('configuration.write')}
                    onSessionLost={onSessionLost}
                  />
                }
              />
            )}
            <Route path="/system/session" element={<SessionScreen api={api} session={session} onSessionLost={onSessionLost} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </OpenTrafficSimulation>
      </Stack>
      {passwordUser && <PasswordDialog api={api} user={passwordUser} selfAccountId={session.account.id} onClose={() => setPasswordUser(null)} onSessionLost={onSessionLost} onSave={async (currentPassword, newPassword) => { await api.changePassword(passwordUser.id, { currentPassword, newPassword, expectedRevision: passwordUser.revision }); }} />}
    </AppFrame>
  );
}
