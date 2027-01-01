import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Stack,
  Text,
  Title,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { AddonMarkdown } from '../addonMarkdown';
import { healthBadgeColor, healthLabel, installAddon, storedSettings, versionLabel } from '../addons';
import { ApiClient, reportError } from '../api';
import { duration } from '../format';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import { formatSafeModeReasons } from './SystemWidget';
import { AddonIcon } from './AddonIcon';
import { InstallAddonModal } from './InstallAddonModal';
import { AddonReleaseNotes } from './AddonReleaseNotes';
import { SystemAccessBadge } from './SystemAccess';
import { UninstallAddonModal } from './UninstallAddonModal';
import type { AddonCatalogStatus, AddonDetailResponse, AddonSettingsChoice, AddonSummary, Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface AddonsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

// catalogLine reads "Catalog 2026-11-29 · checked 5 minutes ago": the serial is the catalog's publication time.
function catalogLine(status: AddonCatalogStatus, timeZone: string, now: number): string {
  const date = status.serial > 0 ? formatTimestamp(status.serial * 1000, timeZone).split(' ')[0] : '';
  if (!status.checkedAt) return date ? t('addons.catalog', { date }) : t('addons.catalog.none');
  const ago = duration(Math.max(0, (now - Date.parse(status.checkedAt)) / 1000));
  return date ? t('addons.catalog.checked', { date, duration: ago }) : t('addons.catalog.none.checked', { duration: ago });
}

interface PendingUninstall {
  item: AddonSummary;
  version: string;
}

export function AddonsScreen({ api, session, onSaved, onSessionLost }: AddonsScreenProps) {
  const navigate = useNavigate();
  const capabilities = new Set(session.capabilities);
  const canManage = capabilities.has('addons.manage');
  const canReadConfig = capabilities.has('configuration.read');
  const canWriteConfig = capabilities.has('configuration.write');

  const load = useCallback(() => api.addons(), [api]);
  const resource = useResource(load, onSessionLost);

  const loadCatalog = useCallback(() => api.addonCatalog(), [api]);
  const catalog = useResource(loadCatalog, onSessionLost);
  const timeZone = useTimeZone();
  const [catalogError, setCatalogError] = useState('');
  // The clock "checked … ago" reads.
  const [now, setNow] = useState(() => Date.now());
  useVisiblePoll(useCallback(() => setNow(Date.now()), []), 60_000);
  // A check runs in the background: poll until it ends. Each check may bring new add-ons and updates, so the list is
  // reloaded whenever checkedAt changes.
  const catalogRunning = catalog.data?.running ?? false;
  useVisiblePoll(catalog.refresh, 2_000, catalogRunning);
  const catalogData = catalog.data;
  const seenCheck = useRef<string | null | undefined>(undefined);
  const reloadList = resource.reload;
  useEffect(() => {
    if (!catalogData) return;
    if (seenCheck.current !== undefined && seenCheck.current !== catalogData.checkedAt) void reloadList();
    seenCheck.current = catalogData.checkedAt;
  }, [catalogData, reloadList]);

  const anyStaging = resource.data?.items.some((item) => item.staged.staging) ?? false;
  useVisiblePoll(resource.refresh, 2_000, anyStaging);

  const [busyIds, setBusyIds] = useState<ReadonlySet<string>>(() => new Set());
  const [actionError, setActionError] = useState('');
  const [actionNotice, setActionNotice] = useState('');
  const [uninstallTarget, setUninstallTarget] = useState<PendingUninstall | null>(null);
  const [uninstalling, setUninstalling] = useState(false);
  const [installTarget, setInstallTarget] = useState<AddonDetailResponse | null>(null);
  const [installing, setInstalling] = useState(false);

  function setBusy(id: string, busy: boolean) {
    setBusyIds((prev) => {
      const next = new Set(prev);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function download(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      await api.stageAddon(item.slug);
      await resource.reload();
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
    } finally {
      setBusy(item.id, false);
    }
  }

  // openInstall reads the add-on's manifest, so the dialog can say what it asks for.
  async function openInstall(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      setInstallTarget(await api.addon(item.slug));
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
    } finally {
      setBusy(item.id, false);
    }
  }

  async function confirmInstall() {
    if (!installTarget) return;
    setInstalling(true);
    try {
      const keptLeftOut = await installAddon(api, installTarget, canManage);
      onSaved();
      void navigate(`/system/addons/${encodeURIComponent(installTarget.slug)}`, { state: { keptLeftOut } });
    } catch (err) {
      setInstallTarget(null);
      reportError(err, onSessionLost, setActionError);
      void resource.reload();
    } finally {
      setInstalling(false);
    }
  }

  async function unstageImage(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      await api.unstageAddon(item.slug);
      setActionNotice(t('addons.notice.downloadRemoved', { name: item.name }));
      await resource.reload();
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
    } finally {
      setBusy(item.id, false);
    }
  }

  // turnOff saves the add-on as it is saved now, off: the one change the engine takes without its manifest.
  async function turnOff(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      const { value, version } = await api.addonConfig(item.id);
      // Someone turned it off or uninstalled it since the list loaded.
      if (value.installed === false || !value.enabled) {
        setActionNotice(t('addons.notice.changed', { name: item.name }));
        await resource.reload();
        return;
      }
      await api.replaceAddonConfig(item.id, {
        ...value,
        enabled: false,
        ...(value.settings ? { settings: storedSettings(value.settings) } : {}),
      }, version);
      setActionNotice(t('addons.notice.turnedOff', { name: item.name }));
      onSaved();
      await resource.reload();
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
      void resource.reload();
    } finally {
      setBusy(item.id, false);
    }
  }

  async function openUninstall(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      const saved = await api.addonConfig(item.id);
      // Someone installed or uninstalled it since the list loaded: the dialog would act on what is no longer shown.
      if ((saved.value.installed === false) !== Boolean(item.settingsKept)) {
        setActionNotice(t('addons.notice.changed', { name: item.name }));
        await resource.reload();
        return;
      }
      setUninstallTarget({ item, version: saved.version });
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
    } finally {
      setBusy(item.id, false);
    }
  }

  async function confirmUninstall(settings: AddonSettingsChoice) {
    if (!uninstallTarget) return;
    setUninstalling(true);
    setActionError('');
    setActionNotice('');
    try {
      await api.deleteAddonConfig(uninstallTarget.item.id, uninstallTarget.version, settings);
      const removedName = uninstallTarget.item.name;
      setUninstallTarget(null);
      setActionNotice(uninstallTarget.item.settingsKept
        ? t('addons.notice.settingsDeleted', { name: removedName })
        : settings === 'keep'
          ? t('addons.notice.uninstalled.kept', { name: removedName })
          : t('addons.notice.uninstalled.deleted', { name: removedName }));
      onSaved();
      await resource.reload();
    } catch (err) {
      setUninstallTarget(null);
      reportError(err, onSessionLost, setActionError);
    } finally {
      setUninstalling(false);
    }
  }

  async function checkCatalog() {
    setCatalogError('');
    // The list is read again now as well: a check that fails, or finds nothing new, would not reload it.
    void resource.reload();
    try {
      await api.refreshAddonCatalog();
    } catch (err) {
      reportError(err, onSessionLost, setCatalogError);
    }
    await catalog.reload();
  }

  const safeMode = resource.data?.safeMode;
  const catalogStatus = catalog.data;
  const catalogFailure = catalogError || (catalogStatus?.error ? engineText(catalogStatus.error) : '');

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('addons.title')}</Title>
          <Text c="dimmed">{t('addons.description')}</Text>
          {catalogStatus && (
            <Group gap="xs" mt={4}>
              <Text size="xs" c="dimmed" className="tabular">{catalogLine(catalogStatus, timeZone, now)}</Text>
            </Group>
          )}
        </div>
        {/* Refresh downloads the catalog, which brings any updates; the list follows when the check ends. Only someone
            who manages add-ons can check the catalog, so only they get the button. */}
        {canManage && (
          <Button size="xs" variant="default" loading={catalogRunning || (resource.loading && resource.data !== undefined)} onClick={() => void checkCatalog()}>
            {t('addons.refresh')}
          </Button>
        )}
      </Group>

      {safeMode?.active && (() => {
        const reasons = formatSafeModeReasons(safeMode);
        return (
          <Alert color="orange" role="status" title={t('addons.safeMode.title')}>
            {reasons ? t('addons.safeMode.list.reasons', { reasons }) : t('addons.safeMode.list')}
          </Alert>
        );
      })()}

      {catalogFailure && (
        <Alert color="red" role="alert" title={t('addons.catalog.failed')}>{catalogFailure}</Alert>
      )}
      {actionError && <Alert color="red" role="alert" title={t('addons.action.failed')}>{actionError}</Alert>}
      {actionNotice && <Alert role="status">{actionNotice}</Alert>}

      <Loaded resource={resource} what={t('addons.what')}>
        {(data) => data.items.length === 0 ? (
          <Alert role="status">{t('addons.empty')}</Alert>
        ) : (
          <Stack gap="sm">
            {data.items.map((item) => {
              const busy = busyIds.has(item.id);
              const enabled = item.saved?.enabled;
              // A saved add-on with no manifest left has nothing to show, open, install or stage, only to turn off or uninstall.
              const hasManifest = item.slug !== '';
              return (
                <Card key={item.id} withBorder padding="md" className="addon-card">
                  <Stack gap="xs">
                    <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
                      <Stack gap={4} className="addon-card-head">
                        <Group gap="xs" wrap="wrap">
                          <AddonIcon item={item} />
                          <Title order={3} size="h4">{item.name}</Title>
                          {hasManifest && (
                            <Text size="xs" c="dimmed" className="tabular">
                              {item.grantsUnconfirmed?.length ? t('addons.accessNotConfirmed') : item.pinUnavailable ? t('addons.versionUnavailable') : versionLabel(item.name, item.application, item.version)}
                            </Text>
                          )}
                        </Group>
                        {item.description && <AddonMarkdown source={item.description} />}
                      </Stack>

                      <Group gap="xs" wrap="wrap">
                        {item.installed ? (
                          <Badge color={enabled === false ? 'gray' : 'blue'} variant="light">
                            {enabled === undefined ? t('addons.state.installed') : enabled ? t('addons.state.enabled') : t('addons.state.disabled')}
                          </Badge>
                        ) : (
                          <Badge color="gray" variant="outline">{t('addons.state.notInstalled')}</Badge>
                        )}
                        {item.settingsKept && <Badge color="gray" variant="light">{t('addons.state.settingsKept')}</Badge>}
                        {item.systemAccess && <SystemAccessBadge />}
                        {item.notInCatalog && <Badge color="orange" variant="light">{t('addons.state.notInCatalog')}</Badge>}
                        {item.runtime.applied && (
                          <Badge color={healthBadgeColor[item.runtime.health] ?? 'gray'} variant="light">
                            {healthLabel(item.runtime.health)}
                          </Badge>
                        )}
                        {item.runtime.updateAvailable && (
                          <Badge color="yellow" variant="filled">{t('addons.updateAvailable')}</Badge>
                        )}
                        {item.unreviewedBusCount > 0 && (
                          <Badge color="orange" variant="light">
                            {t('addons.busToReview', { count: item.unreviewedBusCount })}
                          </Badge>
                        )}
                        {hasManifest && item.staged.staging && <Badge color="blue" variant="dot">{t('addons.downloading')}</Badge>}
                        {hasManifest && !item.installed && item.staged.present && !item.staged.staging && <Badge color="teal" variant="dot">{t('addons.downloaded')}</Badge>}
                      </Group>
                    </Group>

                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      <Group gap="xs" wrap="wrap">
                        {hasManifest && (
                          <>
                            {!item.installed && canReadConfig && canWriteConfig && (() => {
                              // Installing downloads it first, which only someone who manages add-ons may do.
                              const blocked = !item.staged.present && !item.staged.staging && !canManage;
                              return (
                                <>
                                  <Button
                                    size="xs"
                                    loading={busy}
                                    disabled={blocked}
                                    aria-describedby={blocked ? `addon-install-blocked-${item.slug}` : undefined}
                                    onClick={() => void openInstall(item)}
                                  >
                                    {t('addons.install')}
                                  </Button>
                                  {blocked && <Text id={`addon-install-blocked-${item.slug}`} size="xs" c="dimmed">{t('addons.install.needsManager')}</Text>}
                                </>
                              );
                            })()}
                            {!item.installed && !(canReadConfig && canWriteConfig) && canManage && !item.staged.present && !item.staged.staging && (
                              <Button size="xs" variant="default" loading={busy} onClick={() => void download(item)}>
                                {t('addons.download')}
                              </Button>
                            )}
                            {!item.installed && !item.runtime.applied && item.staged.present && !item.staged.staging && canManage && (
                              <Button size="xs" variant="subtle" color="gray" loading={busy} onClick={() => void unstageImage(item)}>
                                {t('addons.removeDownload')}
                              </Button>
                            )}
                            {item.installed && item.update && canReadConfig && canWriteConfig && (
                              <Button size="xs" color="yellow" variant="light" component={Link} to={`/system/addons/${encodeURIComponent(item.slug)}`} state={{ reviewUpdate: true }}>
                                {t('addons.reviewUpdate')}
                              </Button>
                            )}
                            <Button
                              size="xs"
                              variant="default"
                              component={Link}
                              to={`/system/addons/${encodeURIComponent(item.slug)}`}
                            >
                              {item.installed && canReadConfig ? t('addons.settings') : t('addons.details')}
                            </Button>
                            {item.hasChangelog && (
                              <AddonReleaseNotes api={api} slug={item.slug} name={item.name} onSessionLost={onSessionLost} />
                            )}
                          </>
                        )}
                        {/* With a manifest, its Settings page turns it off. */}
                        {!hasManifest && item.installed && enabled && canWriteConfig && canReadConfig && (
                          <Button size="xs" variant="default" loading={busy} onClick={() => void turnOff(item)}>
                            {t('addons.turnOff')}
                          </Button>
                        )}
                        {item.installed && canWriteConfig && canReadConfig && (
                          <Button
                            size="xs"
                            variant="subtle"
                            color="red"
                            loading={busy}
                            onClick={() => void openUninstall(item)}
                          >
                            {t('addons.uninstall')}
                          </Button>
                        )}
                        {item.settingsKept && canWriteConfig && canReadConfig && (
                          <Button size="xs" variant="subtle" color="red" loading={busy} onClick={() => void openUninstall(item)}>
                            {t('addons.uninstall.delete')}
                          </Button>
                        )}
                      </Group>
                    </Group>
                  </Stack>
                </Card>
              );
            })}
          </Stack>
        )}
      </Loaded>

      <InstallAddonModal
        addon={installTarget}
        loading={installing}
        onClose={() => setInstallTarget(null)}
        onConfirm={() => void confirmInstall()}
      />

      <UninstallAddonModal
        opened={uninstallTarget !== null}
        name={uninstallTarget?.item.name ?? ''}
        settingsKept={uninstallTarget?.item.settingsKept}
        loading={uninstalling}
        onClose={() => setUninstallTarget(null)}
        onConfirm={(settings) => void confirmUninstall(settings)}
      />
    </Stack>
  );
}
