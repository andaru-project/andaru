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
import { healthBadgeColor, healthLabel } from '../addons';
import { ApiClient, reportError } from '../api';
import { duration, plural } from '../format';
import { formatTimestamp, useTimeZone } from '../timezone';
import { formatSafeModeReasons } from './SystemWidget';
import { AddonIcon } from './AddonIcon';
import { AddonReleaseNotes } from './AddonReleaseNotes';
import { SystemAccessBadge } from './SystemAccess';
import { UninstallAddonModal } from './UninstallAddonModal';
import type { AddonCatalogStatus, AddonSettingsChoice, AddonSummary, Session } from '../types';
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
  const published = status.serial > 0 ? `Catalog ${formatTimestamp(status.serial * 1000, timeZone).split(' ')[0]}` : 'No catalog downloaded yet';
  if (!status.checkedAt) return published;
  const seconds = Math.max(0, (now - Date.parse(status.checkedAt)) / 1000);
  return `${published} · checked ${duration(seconds)} ago`;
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

  function setBusy(id: string, busy: boolean) {
    setBusyIds((prev) => {
      const next = new Set(prev);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function stageAndContinue(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    if (!item.staged.present && !item.staged.staging && canManage) {
      setBusy(item.id, true);
      try {
        await api.stageAddon(item.slug);
      } catch (err) {
        reportError(err, onSessionLost, setActionError);
        setBusy(item.id, false);
        return;
      }
      setBusy(item.id, false);
    }
    void navigate(`/system/addons/${encodeURIComponent(item.slug)}`);
  }

  async function unstageImage(item: AddonSummary) {
    setActionError('');
    setActionNotice('');
    setBusy(item.id, true);
    try {
      await api.unstageAddon(item.slug);
      setActionNotice(`Removed staged image for ${item.name}.`);
      await resource.reload();
    } catch (err) {
      reportError(err, onSessionLost, setActionError);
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
        setActionNotice(`${item.name} changed since this page loaded. Review it again.`);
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
        ? `Deleted the kept settings of ${removedName}. Open Review and apply to finish.`
        : `Uninstalled ${removedName} and ${settings === 'keep' ? 'kept' : 'deleted'} its settings. Open Review and apply to stop and remove it.`);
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
    try {
      await api.refreshAddonCatalog();
    } catch (err) {
      reportError(err, onSessionLost, setCatalogError);
    }
    await catalog.reload();
  }

  const safeMode = resource.data?.safeMode;
  const catalogStatus = catalog.data;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>Add-ons</Title>
          <Text c="dimmed">Curated, digest-pinned appliance add-ons from the signed Andaru add-on catalog.</Text>
          {catalogStatus && (
            <Group gap="xs" mt={4}>
              <Text size="xs" c="dimmed" className="tabular">{catalogLine(catalogStatus, timeZone, now)}</Text>
              {canManage && (
                <Button size="compact-xs" variant="subtle" loading={catalogRunning} onClick={() => void checkCatalog()}>
                  Check for updates
                </Button>
              )}
            </Group>
          )}
        </div>
        <Button size="xs" variant="default" loading={resource.loading && resource.data !== undefined} onClick={() => void resource.reload()}>
          Refresh
        </Button>
      </Group>

      {safeMode?.active && (() => {
        const reasons = formatSafeModeReasons(safeMode);
        return (
          <Alert color="orange" role="status" title="Safe mode active">
            Add-on containers are held disabled{reasons ? ` (${reasons})` : ''}. Lifecycle controls are unavailable until safe mode clears.
          </Alert>
        );
      })()}

      {(catalogError || catalogStatus?.error) && (
        <Alert color="red" role="alert" title="Add-on catalog check failed">{catalogError || catalogStatus?.error}</Alert>
      )}
      {actionError && <Alert color="red" role="alert" title="Add-on action failed">{actionError}</Alert>}
      {actionNotice && <Alert role="status">{actionNotice}</Alert>}

      <Loaded resource={resource} what="add-ons">
        {(data) => data.items.length === 0 ? (
          <Alert role="status">The add-on catalog holds no add-ons yet.</Alert>
        ) : (
          <Stack gap="sm">
            {data.items.map((item) => {
              const busy = busyIds.has(item.id);
              const enabled = item.saved?.enabled;
              // A saved add-on with no manifest left has nothing to show, open, install or stage.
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
                              {item.application.name} {item.application.version} (manifest {item.version})
                            </Text>
                          )}
                        </Group>
                        {item.description && <AddonMarkdown source={item.description} />}
                      </Stack>

                      <Group gap="xs" wrap="wrap">
                        {item.installed ? (
                          <Badge color={enabled === false ? 'gray' : 'blue'} variant="light">
                            {enabled === undefined ? 'Installed' : enabled ? 'Enabled' : 'Disabled'}
                          </Badge>
                        ) : (
                          <Badge color="gray" variant="outline">Not installed</Badge>
                        )}
                        {item.settingsKept && <Badge color="gray" variant="light">Settings kept</Badge>}
                        {item.systemAccess && <SystemAccessBadge />}
                        {item.notInCatalog && <Badge color="orange" variant="light">No longer in the catalog</Badge>}
                        {item.runtime.applied && (
                          <Badge color={healthBadgeColor[item.runtime.health] ?? 'gray'} variant="light">
                            {healthLabel(item.runtime.health)}
                          </Badge>
                        )}
                        {item.runtime.updateAvailable && (
                          <Badge color="yellow" variant="filled">Update available</Badge>
                        )}
                        {item.unreviewedBusCount > 0 && (
                          <Badge color="orange" variant="light">
                            {plural(item.unreviewedBusCount, 'bus permission')} to review
                          </Badge>
                        )}
                        {hasManifest && (
                          <Badge color={item.staged.staging ? 'blue' : item.staged.present ? 'teal' : 'gray'} variant="dot">
                            {item.staged.staging ? 'Staging image…' : item.staged.present ? 'Image staged' : 'Not staged'}
                          </Badge>
                        )}
                      </Group>
                    </Group>

                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      {hasManifest && (
                        <Text size="xs" c="dimmed" className="addon-digest-line">
                          Tag {item.catalogImageTag} · {item.catalogImage}
                        </Text>
                      )}

                      <Group gap="xs" wrap="wrap">
                        {hasManifest && (
                          <>
                            {!item.installed && canReadConfig && canWriteConfig && (
                              <Button
                                size="xs"
                                loading={busy}
                                disabled={!item.staged.present && !item.staged.staging && !canManage}
                                onClick={() => void stageAndContinue(item)}
                              >
                                {item.staged.present || item.staged.staging ? 'Install' : 'Stage image and continue'}
                              </Button>
                            )}
                            {!item.installed && !(canReadConfig && canWriteConfig) && canManage && !item.staged.present && !item.staged.staging && (
                              <Button size="xs" variant="default" loading={busy} onClick={() => void stageAndContinue(item)}>
                                Stage image
                              </Button>
                            )}
                            {!item.installed && !item.runtime.applied && item.staged.present && !item.staged.staging && canManage && (
                              <Button size="xs" variant="subtle" color="gray" loading={busy} onClick={() => void unstageImage(item)}>
                                Unstage image
                              </Button>
                            )}
                            {item.installed && item.update && canReadConfig && canWriteConfig && (
                              <Button size="xs" color="yellow" variant="light" component={Link} to={`/system/addons/${encodeURIComponent(item.slug)}`}>
                                Review update
                              </Button>
                            )}
                            <Button
                              size="xs"
                              variant="default"
                              component={Link}
                              to={`/system/addons/${encodeURIComponent(item.slug)}`}
                            >
                              {item.installed && canReadConfig ? 'Settings' : 'Details'}
                            </Button>
                            {item.hasChangelog && (
                              <AddonReleaseNotes api={api} slug={item.slug} name={item.name} onSessionLost={onSessionLost} />
                            )}
                          </>
                        )}
                        {item.installed && canWriteConfig && canReadConfig && (
                          <Button
                            size="xs"
                            variant="subtle"
                            color="red"
                            loading={busy}
                            onClick={() => void openUninstall(item)}
                          >
                            Uninstall
                          </Button>
                        )}
                        {item.settingsKept && canWriteConfig && canReadConfig && (
                          <Button size="xs" variant="subtle" color="red" loading={busy} onClick={() => void openUninstall(item)}>
                            Delete settings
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
