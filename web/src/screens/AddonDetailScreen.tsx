import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Divider,
  Group,
  List,
  Select,
  Stack,
  Switch,
  Text,
  Title,
} from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { AddonMarkdown } from '../addonMarkdown';
import {
  buildSettingsPayload,
  deprecationLabel,
  healthBadgeColor,
  healthLabel,
  initialPropertyDraft,
  versionLabel,
  normalizeHostname,
  safeExternalHttpUrl,
  settingsErrorPointer,
  type AddonPropertyDraft,
} from '../addons';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { formatSafeModeReasons } from './SystemWidget';
import { AddonPropertyForm } from './AddonPropertyForm';
import { buildPortsPayload, initialPortDrafts, listenChoices, portErrorPointer, withoutRow, type PortChoiceGroup, type PortDraft } from '../addonPorts';
import { AddonPortsEditor } from './AddonPorts';
import { AddonIcon } from './AddonIcon';
import { AddonReleaseNotes } from './AddonReleaseNotes';
import { PlayMark, RestartMark, ShieldMark, StopMark } from './Marks';
import { UninstallAddonModal } from './UninstallAddonModal';
import { ConfirmSystemAccessModal } from './SystemAccess';
import type {
  AddonBusGrantDecision,
  AddonDetailResponse,
  AddonSavedBusGrants,
  AddonSavedEntry,
  AddonSavedInterface,
  AddonSettingsChoice,
  PKICertificate,
  SavedObject,
  Session,
  Zone,
} from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface AddonDetailScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedAddonDetail {
  detail: AddonDetailResponse;
  savedObject?: SavedObject<AddonSavedEntry>;
  zones: Zone[];
  certificates: PKICertificate[];
  // What its ports may listen on, when its manifest has ports.
  listen: PortChoiceGroup[];
}

const busGrantOptions = [
  { value: 'unreviewed', label: 'Unreviewed (denied)' },
  { value: 'granted', label: 'Granted' },
  { value: 'denied', label: 'Denied' },
];

const logLineOptions = [
  { value: '50', label: '50 lines' },
  { value: '200', label: '200 lines' },
  { value: '500', label: '500 lines' },
  { value: '1000', label: '1000 lines' },
];

// Each action is offered only in the unit states where it does something: start a unit that is not running, stop
// or restart one that is (or is trying to be). A unit whose state could not be read offers all three.
const lifecycleActions: Array<{ action: 'start' | 'stop' | 'restart'; label: string; mark: typeof PlayMark; states: string[] }> = [
  { action: 'start', label: 'Start', mark: PlayMark, states: ['inactive', 'failed', 'unknown'] },
  { action: 'stop', label: 'Stop', mark: StopMark, states: ['active', 'activating', 'reloading', 'unknown'] },
  { action: 'restart', label: 'Restart', mark: RestartMark, states: ['active', 'activating', 'reloading', 'unknown'] },
];

export function AddonDetailScreen({ api, session, onSaved, onSessionLost }: AddonDetailScreenProps) {
  const { slug = '' } = useParams();
  const capabilities = useMemo(() => new Set(session.capabilities), [session.capabilities]);
  const canManage = capabilities.has('addons.manage');
  const canReadConfig = capabilities.has('configuration.read');
  const canWriteConfig = capabilities.has('configuration.write');

  const load = useCallback(async (): Promise<LoadedAddonDetail> => {
    const detail = await api.addon(slug);
    if (!canReadConfig) {
      return { detail, zones: [], certificates: [], listen: [] };
    }
    const needsCerts = [...(detail.manifest.properties ?? []), ...(detail.update?.manifest?.properties ?? [])]
      .some((prop) => prop.type === 'certificate-reference');
    const needsPorts = Boolean(detail.manifest.ports || detail.update?.manifest?.ports);
    const [zonesList, savedObject, certsList, segments, wireguards, virtuals] = await Promise.all([
      api.zones(),
      detail.installed || detail.settingsKept ? api.addonConfig(detail.id) : Promise.resolve(undefined),
      needsCerts ? api.pkiCertificates() : Promise.resolve(undefined),
      needsPorts ? api.segments() : Promise.resolve(undefined),
      needsPorts ? api.wireguardInterfaces() : Promise.resolve(undefined),
      needsPorts ? api.virtualAddresses() : Promise.resolve(undefined),
    ]);
    // The saved entry is read after the detail: if it was installed or uninstalled in between, it wins.
    const installed = savedObject ? savedObject.value.installed !== false : detail.installed;
    return {
      detail: { ...detail, installed, settingsKept: savedObject ? !installed : detail.settingsKept },
      savedObject,
      zones: zonesList.items.map((item) => item.value),
      certificates: certsList?.items.map((item) => item.value) ?? [],
      listen: listenChoices(
        segments?.items.map((item) => item.value) ?? [],
        wireguards?.items.map((item) => item.value) ?? [],
        virtuals?.items.map((item) => item.value) ?? [],
      ),
    };
  }, [api, slug, canReadConfig]);

  const resource = useResource(load, onSessionLost);
  const loaded = resource.data;
  const detail = loaded?.detail;
  // While an update is reviewed, the form is the newer catalog entry's; saving it moves the add-on there.
  const [reviewingUpdate, setReviewingUpdate] = useState(false);
  const navigate = useNavigate();
  const update = detail?.update;
  const reviewing = reviewingUpdate && Boolean(update?.manifest);
  const manifest = reviewing ? update?.manifest : detail?.manifest;

  // A download, or a unit between states, changes what the page offers: follow it until it settles.
  // A unit restarting after a crash stays activating, so only a unit really changing state counts.
  const settling = ['activating', 'deactivating', 'reloading'].includes(detail?.runtime.activeState ?? '') && detail?.runtime.subState !== 'auto-restart';
  useVisiblePoll(resource.refresh, 2_000, Boolean(detail?.staged.staging || detail?.update?.staged.staging || settling));

  const [enabled, setEnabled] = useState(true);
  const [propDraft, setPropDraft] = useState<AddonPropertyDraft>(() => initialPropertyDraft([], undefined));
  const [ifaceZones, setIfaceZones] = useState<Record<string, string>>({});
  const [pubGrants, setPubGrants] = useState<Record<string, string>>({});
  const [subGrants, setSubGrants] = useState<Record<string, string>>({});
  const [portDrafts, setPortDrafts] = useState<PortDraft[]>([]);

  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const [propErrors, setPropErrors] = useState<Map<string, string>>(() => new Map());

  const [lifecycleBusy, setLifecycleBusy] = useState<string | null>(null);
  const [lifecycleError, setLifecycleError] = useState('');
  const [lifecycleNotice, setLifecycleNotice] = useState('');

  const [uninstallOpen, setUninstallOpen] = useState(false);
  // An install, or an update to a version that newly needs it, asks the administrator to confirm system access.
  // The update digest the confirmation is for ('' for an install), or null while no confirmation is open.
  const [confirmSystemAccess, setConfirmSystemAccess] = useState<string | null>(null);
  const [updateChanged, setUpdateChanged] = useState(false);
  // A poll may bring a newer update, or none, while the dialog is open: the confirmation was not for that one.
  if (confirmSystemAccess && !(reviewing && update?.manifestDigest === confirmSystemAccess)) {
    setConfirmSystemAccess(null);
    setUpdateChanged(true);
  }
  const [uninstalling, setUninstalling] = useState(false);

  const [selectedLog, setSelectedLog] = useState('');
  const [logLinesCount, setLogLinesCount] = useState('200');
  const [seenSlug, setSeenSlug] = useState(slug);
  if (seenSlug !== slug) {
    setSeenSlug(slug);
    setSelectedLog('');
    setSaveNotice('');
    setSaveError('');
    setLifecycleError('');
    setLifecycleNotice('');
    setPropErrors(new Map());
  }

  const initializedKey = useRef('');
  useEffect(() => {
    if (!loaded || !manifest) return;
    const saved = loaded.savedObject?.value ?? loaded.detail.saved;
    const key = `${manifest.id}:${loaded.savedObject?.version ?? 'new'}:${loaded.detail.installed ? '1' : '0'}:${reviewing ? `update:${loaded.detail.update?.manifestDigest}` : 'pinned'}`;
    if (initializedKey.current === key) return;
    initializedKey.current = key;

    setEnabled(loaded.detail.installed ? Boolean(saved?.enabled) : true);
    setPropDraft(initialPropertyDraft(manifest.properties, saved?.settings));

    const nextIfaces: Record<string, string> = {};
    for (const spec of manifest.interfaces ?? []) {
      const existing = saved?.interfaces?.find((item) => item.name === spec.name);
      nextIfaces[spec.name] = existing?.zone ?? '';
    }
    setIfaceZones(nextIfaces);

    const nextPub: Record<string, string> = {};
    for (const spec of manifest.bus?.publish ?? []) {
      nextPub[spec.topic] = saved?.busGrants?.publish?.[spec.topic] ?? 'unreviewed';
    }
    setPubGrants(nextPub);

    const nextSub: Record<string, string> = {};
    for (const spec of manifest.bus?.subscribe ?? []) {
      nextSub[spec.topic] = saved?.busGrants?.subscribe?.[spec.topic] ?? 'unreviewed';
    }
    setSubGrants(nextSub);
    setPortDrafts(initialPortDrafts(manifest.ports, saved?.ports));
    setPropErrors(new Map());
    setSaveError('');
  }, [loaded, manifest, reviewing]);


  const activeLog = useMemo(() => {
    if (selectedLog && manifest?.logs?.some((l) => l.name === selectedLog)) return selectedLog;
    return manifest?.logs?.[0]?.name ?? '';
  }, [selectedLog, manifest]);

  const loadLogs = useCallback(
    async () => (activeLog && slug
      ? { slug, stream: activeLog, data: await api.addonLogs(slug, activeLog, { lines: Number(logLinesCount) || 200 }) }
      : undefined),
    [api, slug, activeLog, logLinesCount],
  );
  const logsResource = useResource(loadLogs, onSessionLost);
  const currentLogs = logsResource.data && logsResource.data.slug === slug && logsResource.data.stream === activeLog
    ? logsResource.data.data
    : undefined;

  async function runLifecycle(key: string, fn: () => Promise<unknown>, notice: string) {
    setLifecycleError('');
    setLifecycleNotice('');
    setLifecycleBusy(key);
    try {
      await fn();
      setLifecycleNotice(notice);
      await resource.reload();
    } catch (err) {
      reportError(err, onSessionLost, setLifecycleError);
    } finally {
      setLifecycleBusy(null);
    }
  }

  function handleSave(event: FormEvent) {
    event.preventDefault();
    setUpdateChanged(false);
    if (!detail || !manifest || !canWriteConfig) return;
    if (manifest.systemAccess && (!detail.installed || (reviewing && !detail.manifest.systemAccess))) {
      setConfirmSystemAccess(reviewing ? update?.manifestDigest ?? '' : '');
      return;
    }
    void save();
  }

  async function save(confirmed?: string) {
    setConfirmSystemAccess(null);
    if (!detail || !manifest || !canWriteConfig) return;
    // A poll may have brought a newer update while the dialog was open: only the one confirmed is saved.
    if (confirmed !== undefined && confirmed !== '' && !(reviewing && update?.manifestDigest === confirmed)) {
      setSaveError('The update changed while you confirmed it. Review it again.');
      return;
    }
    setSaveError('');
    setSaveNotice('');

    const { settings, clientErrors } = buildSettingsPayload(manifest.properties, propDraft);
    const { ports, rows, errors: portErrors } = buildPortsPayload(manifest.ports ? portDrafts : []);
    portErrors.forEach((message, key) => clientErrors.set(key, message));
    if (clientErrors.size > 0) {
      setPropErrors(clientErrors);
      setSaveError('Some of the fields below need attention.');
      return;
    }

    setSaving(true);
    setPropErrors(new Map());

    const interfaces: AddonSavedInterface[] = [];
    for (const spec of manifest.interfaces ?? []) {
      const zone = (ifaceZones[spec.name] ?? '').trim();
      if (zone) interfaces.push({ name: spec.name, zone });
    }

    const publish: Record<string, AddonBusGrantDecision> = {};
    for (const spec of manifest.bus?.publish ?? []) {
      const decision = pubGrants[spec.topic];
      if (decision === 'granted' || decision === 'denied') publish[spec.topic] = decision;
    }
    const subscribe: Record<string, AddonBusGrantDecision> = {};
    for (const spec of manifest.bus?.subscribe ?? []) {
      const decision = subGrants[spec.topic];
      if (decision === 'granted' || decision === 'denied') subscribe[spec.topic] = decision;
    }
    const busGrants: AddonSavedBusGrants | undefined =
      Object.keys(publish).length > 0 || Object.keys(subscribe).length > 0
        ? {
            ...(Object.keys(publish).length > 0 ? { publish } : {}),
            ...(Object.keys(subscribe).length > 0 ? { subscribe } : {}),
          }
        : undefined;

    const entry: AddonSavedEntry = {
      id: manifest.id,
      enabled,
      ...(settings ? { settings } : {}),
      ...(interfaces.length > 0 ? { interfaces } : {}),
      ...(busGrants ? { busGrants } : {}),
      ...(ports.length > 0 ? { ports } : {}),
    };

    try {
      if (loaded?.savedObject) {
        await api.replaceAddonConfig(manifest.id, entry, loaded.savedObject.version, reviewing ? update?.manifestDigest : undefined);
        // A kept entry saved again is installed again, starting from its kept settings.
      } else {
        await api.createAddonConfig(entry);
      }
      initializedKey.current = '';
      onSaved();
      // Installing, an add-on or its update, is saving it and applying it: Changes is where the apply happens.
      if (reviewing || !loaded?.detail.installed) {
        setReviewingUpdate(false);
        void navigate('/changes');
        return;
      }
      setSaveNotice('Saved add-on configuration.');
      await resource.reload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onSessionLost();
        return;
      }
      // A setting's errors go by its pointer, a port's as ports/<row>/<field>.
      const mapped = fieldErrors(err, (path) => settingsErrorPointer(path) || portErrorPointer(path, rows));
      setPropErrors(mapped);
      if (err instanceof ApiError && err.status === 412) {
        setSaveError('This add-on was changed by someone else while it was open here. Refresh this page to load the latest saved settings, then make your change again.');
      } else {
        setSaveError(saveFailure(err, mapped, 'add-on'));
      }
    } finally {
      setSaving(false);
    }
  }

  async function confirmUninstall(settings: AddonSettingsChoice) {
    if (!loaded?.savedObject || !manifest) return;
    setUninstalling(true);
    setSaveError('');
    setSaveNotice('');
    try {
      await api.deleteAddonConfig(manifest.id, loaded.savedObject.version, settings);
      setUninstallOpen(false);
      initializedKey.current = '';
      setSaveNotice(`Uninstalled the add-on and ${settings === 'keep' ? 'kept' : 'deleted'} its settings. Open Review and apply to stop and remove it.`);
      onSaved();
      await resource.reload();
    } catch (err) {
      setUninstallOpen(false);
      reportError(err, onSessionLost, setSaveError);
    } finally {
      setUninstalling(false);
    }
  }

  const webuiState = useMemo(() => {
    const webui = detail?.webui;
    if (!webui) return null;
    const title = webui.title || 'Web interface';
    if (webui.originConflict) {
      return {
        suppressed: true,
        reason: webui.conflictReason || 'The configured add-on web interface hostname matches an Andaru management origin. Configure a separate hostname to open it.',
        title,
        url: null,
      };
    }
    const safeUrl = webui.url ? safeExternalHttpUrl(webui.url) : null;
    if (!safeUrl) {
      return { suppressed: false, reason: '', title, url: null };
    }
    const targetHost = normalizeHostname(new URL(safeUrl).hostname);
    const currentHost = normalizeHostname(window.location.hostname);
    if (targetHost && currentHost && targetHost === currentHost) {
      return {
        suppressed: true,
        reason: 'This add-on web interface shares the current Andaru management hostname and has been suppressed for browser origin isolation.',
        title,
        url: null,
      };
    }
    return { suppressed: false, reason: '', title, url: safeUrl };
  }, [detail?.webui]);

  const zoneOptions = useMemo(
    () => (loaded?.zones ?? []).map((z) => ({ value: z.id, label: z.name })),
    [loaded?.zones],
  );

  const savedSettings = loaded?.savedObject?.value.settings ?? detail?.saved?.settings;

  const busSections = [
    { key: 'pub', label: 'Publish', color: 'blue', specs: manifest?.bus?.publish ?? [], grants: pubGrants, setGrants: setPubGrants },
    { key: 'sub', label: 'Subscribe', color: 'grape', specs: manifest?.bus?.subscribe ?? [], grants: subGrants, setGrants: setSubGrants },
  ];

  return (
    <Stack>
      <Group justify="space-between" align="center" wrap="wrap">
        <Anchor component={Link} to="/system/addons" size="sm">
          ← Back to Add-ons
        </Anchor>
        <Button size="xs" variant="default" loading={resource.loading && detail !== undefined} onClick={() => void resource.reload()}>
          Refresh
        </Button>
      </Group>

      <Loaded resource={resource} what="add-on details">
        {() => detail && manifest && (
          <Stack gap="md">
            <div>
              <Group gap="xs" wrap="wrap" align="center">
                <AddonIcon item={detail} size="md" />
                <Title order={2}>{detail.name}</Title>
                <Text size="sm" c="dimmed" className="tabular">
                  {detail.pinUnavailable ? 'Installed version unavailable' : versionLabel(detail.name, detail.application, detail.version)}
                </Text>
                {detail.hasChangelog && (
                  <AddonReleaseNotes key={detail.slug} api={api} slug={detail.slug} name={detail.name} onSessionLost={onSessionLost} />
                )}
              </Group>
              {detail.description && <AddonMarkdown source={detail.description} />}
              {manifest.systemAccess && (
                <Alert color="blue" variant="light" mt="sm" role="note" icon={<ShieldMark />} title="Privileged mode">
                  <List size="sm" spacing={2}>
                    {/* Reasons are distinct as declared, not necessarily once translated: keyed by position. */}
                    {manifest.systemAccess.reasons.map((reason, i) => <List.Item key={i}>{reason}</List.Item>)}
                  </List>
                </Alert>
              )}
            </div>

            {detail.safeMode.active && (() => {
              const reasons = formatSafeModeReasons(detail.safeMode);
              return (
                <Alert color="orange" role="status" title="Safe mode active">
                  Add-on containers are held disabled{reasons ? ` (${reasons})` : ''}. Runtime controls are unavailable until safe mode clears.
                </Alert>
              );
            })()}

            <Card withBorder padding="md">
              <Stack gap="sm">
                <Group justify="space-between" align="center" wrap="wrap">
                  <Title order={3} size="h4">Runtime</Title>
                  <Group gap="xs" wrap="wrap">
                    <Badge color={healthBadgeColor[detail.runtime.health] ?? 'gray'} variant="light">
                      {healthLabel(detail.runtime.health)}
                    </Badge>
                    <Badge color="gray" variant="outline">
                      unit: {detail.runtime.activeState}{detail.runtime.subState ? ` (${detail.runtime.subState})` : ''}
                    </Badge>
                    {(detail.staged.staging || !detail.staged.present || !detail.installed) && !detail.pinUnavailable && (
                      <Badge color={detail.staged.staging ? 'blue' : detail.staged.present ? 'teal' : 'gray'} variant="dot">
                        {detail.staged.staging ? 'Downloading…' : detail.staged.present ? 'Ready to install' : 'Not downloaded'}
                      </Badge>
                    )}
                    {detail.runtime.updateAvailable && (
                      <Badge color="yellow" variant="filled">Update available</Badge>
                    )}
                  </Group>
                </Group>

                <Text size="xs" c="dimmed" className="addon-digest-line">
                  Catalog image: {detail.catalogImage}
                </Text>
                {detail.runtime.appliedImage && (
                  <Text size="xs" c="dimmed" className="addon-digest-line">
                    Applied image: {detail.runtime.appliedImage}
                  </Text>
                )}

                {detail.staged.error && (
                  <Alert color="red" role="alert" title="Download failed">{detail.staged.error}</Alert>
                )}

                {update && (
                  <Alert color="yellow" role="status" title={`Version ${update.version} available in the catalog`}>
                    <Stack gap="xs">
                      <Text size="sm">
                        {reviewing
                          ? update.staged.present
                            ? <>The settings below are version {update.version}'s. Installing the update saves them and opens Changes to apply it.</>
                            : canManage
                              ? <>The settings below are version {update.version}'s. Download the update, then install it.</>
                              : <>The settings below are version {update.version}'s. Someone who manages add-ons must download the update before you can install it.</>
                          : detail.pinUnavailable
                            ? <>The installed version of this add-on no longer loads. Review and save the update before applying changes to it.</>
                            : <>This add-on keeps running version {detail.version} until you review and save the update.</>}
                      </Text>
                      <Text size="xs" c="dimmed" className="addon-digest-line">
                        {versionLabel(detail.name, update.application, update.version)} · {update.image}
                        {update.staged.present ? ' · ready to install' : update.staged.staging ? ' · downloading…' : ''}
                      </Text>
                      {update.staged.error && <Text size="xs" c="red">{update.staged.error}</Text>}
                      <Group gap="xs" wrap="wrap">
                        {!reviewing && canReadConfig && canWriteConfig && (
                          <Button size="xs" color="yellow" variant="light" onClick={() => setReviewingUpdate(true)}>Review update</Button>
                        )}
                        {/* Someone who cannot review the update can still download it for someone who can. */}
                        {(reviewing || !(canReadConfig && canWriteConfig)) && canManage && !update.staged.present && (
                          <Button
                            size="xs"
                            loading={lifecycleBusy === 'stage-update' || update.staged.staging}
                            disabled={lifecycleBusy !== null || update.staged.staging}
                            onClick={() => void runLifecycle('stage-update', () => api.stageAddon(slug, update.manifestDigest), 'Download started.')}
                          >
                            Download update
                          </Button>
                        )}
                        {reviewing && update.staged.present && (
                          <Button size="xs" type="submit" form="addon-config" loading={saving}>Install update</Button>
                        )}
                        {reviewing && !detail.pinUnavailable && (
                          <Button size="xs" variant="default" onClick={() => setReviewingUpdate(false)}>Keep version {detail.version}</Button>
                        )}
                      </Group>
                    </Stack>
                  </Alert>
                )}

                {lifecycleError && <Alert color="red" role="alert" title="Lifecycle action failed">{lifecycleError}</Alert>}
                {lifecycleNotice && <Alert role="status">{lifecycleNotice}</Alert>}

                {canManage && (
                  <Group gap="xs" wrap="wrap">
                    {!detail.staged.present && !detail.pinUnavailable && (
                      <Button
                        size="xs"
                        loading={lifecycleBusy === 'stage' || detail.staged.staging}
                        disabled={lifecycleBusy !== null || detail.staged.staging}
                        onClick={() => void runLifecycle('stage', () => api.stageAddon(slug), 'Download started.')}
                      >
                        {detail.staged.staging ? 'Downloading…' : 'Download'}
                      </Button>
                    )}
                    {!detail.installed && !detail.runtime.applied && detail.staged.present && !detail.staged.staging && (
                      <Button
                        size="xs"
                        variant="default"
                        loading={lifecycleBusy === 'unstage'}
                        disabled={lifecycleBusy !== null}
                        onClick={() => void runLifecycle('unstage', () => api.unstageAddon(slug), 'Download removed.')}
                      >
                        Remove download
                      </Button>
                    )}
                    {lifecycleActions.map(({ action, label, mark: Mark, states }) => (
                      <ActionIcon
                        key={action}
                        size="lg"
                        variant="default"
                        aria-label={label}
                        title={label}
                        loading={lifecycleBusy === action}
                        disabled={!detail.runtime.applied || detail.safeMode.active || lifecycleBusy !== null || !states.includes(detail.runtime.activeState)}
                        onClick={() => void runLifecycle(action, () => api.controlAddon(slug, action), `Add-on ${action} completed.`)}
                      >
                        <Mark />
                      </ActionIcon>
                    ))}
                  </Group>
                )}
              </Stack>
            </Card>

            {webuiState && (
              <Card withBorder padding="md">
                <Stack gap="xs">
                  <Title order={3} size="h4">{webuiState.title}</Title>
                  {webuiState.suppressed ? (
                    <Alert color="orange" role="alert" title="Separate origin required">
                      {webuiState.reason}
                    </Alert>
                  ) : webuiState.url ? (
                    <Stack gap={4}>
                      <Group gap="xs" wrap="wrap">
                        <Anchor href={webuiState.url} target="_blank" rel="noopener noreferrer">
                          Open {webuiState.title} ({webuiState.url})
                        </Anchor>
                      </Group>
                      <Text size="xs" c="dimmed">
                        Opens in a new tab on a separate origin with this add-on&apos;s own authentication.
                      </Text>
                    </Stack>
                  ) : (
                    <Text size="sm" c="dimmed">
                      Configure this add-on&apos;s web interface hostname and save to enable the external link.
                    </Text>
                  )}
                </Stack>
              </Card>
            )}

            {canReadConfig && (
              <Card withBorder padding="md">
                <form id="addon-config" onSubmit={handleSave}>
                  <Stack gap="md">
                    <Group justify="space-between" align="center" wrap="wrap">
                      <Title order={3} size="h4">Configuration</Title>
                      {detail.installed && canWriteConfig && (
                        <Button size="xs" variant="subtle" color="red" type="button" onClick={() => setUninstallOpen(true)}>
                          Uninstall
                        </Button>
                      )}
                    </Group>

                    {!detail.staged.present && !detail.staged.staging && !detail.installed && (
                      <Alert color="blue" role="status" title="Not downloaded yet">
                        Download the add-on before applying, so the download does not count against the apply's rollback window.
                      </Alert>
                    )}

                    {saveError && <Alert color="red" role="alert" title="Save failed">{saveError}</Alert>}
                    {updateChanged && <Alert color="orange" role="alert">The update changed while you confirmed it. Review it again.</Alert>}
                    {saveNotice && (
                      <Alert role="status">
                        {saveNotice} <Anchor component={Link} to="/changes">Review and apply</Anchor>
                      </Alert>
                    )}

                    <Switch
                      label="Enable add-on"
                      description="Enabled add-ons are realized as systemd containers when you apply changes."
                      checked={enabled}
                      disabled={!canWriteConfig || saving}
                      onChange={(event) => setEnabled(event.currentTarget.checked)}
                    />

                    {!reviewing && (detail.deprecations?.length ?? 0) > 0 && (
                      <Alert color="yellow" role="status" title="Deprecated settings in use">
                        <Stack gap={4}>
                          {(detail.deprecations ?? []).map((item) => (
                            <div key={item.path}>
                              <Text size="sm" fw={600}>{deprecationLabel(manifest.properties ?? [], savedSettings, item.path)}</Text>
                              {item.note && <AddonMarkdown source={item.note} />}
                              {item.replacement && <AddonMarkdown source={`Use instead: ${item.replacement}`} />}
                            </div>
                          ))}
                        </Stack>
                      </Alert>
                    )}

                    {(manifest.properties?.length ?? 0) > 0 && (
                      <>
                        <Divider label="Settings" labelPosition="left" />
                        <AddonPropertyForm
                          properties={manifest.properties ?? []}
                          pages={manifest.pages}
                          draft={propDraft}
                          zones={loaded?.zones ?? []}
                          certificates={loaded?.certificates ?? []}
                          readOnly={!canWriteConfig || saving}
                          errors={propErrors}
                          onChange={setPropDraft}
                          onErrors={setPropErrors}
                        />
                      </>
                    )}

                    {(manifest.interfaces?.length ?? 0) > 0 && (
                      <>
                        <Divider label="Interfaces" labelPosition="left" />
                        <Stack gap="sm">
                          {(manifest.interfaces ?? []).map((spec) => (
                            <Select
                              key={spec.name}
                              label={`${spec.title || spec.name} (${spec.name})`}
                              description={spec.zoneRequired ? 'A firewall zone is required before enabling this add-on.' : 'Optional firewall zone assignment.'}
                              required={Boolean(spec.zoneRequired && enabled)}
                              disabled={!canWriteConfig || saving}
                              data={zoneOptions}
                              value={ifaceZones[spec.name] || null}
                              clearable={!spec.zoneRequired}
                              allowDeselect={!spec.zoneRequired}
                              placeholder={zoneOptions.length > 0 ? 'Select a zone' : 'No zones configured'}
                              onChange={(val) => setIfaceZones((prev) => ({ ...prev, [spec.name]: val ?? '' }))}
                            />
                          ))}
                        </Stack>
                      </>
                    )}

                    {manifest.ports && (
                      <>
                        <Divider label="Ports" labelPosition="left" />
                        <AddonPortsEditor
                          spec={manifest.ports}
                          drafts={portDrafts}
                          choices={loaded?.listen ?? []}
                          errors={propErrors}
                          readOnly={!canWriteConfig || saving}
                          onChange={(next) => {
                            // Rows after a removed one move up, and their refusals with them.
                            const removed = portDrafts.findIndex((d) => !next.some((n) => n.key === d.key));
                            if (removed >= 0) setPropErrors((errors) => withoutRow(errors, removed));
                            setPortDrafts(next);
                          }}
                        />
                      </>
                    )}

                    {busSections.some((s) => s.specs.length > 0) && (
                      <>
                        <Divider label="Event bus permissions" labelPosition="left" />
                        <Text size="xs" c="dimmed">
                          Unreviewed topics are denied by default. Grant or deny each requested topic explicitly.
                        </Text>
                        <Stack gap="sm">
                          {busSections.flatMap((section) =>
                            section.specs.map((spec) => {
                              const decision = section.grants[spec.topic] ?? 'unreviewed';
                              return (
                                <Card key={`${section.key}:${spec.topic}`} withBorder padding="sm">
                                  <Stack gap={6}>
                                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                                      <Group gap="xs" wrap="wrap">
                                        <Badge size="xs" color={section.color} variant="light">{section.label}</Badge>
                                        <Text size="sm" fw={600}>{spec.title || spec.topic}</Text>
                                        <Text size="xs" c="dimmed" className="tabular">{spec.topic}</Text>
                                      </Group>
                                      {decision === 'unreviewed' && (
                                        <Badge size="xs" color="orange" variant="light">Needs review</Badge>
                                      )}
                                    </Group>
                                    {spec.description && <AddonMarkdown source={spec.description} />}
                                    <Select
                                      aria-label={`${section.label} permission for ${spec.topic}`}
                                      disabled={!canWriteConfig || saving}
                                      data={busGrantOptions}
                                      value={decision}
                                      allowDeselect={false}
                                      onChange={(val) => section.setGrants((prev) => ({ ...prev, [spec.topic]: val ?? 'unreviewed' }))}
                                    />
                                  </Stack>
                                </Card>
                              );
                            }),
                          )}
                        </Stack>
                      </>
                    )}

                    {canWriteConfig && (
                      <Group justify="flex-end" gap="xs">
                        <Button type="submit" loading={saving} disabled={reviewing && !update?.staged.present} title={reviewing && !update?.staged.present ? (canManage ? 'Download the update first' : 'Someone who manages add-ons must download the update first') : undefined}>
                          {reviewing ? 'Install update' : detail.installed ? 'Save settings' : 'Install'}
                        </Button>
                      </Group>
                    )}
                  </Stack>
                </form>
              </Card>
            )}

            {(manifest.logs?.length ?? 0) > 0 && (
              <Card withBorder padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
                    <Title order={3} size="h4">Logs</Title>
                    <Group gap="xs" wrap="wrap">
                      <Select
                        aria-label="Log stream"
                        size="xs"
                        data={(manifest.logs ?? []).map((l) => ({ value: l.name, label: l.title || l.name }))}
                        value={activeLog || null}
                        allowDeselect={false}
                        onChange={(val) => { if (val) setSelectedLog(val); }}
                      />
                      <Select
                        aria-label="Log lines"
                        size="xs"
                        data={logLineOptions}
                        value={logLinesCount}
                        allowDeselect={false}
                        onChange={(val) => { if (val) setLogLinesCount(val); }}
                      />
                      <Button size="xs" variant="default" loading={logsResource.loading} onClick={() => void logsResource.reload()}>
                        Refresh logs
                      </Button>
                    </Group>
                  </Group>

                  {logsResource.error && <Alert color="red" role="alert" title="Could not load logs">{logsResource.error}</Alert>}
                  {currentLogs?.truncated && (
                    <Text size="xs" c="dimmed">Showing the most recent bounded log output.</Text>
                  )}
                  <pre className="addon-log-view">
                    {currentLogs && currentLogs.lines.length > 0
                      ? currentLogs.lines.join('\n')
                      : logsResource.loading
                        ? 'Loading logs…'
                        : 'No log entries.'}
                  </pre>
                </Stack>
              </Card>
            )}
          </Stack>
        )}
      </Loaded>

      <ConfirmSystemAccessModal
        opened={confirmSystemAccess !== null}
        name={detail?.name ?? ''}
        update={reviewing}
        onClose={() => setConfirmSystemAccess(null)}
        onConfirm={() => void save(confirmSystemAccess ?? undefined)}
      />

      <UninstallAddonModal
        opened={uninstallOpen}
        name={detail?.name ?? ''}
        loading={uninstalling}
        onClose={() => setUninstallOpen(false)}
        onConfirm={(settings) => void confirmUninstall(settings)}
      />
    </Stack>
  );
}
