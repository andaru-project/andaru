import {
  AccordionChevron,
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Collapse,
  Divider,
  Group,
  Loader,
  Select,
  Stack,
  Switch,
  Text,
  Title,
  UnstyledButton,
} from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { AddonMarkdown } from '../addonMarkdown';
import {
  buildSettingsPayload,
  deprecationLabel,
  editedErrors,
  healthBadgeColor,
  healthLabel,
  initialPropertyDraft,
  installAddon,
  manifestGrants,
  versionLabel,
  normalizeHostname,
  safeExternalHttpUrl,
  settingsErrorPointer,
  type AddonPropertyDraft,
} from '../addons';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { engineText, t } from '../i18n';
import { formatSafeModeReasons } from './SystemWidget';
import { AddonPropertyForm } from './AddonPropertyForm';
import { buildPortsPayload, initialPortDrafts, listenChoices, portErrorPointer, withoutRow, type PortChoiceGroup, type PortDraft } from '../addonPorts';
import { AddonPortsEditor } from './AddonPorts';
import { AddonIcon } from './AddonIcon';
import { AddonReleaseNotes } from './AddonReleaseNotes';
import { PlayMark, RestartMark, StopMark } from './Marks';
import { InstallAddonModal } from './InstallAddonModal';
import { UninstallAddonModal } from './UninstallAddonModal';
import { ConfirmGrantsModal, JournalAccessNote, PfbAccessNote, SystemAccessNote } from './SystemAccess';
import type {
  AddonBusGrantDecision,
  AddonProperty,
  AddonDetailResponse,
  AddonSavedBusGrants,
  AddonSavedEntry,
  AddonSavedInterface,
  AddonSettingsChoice,
  AddonStagedView,
  PKICA,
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
  // The CAs a trust reference may name, besides the certificates.
  cas: PKICA[];
  // What its ports may listen on, when its manifest has ports.
  listen: PortChoiceGroup[];
}

const busGrantOptions = [
  { value: 'unreviewed', label: t('addons.detail.bus.unreviewed') },
  { value: 'granted', label: t('addons.detail.bus.granted') },
  { value: 'denied', label: t('addons.detail.bus.denied') },
];

// usesType says whether a property of the type is among the properties, or among an object-list's row fields.
function usesType(properties: AddonProperty[] | undefined, type: AddonProperty['type'], format?: string): boolean {
  return (properties ?? []).some((prop) => (prop.type === type && (format === undefined || prop.format === format)) || usesType(prop.items, type, format));
}

const logLineOptions = [50, 200, 500, 1000].map((count) => ({ value: String(count), label: t('addons.detail.logs.lines', { count }) }));

// Each action is offered only in the unit states where it does something: start a unit that is not running, stop
// or restart one that is (or is trying to be). A unit whose state could not be read offers all three.
const lifecycleActions: Array<{ action: 'start' | 'stop' | 'restart'; label: string; done: string; mark: typeof PlayMark; states: string[] }> = [
  { action: 'start', label: t('addons.detail.start'), done: t('addons.detail.start.done'), mark: PlayMark, states: ['inactive', 'failed', 'unknown'] },
  { action: 'stop', label: t('addons.detail.stop'), done: t('addons.detail.stop.done'), mark: StopMark, states: ['active', 'activating', 'reloading', 'unknown'] },
  { action: 'restart', label: t('addons.detail.restart'), done: t('addons.detail.restart.done'), mark: RestartMark, states: ['active', 'activating', 'reloading', 'unknown'] },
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
      return { detail, zones: [], certificates: [], cas: [], listen: [] };
    }
    const needsCerts = usesType(detail.manifest.properties, 'certificate-reference')
      || usesType(detail.update?.manifest?.properties, 'certificate-reference');
    const needsCAs = usesType(detail.manifest.properties, 'certificate-reference', 'trust')
      || usesType(detail.update?.manifest?.properties, 'certificate-reference', 'trust');
    const needsPorts = Boolean(detail.manifest.ports || detail.update?.manifest?.ports);
    const [zonesList, savedObject, certsList, casList, segments, wireguards, virtuals] = await Promise.all([
      api.zones(),
      detail.installed || detail.settingsKept ? api.addonConfig(detail.id) : Promise.resolve(undefined),
      needsCerts ? api.pkiCertificates() : Promise.resolve(undefined),
      needsCAs ? api.pkiCAs() : Promise.resolve(undefined),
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
      cas: casList?.items.map((item) => item.value) ?? [],
      listen: listenChoices(
        segments?.items.map((item) => item.value) ?? [],
        wireguards?.items.map((item) => item.value) ?? [],
        virtuals?.items.map((item) => item.value) ?? [],
      ),
    };
  }, [api, slug, canReadConfig]);

  const resource = useResource(load, onSessionLost);
  const loaded = resource.data;
  // The pickers link to the certificates page in a new tab: back here, what was added there is offered, and the
  // unsaved settings stay. A refresh that answers after the page reloaded is dropped.
  const [pki, setPki] = useState<{ of: LoadedAddonDetail; certificates: PKICertificate[]; cas: PKICA[] } | null>(null);
  useEffect(() => {
    const props = [loaded?.detail.manifest.properties, loaded?.detail.update?.manifest?.properties];
    if (!loaded || !canReadConfig || !props.some((p) => usesType(p, 'certificate-reference'))) return;
    const needsCAs = props.some((p) => usesType(p, 'certificate-reference', 'trust'));
    let latest = 0;
    const refresh = () => {
      const asked = ++latest;
      void Promise.all([api.pkiCertificates(), needsCAs ? api.pkiCAs() : undefined]).then(
        ([certs, cas]) => {
          if (asked === latest) setPki({ of: loaded, certificates: certs.items.map((i) => i.value), cas: cas?.items.map((i) => i.value) ?? [] });
        },
        (error: unknown) => {
          // Otherwise a failed refresh keeps the lists the page read.
          if (error instanceof ApiError && error.status === 401) onSessionLost();
        },
      );
    };
    window.addEventListener('focus', refresh);
    return () => window.removeEventListener('focus', refresh);
  }, [api, loaded, canReadConfig, onSessionLost]);
  const choices = pki?.of === loaded ? pki : loaded;
  const detail = loaded?.detail;
  // While an update is reviewed, the form is the newer catalog entry's; saving it moves the add-on there.
  const location = useLocation();
  // Review update on the add-ons list lands here reviewing it.
  const reviewRequested = Boolean((location.state as { reviewUpdate?: boolean } | null)?.reviewUpdate);
  const [reviewingUpdate, setReviewingUpdate] = useState(reviewRequested);
  const navigate = useNavigate();
  const update = detail?.update;
  const reviewing = reviewingUpdate && canReadConfig && canWriteConfig && Boolean(detail?.installed && update?.manifest);
  // An update gone by the time the page reads the add-on ends the review: a later one is not reviewed unasked.
  if (reviewingUpdate && loaded?.detail.slug === slug && !loaded.detail.update?.manifest) setReviewingUpdate(false);
  // What the add-ons list asked for is taken once: a reload, or Back, opens the page as it is.
  useEffect(() => {
    if (location.state) void navigate(`${location.pathname}${location.search}${location.hash}`, { replace: true, state: null });
  }, [location, navigate]);
  const stagedError = detail?.staged.error ? engineText(detail.staged.error) : '';
  const updateStagedError = update?.staged.error ? engineText(update.staged.error) : '';
  const manifest = reviewing ? update?.manifest : detail?.manifest;
  // What a reviewed update newly asks for, which saving it asks the administrator to confirm. A pin that does not load
  // says nothing of what the add-on had: its manifest here is the catalog's, so every grant is new.
  const had = detail?.pinUnavailable ? undefined : detail?.manifest;
  const newSystemAccess = reviewing && manifest?.systemAccess && !had?.systemAccess ? manifest.systemAccess.reasons ?? [] : undefined;
  const newJournalAccess = reviewing && manifest?.journalAccess && !had?.journalAccess ? manifest.journalAccess.reasons ?? [] : undefined;
  const newPfbAccess = reviewing && manifest?.pfblockerngAccess && !had?.pfblockerngAccess ? manifest.pfblockerngAccess.reasons ?? [] : undefined;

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
  // Each failed save counts once: the page then shows where it failed, the first field refused when fields were
  // refused, or else the error.
  const [failedSave, setFailedSave] = useState({ n: 0, fields: false });
  const failSave = (message: string, fields = false) => {
    setSaveError(message);
    setFailedSave((prev) => ({ n: prev.n + 1, fields }));
  };
  // A notice links to Review and apply when the change waits to be applied there.
  // An install from the add-ons list that left out kept settings says so here, where they are configured again.
  const [saveNotice, setSaveNotice] = useState<{ text: string; changes: boolean } | null>(() => ((location.state as { keptLeftOut?: boolean } | null)?.keptLeftOut ? { text: t('addons.install.keptLeftOut'), changes: false } : null));
  const [propErrors, setPropErrors] = useState<Map<string, string>>(() => new Map());

  const [lifecycleBusy, setLifecycleBusy] = useState<string | null>(null);
  const [lifecycleError, setLifecycleError] = useState('');
  const [lifecycleNotice, setLifecycleNotice] = useState('');

  const [uninstallOpen, setUninstallOpen] = useState(false);
  const [installOpen, setInstallOpen] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [technicalOpen, setTechnicalOpen] = useState(false);
  // An update to a version that newly needs them asks the administrator to confirm system access or journal access.
  // The update digest the confirmation is for, or null while no confirmation is open.
  const [confirmGrants, setConfirmGrants] = useState<string | null>(null);
  // Install update on an update not downloaded yet downloads it, then installs it: the update being downloaded, and
  // the error of an earlier download (as JSON: a poll reads it anew), which the page shows until the new download has
  // started.
  const [installAfterDownload, setInstallAfterDownload] = useState<{ digest: string; earlierError?: string } | null>(null);
  // Another update, leaving the review, or a failed download stops it.
  if (installAfterDownload && !(reviewing && update?.manifestDigest === installAfterDownload.digest
    && (!update.staged.error || JSON.stringify(update.staged.error) === installAfterDownload.earlierError))) {
    setInstallAfterDownload(null);
  }
  const updateDownloaded = Boolean(installAfterDownload && update?.staged.present);
  const [updateChanged, setUpdateChanged] = useState(false);
  // A poll may bring a newer update, or none, while the dialog is open: the confirmation was not for that one.
  if (confirmGrants !== null && !(reviewing && update?.manifestDigest === confirmGrants)) {
    setConfirmGrants(null);
    setUpdateChanged(true);
  }
  const [uninstalling, setUninstalling] = useState(false);

  const [selectedLog, setSelectedLog] = useState('');
  const [logLinesCount, setLogLinesCount] = useState('200');
  const [seenSlug, setSeenSlug] = useState(slug);
  if (seenSlug !== slug) {
    setSeenSlug(slug);
    setReviewingUpdate(reviewRequested);
    setSelectedLog('');
    setSaveNotice(null);
    setSaveError('');
    setLifecycleError('');
    setLifecycleNotice('');
    setPropErrors(new Map());
  }

  // draftVersion is the saved version the form was filled from: a save that a newer one, read in the same load as a
  // finished download, has not refilled yet is refused as a conflict rather than overwriting it.
  const [draftVersion, setDraftVersion] = useState<string>();
  const initializedKey = useRef('');
  // Reset fills the form again from what is saved.
  const [resets, setResets] = useState(0);
  useEffect(() => {
    if (!loaded || !manifest) return;
    const saved = loaded.savedObject?.value ?? loaded.detail.saved;
    const key = `${manifest.id}:${loaded.savedObject?.version ?? 'new'}:${loaded.detail.installed ? '1' : '0'}:${reviewing ? `update:${loaded.detail.update?.manifestDigest}` : 'pinned'}`;
    if (initializedKey.current === key) return;
    initializedKey.current = key;

    setEnabled(Boolean(saved?.enabled));
    setPropDraft(initialPropertyDraft(manifest.properties, saved?.settings));
    setDraftVersion(loaded.savedObject?.version);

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
  }, [loaded, manifest, reviewing, resets]);

  const formRef = useRef<HTMLFormElement>(null);
  const saveErrorRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (failedSave.n === 0) return;
    // The settings form puts the focus on its first refused field itself, opening its tab or Advanced part first.
    const form = formRef.current;
    const focused = document.activeElement;
    const refused = '[aria-invalid="true"]:not(:disabled), [data-error-row] [data-error-edit]';
    if (failedSave.fields && form && focused instanceof HTMLElement && form.contains(focused) && focused.matches(refused)) {
      focused.scrollIntoView?.({ block: 'center' });
      return;
    }
    const invalid = failedSave.fields ? form?.querySelector<HTMLElement>(refused) : null;
    if (invalid) {
      invalid.focus();
      invalid.scrollIntoView?.({ block: 'center' });
      return;
    }
    saveErrorRef.current?.scrollIntoView?.({ block: 'nearest' });
  }, [failedSave]);
  const downloadAttempt = useRef(0);
  useEffect(() => {
    // Submitting clears it, as a click on Install update would. A submit the form's own checks stop leaves Install
    // update back for the user to press once the fields are right.
    if (updateDownloaded) formRef.current?.requestSubmit();
  }, [updateDownloaded]);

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
    if (reviewing && update && !update.staged.present) {
      if (canManage && !installAfterDownload) void downloadUpdate(update.manifestDigest, update.staged);
      return;
    }
    setInstallAfterDownload(null);
    // Turned on, it would be applied: it cannot be without its download.
    if (!reviewing && enabled && !(loaded?.savedObject?.value ?? detail.saved)?.enabled && !detail.staged.present && !detail.pinUnavailable) {
      failSave(detail.staged.staging
        ? t('addons.detail.enable.downloading', { name: detail.name })
        : canManage
          ? t('addons.detail.enable.notDownloaded', { name: detail.name })
          : t('addons.detail.enable.needsManager', { name: detail.name }));
      return;
    }
    if (reviewing && (newSystemAccess !== undefined || newJournalAccess !== undefined || newPfbAccess !== undefined)) {
      setConfirmGrants(update?.manifestDigest ?? '');
      return;
    }
    void save();
  }

  async function downloadUpdate(digest: string, staged: AddonStagedView) {
    // A later Install update, even of the same update after leaving the review, is not this one's to change.
    const attempt = ++downloadAttempt.current;
    setSaveError('');
    setInstallAfterDownload({ digest, earlierError: staged.error && JSON.stringify(staged.error) });
    try {
      if (!staged.staging) await api.stageAddon(slug, digest);
      await resource.reload();
      // The page now reads this download's state: an error from now on is its own, even one that reads as the earlier
      // one did. An install it already ended stays ended.
      if (attempt === downloadAttempt.current) setInstallAfterDownload((current) => (current?.digest === digest ? { digest } : current));
    } catch (err) {
      if (attempt !== downloadAttempt.current) return;
      setInstallAfterDownload(null);
      reportError(err, onSessionLost, failSave);
    }
  }

  async function confirmInstall() {
    if (!detail) return;
    setInstalling(true);
    setSaveError('');
    setSaveNotice(null);
    try {
      const keptLeftOut = await installAddon(api, detail, canManage);
      setInstallOpen(false);
      initializedKey.current = '';
      onSaved();
      await resource.reload();
      if (keptLeftOut) setSaveNotice({ text: t('addons.install.keptLeftOut'), changes: false });
    } catch (err) {
      setInstallOpen(false);
      reportError(err, onSessionLost, failSave);
      // The download may have started before the failure.
      void resource.reload();
    } finally {
      setInstalling(false);
    }
  }

  async function save(confirmed?: string) {
    setConfirmGrants(null);
    if (!detail || !manifest || !canWriteConfig) return;
    // A poll may have brought a newer update while the dialog was open: only the one confirmed is saved.
    if (confirmed !== undefined && !(reviewing && update?.manifestDigest === confirmed)) {
      failSave(t('addons.detail.updateChanged'));
      return;
    }
    setSaveError('');
    setSaveNotice(null);

    const { settings, clientErrors } = buildSettingsPayload(manifest.properties, propDraft, enabled);
    const { ports, rows, errors: portErrors } = buildPortsPayload(manifest.ports ? portDrafts : []);
    portErrors.forEach((message, key) => clientErrors.set(key, message));
    // The form does not let the browser check it: a required field on a tab not shown would stop the save unseen.
    for (const spec of manifest.interfaces ?? []) {
      if (enabled && spec.zoneRequired && !(ifaceZones[spec.name] ?? '').trim()) clientErrors.set(`interfaces/${spec.name}`, t('addons.detail.interfaces.zoneMissing'));
    }
    if (clientErrors.size > 0) {
      setPropErrors(clientErrors);
      failSave(t('addons.detail.fieldsNeedAttention'), true);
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
        // The grants that the dialog showed are confirmed, and no other: the server refuses one that it finds new too.
        const grants = confirmed === undefined ? [] : manifestGrants(manifest).filter((grant) => !had?.[grant]);
        await api.replaceAddonConfig(manifest.id, entry, draftVersion ?? loaded.savedObject.version, reviewing ? update?.manifestDigest : undefined, grants);
        // A kept entry saved again is installed again, starting from its kept settings.
      } else {
        await api.createAddonConfig(entry);
      }
      initializedKey.current = '';
      onSaved();
      // Installing an update is saving it and applying it: Changes is where the apply happens.
      if (reviewing) {
        setReviewingUpdate(false);
        void navigate('/changes');
        return;
      }
      setSaveNotice({ text: t('addons.detail.saved'), changes: true });
      await resource.reload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onSessionLost();
        return;
      }
      // A setting's errors go by its pointer, a port's as ports/<row>/<field>.
      const mapped = fieldErrors(err, (path) => settingsErrorPointer(path) || portErrorPointer(path, rows));
      setPropErrors(mapped);
      const conflict = err instanceof ApiError && err.status === 412;
      // Refused fields are said in the same words as the page's own checks: the error sits beside Save, not above them.
      const fields = !conflict && mapped.size > 0 && !mapped.has('');
      failSave(conflict ? t('addons.detail.conflict') : fields ? t('addons.detail.fieldsNeedAttention') : saveFailure(err, mapped, t('addons.detail.noun'), 'page'), fields);
    } finally {
      setSaving(false);
    }
  }

  async function confirmUninstall(settings: AddonSettingsChoice) {
    if (!loaded?.savedObject || !manifest) return;
    setUninstalling(true);
    setSaveError('');
    setSaveNotice(null);
    try {
      await api.deleteAddonConfig(manifest.id, loaded.savedObject.version, settings);
      setUninstallOpen(false);
      initializedKey.current = '';
      setSaveNotice({ text: settings === 'keep' ? t('addons.detail.uninstalled.kept') : t('addons.detail.uninstalled.deleted'), changes: true });
      onSaved();
      await resource.reload();
    } catch (err) {
      setUninstallOpen(false);
      reportError(err, onSessionLost, failSave);
    } finally {
      setUninstalling(false);
    }
  }

  const webuiState = useMemo(() => {
    const webui = detail?.webui;
    if (!webui) return null;
    const title = webui.title || t('addons.detail.webui');
    if (webui.originConflict) {
      return {
        suppressed: true,
        reason: webui.conflict ? engineText(webui.conflict) : t('addons.detail.webui.originConflict'),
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
        reason: t('addons.detail.webui.sameHost'),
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
    { key: 'pub', label: t('addons.detail.bus.publish'), permission: (topic: string) => t('addons.detail.bus.publish.permission', { topic }), color: 'blue', specs: manifest?.bus?.publish ?? [], grants: pubGrants, setGrants: setPubGrants },
    { key: 'sub', label: t('addons.detail.bus.subscribe'), permission: (topic: string) => t('addons.detail.bus.subscribe.permission', { topic }), color: 'grape', specs: manifest?.bus?.subscribe ?? [], grants: subGrants, setGrants: setSubGrants },
  ];

  const noticeAlert = saveNotice && (
    <Alert role="status">
      {saveNotice.text}{saveNotice.changes && <> <Anchor component={Link} to="/changes">{t('nav.changes')}</Anchor></>}
    </Alert>
  );

  // installUpdateButton installs the reviewed update, downloading it first when it is not yet.
  function installUpdateButton(size?: 'xs') {
    if (installAfterDownload && !updateDownloaded) {
      return (
        <Button size={size} disabled leftSection={<Loader size="xs" />}>{t('addons.detail.downloadingUpdate')}</Button>
      );
    }
    const blocked = !update?.staged.present && !canManage;
    return (
      <Button size={size} type="submit" form="addon-config" loading={saving} disabled={blocked} title={blocked ? t('addons.detail.downloadFirst.needsManager') : undefined}>
        {t('addons.detail.installUpdate')}
      </Button>
    );
  }

  return (
    <Stack>
      <Group justify="space-between" align="center" wrap="wrap">
        <Anchor component={Link} to="/system/addons" size="sm">
          {t('addons.detail.back')}
        </Anchor>
        <Button size="xs" variant="default" loading={resource.loading && detail !== undefined} onClick={() => void resource.reload()}>
          {t('addons.refresh')}
        </Button>
      </Group>

      {resource.error && resource.data === undefined && <Title order={2}>{t('frame.title.addon')}</Title>}
      <Loaded resource={resource} what={t('addons.detail.what')}>
        {() => detail && manifest && (
          <Stack gap="md">
            <div>
              <Group gap="xs" wrap="wrap" align="center">
                <AddonIcon item={detail} size="md" />
                <Title order={2}>{detail.name}</Title>
                <Text size="sm" c="dimmed" className="tabular">
                  {detail.grantsUnconfirmed?.length ? t('addons.accessNotConfirmed') : detail.pinUnavailable ? t('addons.versionUnavailable') : versionLabel(detail.name, detail.application, detail.version)}
                </Text>
                {detail.hasChangelog && (
                  <AddonReleaseNotes key={detail.slug} api={api} slug={detail.slug} name={detail.name} onSessionLost={onSessionLost} />
                )}
              </Group>
              {detail.description && <AddonMarkdown source={detail.description} />}
              {manifest.systemAccess && <Box mt="sm"><SystemAccessNote reasons={manifest.systemAccess.reasons} /></Box>}
              {manifest.journalAccess && <Box mt="sm"><JournalAccessNote reasons={manifest.journalAccess.reasons} /></Box>}
              {manifest.pfblockerngAccess && <Box mt="sm"><PfbAccessNote reasons={manifest.pfblockerngAccess.reasons} /></Box>}
            </div>

            {detail.safeMode.active && (() => {
              const reasons = formatSafeModeReasons(detail.safeMode);
              return (
                <Alert color="orange" role="status" title={t('addons.safeMode.title')}>
                  {reasons ? t('addons.safeMode.detail.reasons', { reasons }) : t('addons.safeMode.detail')}
                </Alert>
              );
            })()}

            <Card withBorder padding="md">
              <Stack gap="sm">
                <Group justify="space-between" align="center" wrap="wrap">
                  <Title order={3} size="h4">{t('addons.detail.runtime')}</Title>
                  <Group gap="xs" wrap="wrap">
                    <Badge color={healthBadgeColor[detail.runtime.health] ?? 'gray'} variant="light">
                      {healthLabel(detail.runtime.health)}
                    </Badge>
                    {(detail.staged.staging || !detail.staged.present || !detail.installed) && !detail.pinUnavailable && (
                      <Badge color={detail.staged.staging ? 'blue' : detail.staged.present ? 'teal' : 'gray'} variant="dot">
                        {detail.staged.staging ? t('addons.downloading') : detail.staged.present ? t('addons.downloaded') : t('addons.detail.notDownloaded')}
                      </Badge>
                    )}
                    {detail.runtime.updateAvailable && (
                      <Badge color="yellow" variant="filled">{t('addons.updateAvailable')}</Badge>
                    )}
                  </Group>
                </Group>

                {detail.installed && !detail.pinUnavailable && (
                  <Text size="sm" className="tabular">
                    {t('addons.detail.installedVersion', { version: versionLabel(detail.name, detail.application, detail.version) })}
                  </Text>
                )}

                {stagedError && (
                  <Alert color="red" role="alert" title={t('addons.detail.downloadFailed')}>{stagedError}</Alert>
                )}

                {update && (
                  <Alert color="yellow" role="status" title={t('addons.detail.update.title', { version: versionLabel(detail.name, update.application, update.version) })}>
                    <Stack gap="xs">
                      <Text size="sm">
                        {reviewing
                          ? update.staged.present
                            ? t('addons.detail.update.ready', { version: versionLabel(detail.name, update.application, update.version) })
                            : canManage
                              ? t('addons.detail.update.download', { version: versionLabel(detail.name, update.application, update.version) })
                              : t('addons.detail.update.needsManager', { version: versionLabel(detail.name, update.application, update.version) })
                          : detail.grantsUnconfirmed?.length
                            ? t('addons.detail.update.grantsUnconfirmed')
                            : detail.pinUnavailable
                              ? t('addons.detail.update.pinUnavailable')
                              : t('addons.detail.update.pending', { version: versionLabel(detail.name, detail.application, detail.version) })}
                      </Text>
                      <Text size="sm" className="tabular">
                        {(() => {
                          const args = { version: versionLabel(detail.name, update.application, update.version) };
                          if (update.staged.present) return t('addons.detail.update.line.downloaded', args);
                          return update.staged.staging ? t('addons.detail.update.line.downloading', args) : t('addons.detail.update.line', args);
                        })()}
                      </Text>
                      {updateStagedError && <Text size="xs" className="error-text" role="alert">{updateStagedError}</Text>}
                      <Group gap="xs" wrap="wrap">
                        {!reviewing && canReadConfig && canWriteConfig && update.manifest && (
                          <Button size="xs" color="yellow" variant="light" onClick={() => setReviewingUpdate(true)}>{t('addons.reviewUpdate')}</Button>
                        )}
                        {/* Someone who cannot review the update can still download it for someone who can. */}
                        {!(canReadConfig && canWriteConfig) && canManage && !update.staged.present && (
                          <Button
                            size="xs"
                            loading={lifecycleBusy === 'stage-update' || update.staged.staging}
                            disabled={lifecycleBusy !== null || update.staged.staging}
                            onClick={() => void runLifecycle('stage-update', () => api.stageAddon(slug, update.manifestDigest), '')}
                          >
                            {t('addons.detail.downloadUpdate')}
                          </Button>
                        )}
                        {reviewing && installUpdateButton('xs')}
                        {reviewing && !detail.pinUnavailable && (
                          <Button size="xs" variant="default" onClick={() => setReviewingUpdate(false)}>{t('addons.detail.keepVersion', { version: versionLabel(detail.name, detail.application, detail.version) })}</Button>
                        )}
                      </Group>
                    </Stack>
                  </Alert>
                )}

                {lifecycleError && <Alert color="red" role="alert" title={t('addons.detail.lifecycleFailed')}>{lifecycleError}</Alert>}
                {lifecycleNotice && <Alert role="status">{lifecycleNotice}</Alert>}

                {canManage && (
                  <Group gap="xs" wrap="wrap">
                    {/* Installing downloads it: the button is for someone who cannot install it, or a download to retry. */}
                    {!detail.staged.present && !detail.pinUnavailable && (detail.installed || !(canReadConfig && canWriteConfig)) && (
                      <Button
                        size="xs"
                        loading={lifecycleBusy === 'stage' || detail.staged.staging}
                        disabled={lifecycleBusy !== null || detail.staged.staging}
                        onClick={() => void runLifecycle('stage', () => api.stageAddon(slug), '')}
                      >
                        {detail.staged.staging ? t('addons.downloading') : stagedError ? t('addons.detail.retryDownload') : t('addons.download')}
                      </Button>
                    )}
                    {!detail.installed && !detail.runtime.applied && detail.staged.present && !detail.staged.staging && (
                      <Button
                        size="xs"
                        variant="default"
                        loading={lifecycleBusy === 'unstage'}
                        disabled={lifecycleBusy !== null}
                        onClick={() => void runLifecycle('unstage', () => api.unstageAddon(slug), t('addons.detail.downloadRemoved'))}
                      >
                        {t('addons.removeDownload')}
                      </Button>
                    )}
                    {lifecycleActions.map(({ action, label, done, mark: Mark, states }) => (
                      <ActionIcon
                        key={action}
                        size="lg"
                        variant="default"
                        aria-label={label}
                        title={label}
                        loading={lifecycleBusy === action}
                        disabled={!detail.runtime.applied || detail.safeMode.active || lifecycleBusy !== null || !states.includes(detail.runtime.activeState)}
                        onClick={() => void runLifecycle(action, () => api.controlAddon(slug, action), done)}
                      >
                        <Mark />
                      </ActionIcon>
                    ))}
                  </Group>
                )}

                {(detail.runtime.activeState || detail.catalogImage || detail.runtime.appliedImage || update?.image) && (
                <div>
                  <UnstyledButton className="section-toggle" aria-expanded={technicalOpen} aria-controls="addon-technical" onClick={() => setTechnicalOpen((o) => !o)}>
                    <AccordionChevron aria-hidden />
                    <Text size="sm" span>{t('addons.detail.technical')}</Text>
                  </UnstyledButton>
                  <Collapse expanded={technicalOpen} id="addon-technical">
                    <Stack gap={2} pt="xs">
                      {detail.runtime.activeState && (
                        <Text size="xs" c="dimmed">
                          {detail.runtime.subState
                            ? t('addons.detail.unit.sub', { state: detail.runtime.activeState, sub: detail.runtime.subState })
                            : t('addons.detail.unit', { state: detail.runtime.activeState })}
                        </Text>
                      )}
                      {detail.catalogImage && (
                        <Text size="xs" c="dimmed" className="addon-digest-line">
                          {t('addons.detail.catalogImage', { image: detail.catalogImage })}
                        </Text>
                      )}
                      {detail.runtime.appliedImage && (
                        <Text size="xs" c="dimmed" className="addon-digest-line">
                          {t('addons.detail.appliedImage', { image: detail.runtime.appliedImage })}
                        </Text>
                      )}
                      {update?.image && (
                        <Text size="xs" c="dimmed" className="addon-digest-line">
                          {t('addons.detail.updateImage', { image: update.image })}
                        </Text>
                      )}
                    </Stack>
                  </Collapse>
                </div>
                )}
              </Stack>
            </Card>

            {webuiState && (
              <Card withBorder padding="md">
                <Stack gap="xs">
                  <Title order={3} size="h4">{webuiState.title}</Title>
                  {webuiState.suppressed ? (
                    <Alert color="orange" role="alert" title={t('addons.detail.webui.separateOrigin')}>
                      {webuiState.reason}
                    </Alert>
                  ) : webuiState.url ? (
                    <Stack gap={4}>
                      <Group gap="xs" wrap="wrap">
                        <Anchor href={webuiState.url} target="_blank" rel="noopener noreferrer">
                          {t('addons.detail.webui.open', { title: webuiState.title, url: webuiState.url })}
                        </Anchor>
                      </Group>
                      <Text size="xs" c="dimmed">
                        {t('addons.detail.webui.newTab')}
                      </Text>
                    </Stack>
                  ) : (
                    <Text size="sm" c="dimmed">
                      {t('addons.detail.webui.configure')}
                    </Text>
                  )}
                </Stack>
              </Card>
            )}

            {/* An add-on is installed first, disabled, then configured. */}
            {canReadConfig && canWriteConfig && !detail.installed && (
              <Card withBorder padding="md">
                <Stack gap="sm">
                  <Title order={3} size="h4">{t('addons.detail.configuration')}</Title>
                  {saveError && <Alert ref={saveErrorRef} color="red" role="alert" title={t('addons.detail.installFailed')}>{saveError}</Alert>}
                  {/* An uninstall lands here: its notice stays. */}
                  {noticeAlert}
                  <Text size="sm">{detail.settingsKept ? t('addons.detail.install.kept', { name: detail.name }) : t('addons.detail.install', { name: detail.name })}</Text>
                  {(() => {
                    const blocked = !detail.staged.present && !detail.staged.staging && !canManage;
                    return (
                      <Group justify="flex-end" gap="xs">
                        {blocked && <Text id="addon-install-blocked" size="xs" c="dimmed">{t('addons.install.needsManager')}</Text>}
                        <Button disabled={blocked} aria-describedby={blocked ? 'addon-install-blocked' : undefined} onClick={() => { setSaveError(''); setInstallOpen(true); }}>
                          {t('addons.install')}
                        </Button>
                      </Group>
                    );
                  })()}
                </Stack>
              </Card>
            )}

            {canReadConfig && detail.installed && (
              <Card withBorder padding="md">
                <form id="addon-config" ref={formRef} onSubmit={handleSave} noValidate>
                  <Stack gap="md">
                    <Group justify="space-between" align="center" wrap="wrap">
                      <Title order={3} size="h4">{t('addons.detail.configuration')}</Title>
                      {detail.installed && canWriteConfig && (
                        <Button size="xs" variant="subtle" color="red" type="button" onClick={() => setUninstallOpen(true)}>
                          {t('addons.uninstall')}
                        </Button>
                      )}
                    </Group>

                    {loaded?.savedObject?.value.enabled === false && !detail.staged.staging && !reviewing && (
                      <Alert color="blue" role="status">{t('addons.detail.installedDisabled', { name: detail.name })}</Alert>
                    )}
                    {detail.staged.staging && !reviewing && (
                      <Alert color="blue" role="status">{t('addons.detail.downloadingConfigure', { name: detail.name })}</Alert>
                    )}

                    {updateChanged && <Alert color="orange" role="alert">{t('addons.detail.updateChanged')}</Alert>}
                    {noticeAlert}

                    <Switch
                      label={t('addons.detail.enable')}
                      description={t('addons.detail.enable.description')}
                      checked={enabled}
                      disabled={!canWriteConfig || saving}
                      onChange={(event) => setEnabled(event.currentTarget.checked)}
                    />

                    {!reviewing && (detail.deprecations?.length ?? 0) > 0 && (
                      <Alert color="yellow" role="status" title={t('addons.detail.deprecations')}>
                        <Stack gap={4}>
                          {(detail.deprecations ?? []).map((item) => (
                            <div key={item.path}>
                              <Text size="sm" fw={600}>{deprecationLabel(manifest.properties ?? [], savedSettings, item.path)}</Text>
                              {item.note && <AddonMarkdown source={item.note} />}
                              {item.replacement && <AddonMarkdown source={t('addons.deprecated.useInstead', { replacement: item.replacement })} />}
                            </div>
                          ))}
                        </Stack>
                      </Alert>
                    )}

                    {(manifest.properties?.length ?? 0) > 0 && (
                      <>
                        <Divider label={t('addons.settings')} labelPosition="left" />
                        <AddonPropertyForm
                          properties={manifest.properties ?? []}
                          pages={manifest.pages}
                          draft={propDraft}
                          zones={loaded?.zones ?? []}
                          certificates={choices?.certificates ?? []}
                          cas={choices?.cas ?? []}
                          canManageCertificates={capabilities.has('certificates.manage')}
                          readOnly={!canWriteConfig || saving}
                          requireRequired={enabled}
                          errors={propErrors}
                          onChange={setPropDraft}
                          onErrors={setPropErrors}
                        />
                      </>
                    )}

                    {(manifest.interfaces?.length ?? 0) > 0 && (
                      <>
                        <Divider label={t('addons.detail.interfaces')} labelPosition="left" />
                        <Stack gap="sm">
                          {(manifest.interfaces ?? []).map((spec) => (
                            <Select
                              key={spec.name}
                              label={`${spec.title || spec.name} (${spec.name})`}
                              description={spec.zoneRequired ? t('addons.detail.interfaces.zoneRequired') : t('addons.detail.interfaces.zoneOptional')}
                              required={Boolean(spec.zoneRequired && enabled)}
                              error={propErrors.get(`interfaces/${spec.name}`)}
                              disabled={!canWriteConfig || saving}
                              data={zoneOptions}
                              value={ifaceZones[spec.name] || null}
                              clearable={!spec.zoneRequired}
                              allowDeselect={!spec.zoneRequired}
                              placeholder={zoneOptions.length > 0 ? t('addons.detail.interfaces.zone') : t('addons.form.zone.none')}
                              onChange={(val) => {
                                setIfaceZones((prev) => ({ ...prev, [spec.name]: val ?? '' }));
                                setPropErrors((errors) => {
                                  if (!errors.has(`interfaces/${spec.name}`)) return errors;
                                  const next = new Map(errors);
                                  next.delete(`interfaces/${spec.name}`);
                                  return editedErrors(next);
                                });
                              }}
                            />
                          ))}
                        </Stack>
                      </>
                    )}

                    {manifest.ports && (
                      <>
                        <Divider label={t('addons.detail.ports')} labelPosition="left" />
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
                        <Divider label={t('addons.detail.bus')} labelPosition="left" />
                        <Text size="xs" c="dimmed">
                          {t('addons.detail.bus.hint')}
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
                                        <Badge size="xs" color="orange" variant="light">{t('addons.detail.bus.needsReview')}</Badge>
                                      )}
                                    </Group>
                                    {spec.description && <AddonMarkdown source={spec.description} />}
                                    <Select
                                      aria-label={section.permission(spec.topic)}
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

                    {saveError && <Alert ref={saveErrorRef} color="red" role="alert" title={t('addons.detail.saveFailed')}>{saveError}</Alert>}
                    {canWriteConfig && (
                      <Group justify="flex-end" gap="xs">
                        <Button variant="default" disabled={saving || Boolean(installAfterDownload)} onClick={() => { initializedKey.current = ''; setSaveNotice(null); setResets((n) => n + 1); }}>{t('common.reset')}</Button>
                        {reviewing ? installUpdateButton() : <Button type="submit" loading={saving}>{t('addons.detail.saveSettings')}</Button>}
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
                    <Title order={3} size="h4">{t('addons.detail.logs')}</Title>
                    <Group gap="xs" wrap="wrap">
                      <Select
                        aria-label={t('addons.detail.logs.stream')}
                        size="xs"
                        data={(manifest.logs ?? []).map((l) => ({ value: l.name, label: l.title || l.name }))}
                        value={activeLog || null}
                        allowDeselect={false}
                        onChange={(val) => { if (val) setSelectedLog(val); }}
                      />
                      <Select
                        aria-label={t('addons.detail.logs.lineCount')}
                        size="xs"
                        data={logLineOptions}
                        value={logLinesCount}
                        allowDeselect={false}
                        onChange={(val) => { if (val) setLogLinesCount(val); }}
                      />
                      <Button size="xs" variant="default" loading={logsResource.loading} onClick={() => void logsResource.reload()}>
                        {t('addons.detail.logs.refresh')}
                      </Button>
                    </Group>
                  </Group>

                  {logsResource.error && <Alert color="red" role="alert" title={t('addons.detail.logs.failed')}>{logsResource.error}</Alert>}
                  {currentLogs?.truncated && (
                    <Text size="xs" c="dimmed">{t('addons.detail.logs.truncated')}</Text>
                  )}
                  <pre className="addon-log-view">
                    {currentLogs && currentLogs.lines.length > 0
                      ? currentLogs.lines.join('\n')
                      : logsResource.loading
                        ? t('addons.detail.logs.loading')
                        : t('addons.detail.logs.empty')}
                  </pre>
                </Stack>
              </Card>
            )}
          </Stack>
        )}
      </Loaded>

      <ConfirmGrantsModal
        opened={confirmGrants !== null}
        name={detail?.name ?? ''}
        systemAccess={newSystemAccess}
        journalAccess={newJournalAccess}
        pfblockerngAccess={newPfbAccess}
        onClose={() => setConfirmGrants(null)}
        onConfirm={() => void save(confirmGrants ?? undefined)}
      />

      <InstallAddonModal
        addon={installOpen ? detail ?? null : null}
        loading={installing}
        onClose={() => setInstallOpen(false)}
        onConfirm={() => void confirmInstall()}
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
