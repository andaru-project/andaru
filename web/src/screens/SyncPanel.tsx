import { AccordionChevron, Alert, Badge, Button, Checkbox, Collapse, CopyButton, FileInput, Group, List, Modal, NativeSelect, Paper, PasswordInput, Radio, Stack, Table, Text, Textarea, TextInput, Title, UnstyledButton } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import { ApiClient, reportError } from '../api';
import { backupStoreOrder, maxPassphraseBytes, minPassphraseChars, restoreBlockers, validateNewBackupPassphrase } from '../backup';
import { triggerDownload } from '../download';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session, SyncJoin, SyncRestorePreview, SyncRole } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { RestorePreviewSummary } from './RestorePreviewSummary';
import { SyncSigners } from './SyncSigners';

interface SyncPanelProps {
  api: ApiClient;
  session: Session;
  // onRestored follows a restore from the repository: the settings, secrets and users changed.
  onRestored(): void;
  onSessionLost(): void;
}

type SyncField = 'password' | 'passphrase' | 'passphraseConfirm' | 'signers' | 'identityFile' | 'restorePassphrase' | 'rolePassword';

type Busy = 'save' | 'confirm' | 'probe' | 'identity' | 'export' | 'enable' | 'disable' | 'fetch' | 'preview' | 'restore' | 'role';

// Where an action's error shows: beside the action.
const errorPlace: Record<Busy, 'settings' | 'identity' | 'disable' | 'restore' | 'role'> = {
  save: 'settings',
  confirm: 'settings',
  probe: 'settings',
  identity: 'identity',
  export: 'identity',
  enable: 'identity',
  disable: 'disable',
  fetch: 'restore',
  preview: 'restore',
  restore: 'restore',
  role: 'role',
};

// ActionError is an action's error, brought into view and focused when it shows.
function ActionError({ message }: { message: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollIntoView?.({ block: 'nearest' });
    ref.current?.focus();
  }, []);
  return <Alert ref={ref} tabIndex={-1} color="red" role="alert" title={t('backups.sync.failed')}>{message}</Alert>;
}

const mono = { input: 'mono-input' };
const short = (commit: string) => commit.slice(0, 12);

function PublicKey({ label, value, description }: { label: string; value: string; description: string }) {
  return (
    <Stack gap={4}>
      <Group gap="xs" wrap="nowrap">
        <Text size="sm" fw={500} className="grow">{label}</Text>
        <CopyButton value={value}>
          {({ copied, copy }) => (
            <Button size="compact-xs" variant="subtle" className="no-shrink" aria-label={copied ? undefined : t('backups.sync.keys.copy', { key: label })} onClick={copy}>
              {copied ? t('common.copied') : t('common.copy')}
            </Button>
          )}
        </CopyButton>
      </Group>
      <Text size="sm" ff="monospace" style={{ overflowWrap: 'anywhere' }}>{value}</Text>
      <Text size="xs" c="dimmed">{description}</Text>
    </Stack>
  );
}

// fileBase64 is a file's bytes in base64, as the restore takes the identity file.
function fileBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).replace(/^data:[^,]*,/, ''));
    reader.onerror = () => reject(reader.error ?? new Error('unreadable'));
    reader.readAsDataURL(file);
  });
}

// SyncPanel sets up the settings repository: the remote and its host key, the node name, the public keys to
// register, the identity file, and enabling; and shows the last commit and push.
export function SyncPanel({ api, session, onRestored, onSessionLost }: SyncPanelProps) {
  const timeZone = useTimeZone();
  const canExportSecrets = session.capabilities.includes('backups.exportSecrets');
  const canRestore = canExportSecrets && session.capabilities.includes('backups.restore');
  const load = useCallback(() => api.syncStatus(), [api]);
  const resource = useResource(load, onSessionLost);
  // A pending probe is followed closely until its answer comes, however late; Probe again stays usable meanwhile.
  const { refresh } = resource;
  useVisiblePoll(refresh, 2_000, Boolean(resource.data?.probe?.pending || resource.data?.fetch?.pending));
  // Enabled, the last commit and push change on their own.
  useVisiblePoll(refresh, 15_000, Boolean(resource.data?.enabled));

  // A draft is null until edited, so the saved settings show.
  const [repositoryUrl, setRepositoryUrl] = useState<string | null>(null);
  const [nodeName, setNodeName] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [passphraseConfirm, setPassphraseConfirm] = useState('');
  const [signers, setSigners] = useState('');
  const [identityFile, setIdentityFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  // The role picked, null until it differs from the node's, and the password its change takes.
  const [role, setRole] = useState<SyncRole | null>(null);
  const [rolePassword, setRolePassword] = useState('');
  // The preview, and the identity file it read, base64, which the restore takes.
  const [preview, setPreview] = useState<{ data: SyncRestorePreview; operationId: string; identity: string } | null>(null);
  // Join takes this node into the repository beside its nodes; restore takes over a lost node's folder.
  const [join, setJoin] = useState(false);
  // A join's segments, as the engine last said them, the repository segment picked for each, and whether the
  // administrator confirmed signing in as one of the repository's recovery administrators.
  const [joinPlan, setJoinPlan] = useState<{ fetch: string; join: SyncJoin } | null>(null);
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [canSignIn, setCanSignIn] = useState(false);
  const [restored, setRestored] = useState<'restore' | 'join' | null>(null);
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [keysOpen, setKeysOpen] = useState(false);
  const [busy, setBusy] = useState<Busy | null>(null);
  // The error of the last action that failed, shown beside it; each failure shows anew.
  const [error, setError] = useState<{ kind: Busy; message: string; n: number } | null>(null);
  const fail = (kind: Busy) => (message: string) => setError((prev) => ({ kind, message, n: (prev?.n ?? 0) + 1 }));
  const locked = busy !== null;
  // A field the panel's own checks refused: its error shows on it, and it takes the focus.
  const [fieldError, setFieldError] = useState<{ field: SyncField; message: string } | null>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const passphraseRef = useRef<HTMLInputElement>(null);
  const passphraseConfirmRef = useRef<HTMLInputElement>(null);
  const signersRef = useRef<HTMLTextAreaElement>(null);
  const identityFileRef = useRef<HTMLButtonElement>(null);
  const restorePassphraseRef = useRef<HTMLInputElement>(null);
  const rolePasswordRef = useRef<HTMLInputElement>(null);
  const fieldRefs: Record<SyncField, RefObject<HTMLElement | null>> = {
    password: passwordRef, passphrase: passphraseRef, passphraseConfirm: passphraseConfirmRef,
    signers: signersRef, identityFile: identityFileRef, restorePassphrase: restorePassphraseRef, rolePassword: rolePasswordRef,
  };
  const refuse = (field: SyncField, message: string) => {
    setError(null);
    setFieldError({ field, message });
    fieldRefs[field].current?.focus();
  };
  const fieldErrorOf = (field: SyncField) => (fieldError?.field === field ? fieldError.message : undefined);
  const typed = (field: SyncField) => { if (fieldError?.field === field) setFieldError(null); };

  // The restore is confirmed for the preview on show: one a poll took away (another session fetched) is not.
  const st = resource.data;
  const previewShown = Boolean(preview && st?.fetch && !st.fetch.pending && !st.fetch.error && st.fetch.join === join && st.fetch.id === preview.data.fetch);
  if (confirmRestore && !previewShown) setConfirmRestore(false);
  // A mapping is for the fetch its plan was read from: kept for another, it would be sent with no control showing it.
  if (joinPlan && st && st.fetch?.id !== joinPlan.fetch) {
    setJoinPlan(null);
    setMapping({});
  }

  // A password check that failed clears the password: anything else keeps it for the next step of the setup.
  async function run(kind: Busy, action: () => Promise<unknown>, clearPassword = false) {
    if (busy) return;
    setBusy(kind);
    setError(null);
    setFieldError(null);
    try {
      await action();
    } catch (err) {
      if (clearPassword) setPassword('');
      reportError(err, onSessionLost, fail(kind));
    } finally {
      setBusy(null);
      void resource.reload();
    }
  }

  function saveAndProbe(kind: 'save' | 'confirm', settings: { repositoryUrl: string; nodeName: string; hostKey?: string }) {
    void run(kind, async () => {
      await api.saveSyncSettings(settings);
      setRepositoryUrl(null);
      setNodeName(null);
      // Pinned, the probe also says whether the repository is empty.
      await api.probeSync();
    });
  }

  function exportIdentity() {
    const invalid = validateNewBackupPassphrase(passphrase);
    if (invalid) return refuse('passphrase', invalid);
    // A mismatch already shows on the confirmation as it is typed; an empty one is said here.
    if (passphrase !== passphraseConfirm) return refuse('passphraseConfirm', t('backups.passphrase.mismatch'));
    if (!password) return refuse('password', t('backups.sync.passwordRequired'));
    void run('export', async () => {
      const download = await api.exportSyncIdentity(password, passphrase);
      triggerDownload(download.blob, download.filename);
      setPassphrase('');
      setPassphraseConfirm('');
    }, true);
  }

  function generateIdentity() {
    if (!password) return refuse('password', t('backups.sync.passwordRequired'));
    void run('identity', () => api.generateSyncIdentity(password), true);
  }

  // Enabling ends the setup: the password is not kept past it.
  function enable() {
    if (!password) return refuse('password', t('backups.sync.passwordRequired'));
    void run('enable', () => api.enableSync(password).finally(() => setPassword('')));
  }

  function changeRole(next: SyncRole) {
    if (!rolePassword) return refuse('rolePassword', t('backups.sync.passwordRequired'));
    void run('role', async () => {
      await api.setSyncRole(next, rolePassword).finally(() => setRolePassword(''));
      setRole(null);
    });
  }

  function fetchHead() {
    const lines = signers.split('\n').map((line) => line.trim()).filter(Boolean);
    if (lines.length === 0) return refuse('signers', t('backups.sync.restore.signersRequired'));
    setPreview(null);
    setJoinPlan(null);
    setMapping({});
    void run('fetch', () => api.fetchSyncRestore(lines, join));
  }

  function pickMode(next: boolean) {
    setJoin(next);
    setPreview(null);
    setJoinPlan(null);
    setMapping({});
  }

  // A preview holds for the mapping it was made with: a change asks for a new one.
  function mapSegment(segment: string, target: string) {
    setMapping((prev) => ({ ...prev, [segment]: target }));
    setPreview(null);
  }

  function previewRestore(fetch: string) {
    if (!identityFile) return refuse('identityFile', t('backups.sync.restore.identityRequired'));
    if (!restorePassphrase) return refuse('restorePassphrase', t('backups.sync.restore.passphraseRequired'));
    setPreview(null);
    void run('preview', async () => {
      const identity = await fileBase64(identityFile);
      const data = await api.previewSyncRestore(identity, restorePassphrase, fetch, join ? mapping : undefined);
      setJoinPlan(data.join ? { fetch: data.fetch, join: data.join } : null);
      setCanSignIn(false);
      if (data.state === 'join-mapping') return;
      setPreview({ data, operationId: crypto.randomUUID(), identity });
    });
  }

  function askRestore() {
    if (!preview) return;
    if (!password) return refuse('password', t('backups.sync.passwordRequired'));
    setError(null);
    setConfirmRestore(true);
  }

  function restore() {
    if (!preview || !password) return;
    void run('restore', async () => {
      await api.restoreFromSync({
        identity: preview.identity,
        passphrase: restorePassphrase,
        password,
        operationId: preview.operationId,
        expectedSavedVersion: preview.data.expectedSavedVersion,
        expectedIdentityRevision: preview.data.expectedIdentityRevision,
        expectedHead: preview.data.head,
        fetch: preview.data.fetch,
        mapping: join ? mapping : undefined,
      }).finally(() => { setPassword(''); setConfirmRestore(false); });
      setPreview(null);
      setRestorePassphrase('');
      setIdentityFile(null);
      setJoinPlan(null);
      setMapping({});
      setRestored(join ? 'join' : 'restore');
      onRestored();
    });
  }

  const errorAt = (place: (typeof errorPlace)[Busy]) => (error && errorPlace[error.kind] === place ? <ActionError key={error.n} message={error.message} /> : null);

  return (
    <Paper withBorder p="lg">
      <Loaded resource={resource} what={t('backups.sync.what')}>
        {(status) => {
          const probe = status.probe;
          // A repository that holds commits before this node's first one belongs to another node: it is restored from.
          const occupied = probe?.empty === false && !status.head;
          const offered = probe?.hostKey !== status.hostKey ? probe?.hostKey : undefined;
          // Only a probe made with the pinned key says whether the repository is empty.
          const probed = Boolean(probe && !probe.pending && !probe.error && probe.empty !== undefined);
          const ready = Boolean(status.hostKey) && status.identityExported && probed && !occupied;
          const edited = (repositoryUrl ?? status.repositoryUrl) !== status.repositoryUrl || (nodeName ?? status.nodeName) !== status.nodeName;
          const keyFor = { repositoryUrl: status.repositoryUrl, nodeName: status.nodeName, hostKey: offered };
          const passphraseErr = passphrase ? validateNewBackupPassphrase(passphrase) : undefined;
          // A verified head to restore from; a preview holds only while it is the head fetched.
          const fetched = Boolean(status.fetch && !status.fetch.pending && !status.fetch.error && status.fetch.join === join && status.fetch.head);
          // A fetch made again, by another session too, is another fetch: what was read from the last one goes.
          const shown = fetched && preview?.data.fetch === status.fetch?.id ? preview?.data : undefined;
          // A join's segments to map, while the head they were read from is the one fetched.
          const plan = fetched && join && joinPlan && joinPlan.fetch === status.fetch?.id ? joinPlan.join : null;
          const unmapped = Boolean(plan?.mapping.some((b) => !mapping[b.segment]));
          const confirmErr = passphraseConfirm && passphraseConfirm !== passphrase ? t('backups.passphrase.mismatch') : undefined;
          // What enabling still waits for, in the order the setup does it.
          const missing = [
            edited && t('backups.sync.enable.missing.save'),
            !status.hostKey && t('backups.sync.enable.missing.hostKey'),
            status.hostKey && (offered ? t('backups.sync.enable.missing.replaceHostKey') : !probed && t('backups.sync.enable.missing.check')),
            !status.identity && t('backups.sync.enable.missing.generate'),
            !status.identityExported && t('backups.sync.enable.missing.identity'),
          ].filter((item): item is string => Boolean(item));
          // Where each action's error shows, when it is on the page now: an error whose place a reload took away shows
          // at the top.
          const places = {
            settings: !status.enabled,
            identity: !status.enabled && !occupied && canExportSecrets && Boolean(status.repositoryUrl),
            disable: status.enabled,
            restore: !status.enabled && occupied && canRestore,
            role: true,
          };
          const picked = role !== null && role !== status.role ? role : null;
          // Commits and pushes exist once sync was enabled.
          const history = status.enabled || Boolean(status.head) || Boolean(status.lastPush);
          const keys = (
            <>
              {status.deployKey && (
                <PublicKey label={t('backups.sync.keys.deploy')} value={status.deployKey} description={t('backups.sync.keys.deployText')} />
              )}
              {status.signingKey && (
                <PublicKey label={t('backups.sync.keys.signing')} value={status.signingKey} description={t('backups.sync.keys.signingText')} />
              )}
            </>
          );
          return (
            <Stack gap="sm">
              <Group gap="xs">
                <Title order={3} size="h4">{t('backups.sync.title')}</Title>
                <Badge variant="light" color={status.enabled ? 'green' : 'gray'}>{status.enabled ? t('common.enabled') : t('common.disabled')}</Badge>
              </Group>
              <Text size="sm" c="dimmed">{t('backups.sync.intro')}</Text>

              {error && !places[errorPlace[error.kind]] && <ActionError key={error.n} message={error.message} />}
              {restored && (
                <Alert color="green" role="status" title={t(restored === 'join' ? 'backups.sync.join.doneTitle' : 'backups.sync.restore.doneTitle')}>
                  {t(restored === 'join' ? 'backups.sync.join.done' : 'backups.sync.restore.done')}
                </Alert>
              )}

              {history && (
              <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('backups.sync.status.label')}>
                <Table.Tbody>
                  <Table.Tr>
                    <Table.Th scope="row">{t('backups.sync.status.commit')}</Table.Th>
                    <Table.Td>
                      {status.head
                        ? <><Text span ff="monospace" size="sm">{short(status.head)}</Text>{status.savedVersion && ` · ${t('backups.sync.status.version', { version: status.savedVersion })}`}</>
                        : t('common.none')}
                    </Table.Td>
                  </Table.Tr>
                  <Table.Tr>
                    <Table.Th scope="row">{t('backups.sync.status.push')}</Table.Th>
                    <Table.Td>
                      {status.lastPush
                        ? <>{t(`backups.sync.push.${status.lastPush.state}`)} · <Text span ff="monospace" size="sm">{short(status.lastPush.commit)}</Text> · {formatTimestamp(status.lastPush.at, timeZone)}</>
                        : t('common.none')}
                    </Table.Td>
                  </Table.Tr>
                </Table.Tbody>
              </Table>
              )}
              <Stack gap="xs">
                <Radio.Group label={t('backups.sync.role.label')} description={t('backups.sync.role.description')} value={picked ?? status.role} onChange={(value) => setRole(value as SyncRole)}>
                  <Group mt="xs">
                    <Radio value="active" label={t('backups.sync.role.active')} disabled={locked} />
                    <Radio value="standby" label={t('backups.sync.role.standby')} disabled={locked} />
                  </Group>
                </Radio.Group>
                {picked && (
                  <form onSubmit={(event) => { event.preventDefault(); changeRole(picked); }} noValidate>
                    <Stack gap="xs">
                      <PasswordInput
                        label={t('backups.sync.role.password')}
                        autoComplete="current-password"
                        disabled={locked}
                        ref={rolePasswordRef}
                        error={fieldErrorOf('rolePassword')}
                        value={rolePassword}
                        onChange={(event) => { setRolePassword(event.currentTarget.value); typed('rolePassword'); }}
                      />
                      <Group>
                        <Button type="submit" loading={busy === 'role'} disabled={locked}>{t(`backups.sync.role.change.${picked}`)}</Button>
                      </Group>
                    </Stack>
                  </form>
                )}
                {errorAt('role')}
              </Stack>
              {status.commitError && <Alert color="red" role="alert" title={t('backups.sync.status.commitFailed')}>{engineText(status.commitError)}</Alert>}
              {status.lastPush?.error && <Alert color="red" role="alert" title={t('backups.sync.status.pushFailed')}>{engineText(status.lastPush.error)}</Alert>}

              {!status.enabled && (
                <>
                  <form onSubmit={(event) => { event.preventDefault(); saveAndProbe('save', { repositoryUrl: repositoryUrl ?? status.repositoryUrl, nodeName: nodeName ?? status.nodeName }); }} noValidate>
                    <Stack gap="xs">
                      <TextInput
                        classNames={mono}
                        label={t('backups.sync.repository.label')}
                        description={t('backups.sync.repository.description')}
                        required
                        disabled={locked}
                        value={repositoryUrl ?? status.repositoryUrl}
                        onChange={(event) => setRepositoryUrl(event.currentTarget.value)}
                      />
                      <TextInput
                        label={t('backups.sync.node.label')}
                        description={t('backups.sync.node.description')}
                        required
                        disabled={locked}
                        value={nodeName ?? status.nodeName}
                        onChange={(event) => setNodeName(event.currentTarget.value)}
                      />
                      <Group>
                        <Button type="submit" loading={busy === 'save'} disabled={locked}>{t('backups.sync.save')}</Button>
                        {status.repositoryUrl && (
                          <Button variant="default" loading={busy === 'probe'} disabled={locked} onClick={() => void run('probe', () => api.probeSync())}>
                            {t('backups.sync.probe')}
                          </Button>
                        )}
                      </Group>
                      {errorAt('settings')}
                    </Stack>
                  </form>

                  {probe?.pending && <Text size="sm" c="dimmed" role="status">{t('backups.sync.probing')}</Text>}
                  {probe?.error && <Alert color="red" role="alert" title={t('backups.sync.probeFailed')}>{engineText(probe.error)}</Alert>}
                  {offered && !status.hostKey && (
                    <Alert color="yellow" role="status" title={t('backups.sync.hostKey.confirmTitle')}>
                      <Stack gap="xs">
                        <Text size="sm">{t('backups.sync.hostKey.confirmText')}</Text>
                        <Text size="sm" ff="monospace" style={{ overflowWrap: 'anywhere' }}>{probe?.fingerprint}</Text>
                        <Group>
                          <Button size="xs" loading={busy === 'confirm'} disabled={locked || edited} onClick={() => saveAndProbe('confirm', keyFor)}>
                            {t('backups.sync.hostKey.confirm')}
                          </Button>
                        </Group>
                      </Stack>
                    </Alert>
                  )}
                  {offered && status.hostKey && (
                    <Alert color="red" role="alert" title={t('backups.sync.hostKey.changedTitle')}>
                      <Stack gap="xs">
                        <Text size="sm">{t('backups.sync.hostKey.changedText')}</Text>
                        <Text size="sm">
                          {t('backups.sync.hostKey.pinned')}{' '}<Text span ff="monospace" inherit style={{ overflowWrap: 'anywhere' }}>{status.hostKeyFingerprint}</Text>
                        </Text>
                        <Text size="sm">
                          {t('backups.sync.hostKey.offered')}{' '}<Text span ff="monospace" inherit style={{ overflowWrap: 'anywhere' }}>{probe?.fingerprint}</Text>
                        </Text>
                        <Group>
                          <Button size="xs" color="red" loading={busy === 'confirm'} disabled={locked || edited} onClick={() => saveAndProbe('confirm', keyFor)}>
                            {t('backups.sync.hostKey.replace')}
                          </Button>
                        </Group>
                      </Stack>
                    </Alert>
                  )}
                  {occupied && (
                    <Alert color="red" role="alert" title={t('backups.sync.occupied.title')}>{t('backups.sync.occupied.text')}</Alert>
                  )}
                </>
              )}

              {status.hostKey && !(offered && !status.enabled) && (
                <Text size="sm">
                  {t('backups.sync.hostKey.pinned')}{' '}<Text span ff="monospace" inherit style={{ overflowWrap: 'anywhere' }}>{status.hostKeyFingerprint}</Text>
                </Text>
              )}
              {/* Registered while setting up, the keys are kept out of the way once sync runs. */}
              {status.enabled && (status.deployKey || status.signingKey) ? (
                <div>
                  <UnstyledButton className="section-toggle" aria-expanded={keysOpen} aria-controls="sync-keys" onClick={() => setKeysOpen((o) => !o)}>
                    <AccordionChevron aria-hidden />
                    <Text size="sm" span>{t('backups.sync.keys.title')}</Text>
                  </UnstyledButton>
                  <Collapse expanded={keysOpen} id="sync-keys">
                    <Stack gap="sm" pt="xs">{keys}</Stack>
                  </Collapse>
                </div>
              ) : keys}
              {/* A repository to restore from asks for its signers in the restore. */}
              {status.repositoryUrl && !occupied && (
                <SyncSigners api={api} signers={status.allowedSigners} canEdit={canExportSecrets} onSaved={() => void resource.reload()} onSessionLost={onSessionLost} />
              )}

              {status.enabled && (
                <>
                  <Group>
                    <Button variant="default" loading={busy === 'disable'} disabled={locked} onClick={() => void run('disable', () => api.disableSync())}>
                      {t('backups.sync.disable')}
                    </Button>
                  </Group>
                  {errorAt('disable')}
                </>
              )}
              {!status.enabled && occupied && canRestore && (
                <Stack gap="xs">
                  <Radio.Group label={t('backups.sync.join.mode')} value={join ? 'join' : 'restore'} onChange={(value) => pickMode(value === 'join')}>
                    <Group mt={4}>
                      <Radio value="restore" disabled={locked} label={t('backups.sync.join.modeRestore')} />
                      <Radio value="join" disabled={locked} label={t('backups.sync.join.modeJoin')} />
                    </Group>
                  </Radio.Group>
                  <Title order={4} size="h5">{t(join ? 'backups.sync.join.title' : 'backups.sync.restore.title')}</Title>
                  <Text size="sm" c="dimmed">{t(join ? 'backups.sync.join.text' : 'backups.sync.restore.text', { node: status.nodeName })}</Text>
                  <Textarea
                    classNames={mono}
                    label={t('backups.sync.restore.signers.label')}
                    description={t('backups.sync.restore.signers.description')}
                    autosize
                    minRows={2}
                    disabled={locked}
                    ref={signersRef}
                    error={fieldErrorOf('signers')}
                    value={signers}
                    onChange={(event) => { setSigners(event.currentTarget.value); typed('signers'); }}
                  />
                  <Group>
                    <Button variant={fetched ? 'default' : 'filled'} loading={busy === 'fetch'} disabled={locked || edited} onClick={fetchHead}>
                      {t('backups.sync.restore.fetch')}
                    </Button>
                  </Group>
                  {status.fetch?.pending && <Text size="sm" c="dimmed" role="status">{t('backups.sync.restore.fetching')}</Text>}
                  {status.fetch?.error && <Alert color="red" role="alert" title={t('backups.sync.restore.fetchFailed')}>{engineText(status.fetch.error)}</Alert>}
                  {fetched && status.fetch?.head && (
                    <>
                      <Alert color="yellow" role="status" title={t('backups.sync.restore.headTitle')}>
                        <Stack gap={4}>
                          <Text size="sm">
                            {t('backups.sync.restore.head', { commit: short(status.fetch.head), principal: status.fetch.principal ?? '', date: formatTimestamp(status.fetch.date ?? '', timeZone) })}
                          </Text>
                          {status.fetch.subject && <Text size="sm">{t('backups.sync.restore.subject', { subject: status.fetch.subject })}</Text>}
                          {status.fetch.version && <Text size="sm">{t('backups.sync.restore.savedVersion', { version: status.fetch.version })}</Text>}
                          <Text size="sm">{t('backups.sync.restore.headCheck')}</Text>
                        </Stack>
                      </Alert>
                      <FileInput
                        label={t('backups.sync.restore.identity.label')}
                        description={t('backups.sync.restore.identity.description')}
                        accept=".age,application/octet-stream"
                        clearable
                        clearButtonProps={{ 'aria-label': t('backups.sync.restore.identity.clear') }}
                        disabled={locked}
                        ref={identityFileRef}
                        error={fieldErrorOf('identityFile')}
                        value={identityFile}
                        onChange={(file) => { setIdentityFile(file); setPreview(null); typed('identityFile'); }}
                      />
                      <PasswordInput
                        classNames={mono}
                        label={t('backups.sync.restore.passphrase')}
                        autoComplete="off"
                        disabled={locked}
                        ref={restorePassphraseRef}
                        error={fieldErrorOf('restorePassphrase')}
                        value={restorePassphrase}
                        onChange={(event) => { setRestorePassphrase(event.currentTarget.value); setPreview(null); typed('restorePassphrase'); }}
                      />
                      {plan && plan.mapping.length > 0 && (
                        <Stack gap="xs">
                          <Text size="sm">{t('backups.sync.join.mappingText')}</Text>
                          {plan.mapping.map((b) => (
                            <NativeSelect
                              key={b.segment}
                              label={t('backups.sync.join.mappingLabel', { segment: b.name })}
                              description={t(b.recovery ? 'backups.sync.join.mappingRecovery' : 'backups.sync.join.mappingManagement')}
                              disabled={locked}
                              value={mapping[b.segment] ?? ''}
                              onChange={(event) => mapSegment(b.segment, event.currentTarget.value)}
                              data={[
                                { value: '', label: t('backups.sync.join.mappingPick') },
                                // A segment the node keeps, or another binding took, is no target.
                                ...plan.segments
                                  .filter((s) => !plan.kept.includes(s.id) && !plan.mapping.some((o) => o.segment !== b.segment && mapping[o.segment] === s.id))
                                  .map((s) => ({ value: s.id, label: s.name })),
                              ]}
                            />
                          ))}
                        </Stack>
                      )}
                      <Group>
                        <Button variant={shown ? 'default' : 'filled'} loading={busy === 'preview'} disabled={locked || edited || (join && unmapped)} onClick={() => previewRestore(status.fetch?.id ?? '')}>
                          {t(join ? 'backups.sync.join.preview' : 'backups.sync.restore.preview')}
                        </Button>
                      </Group>
                    </>
                  )}
                  {shown && (
                    <>
                      {/* What the engine verified itself: outbound's claim above is not trusted. */}
                      <Text size="sm">
                        {t('backups.sync.restore.verified', { commit: short(shown.head), principal: shown.principal, date: formatTimestamp(shown.date, timeZone) })}
                      </Text>
                      {shown.historyCount > 0 && (
                        <Alert color="yellow" title={t('backups.sync.restore.history', { count: shown.historyCount })}>
                          <Text size="sm">{t('backups.sync.restore.historyText')}</Text>
                          <ul>
                            {shown.history.map((m, i) => <li key={i}><Text size="sm">{engineText(m)}</Text></li>)}
                          </ul>
                        </Alert>
                      )}
                      <RestorePreviewSummary preview={shown} stores={backupStoreOrder} />
                      {/* A join replaces this node's accounts with the repository's: someone must be able to sign in. */}
                      {join && restoreBlockers(shown).length === 0 && (
                        <Alert color="yellow" role="status" title={t('backups.sync.join.accountsTitle')}>
                          <Stack gap={4}>
                            <Text size="sm">{t('backups.sync.join.accountsText')}</Text>
                            <List size="sm">
                              {shown.recoveryAdministrators.map((a) => <List.Item key={a.id}><Text span ff="monospace" inherit>{a.login}</Text></List.Item>)}
                            </List>
                            <Checkbox label={t('backups.sync.join.canSignIn')} disabled={locked} checked={canSignIn} onChange={(event) => setCanSignIn(event.currentTarget.checked)} />
                          </Stack>
                        </Alert>
                      )}
                      {restoreBlockers(shown).length === 0 && (
                        <>
                          <Text size="sm" c="dimmed">{`${t('backups.preview.writes')} ${t('backups.signOutWarning')}`}</Text>
                          <PasswordInput
                            label={t('backups.sync.password.label')}
                            description={t('backups.sync.restore.passwordDescription')}
                            autoComplete="current-password"
                            disabled={locked}
                            ref={passwordRef}
                            error={fieldErrorOf('password')}
                            value={password}
                            onChange={(event) => { setPassword(event.currentTarget.value); typed('password'); }}
                          />
                          <Group>
                            <Button color="red" variant="light" disabled={locked || edited || (join && !canSignIn)} onClick={askRestore}>
                              {t(join ? 'backups.sync.join.join' : 'backups.sync.restore.restore')}
                            </Button>
                          </Group>
                        </>
                      )}
                    </>
                  )}
                  {errorAt('restore')}
                  <Modal
                    opened={confirmRestore && Boolean(shown)}
                    onClose={() => { if (!locked) setConfirmRestore(false); }}
                    closeOnClickOutside={!locked}
                    closeOnEscape={!locked}
                    // After a restore, failed or done, the focus stays with what the page says next.
                    returnFocus={busy !== 'restore'}
                    title={t(join ? 'backups.sync.join.confirmTitle' : 'backups.sync.restore.confirmTitle')}
                    centered
                    lockScroll={false}
                    closeButtonProps={{ 'aria-label': t('common.close'), disabled: locked }}
                  >
                    <Stack>
                      <Text size="sm">{`${t(join ? 'backups.sync.join.confirmText' : 'backups.sync.restore.confirmText', { node: status.nodeName })} ${t('backups.signOutWarning')}`}</Text>
                      <Group justify="flex-end">
                        <Button variant="default" disabled={locked} onClick={() => setConfirmRestore(false)}>{t('common.cancel')}</Button>
                        <Button color="red" loading={busy === 'restore'} disabled={locked && busy !== 'restore'} onClick={restore}>{t(join ? 'backups.sync.join.join' : 'backups.sync.restore.restore')}</Button>
                      </Group>
                    </Stack>
                  </Modal>
                </Stack>
              )}
              {!status.enabled && occupied && !canRestore && (
                <Text size="sm" c="dimmed">
                  {t(!canExportSecrets && !session.capabilities.includes('backups.restore') ? 'backups.sync.restore.needsBoth' : canExportSecrets ? 'backups.sync.restore.needsRestore' : 'backups.sync.restore.needsExportSecrets')}
                </Text>
              )}
              {!status.enabled && !occupied && canExportSecrets && status.repositoryUrl && (
                <Stack gap="xs">
                  <Title order={4} size="h5">{t('backups.sync.identity.title')}</Title>
                  <Text size="sm" c="dimmed">{t('backups.sync.identity.text')}</Text>
                  <PasswordInput
                    label={t('backups.sync.password.label')}
                    description={t('backups.sync.password.description')}
                    autoComplete="current-password"
                    disabled={locked}
                    ref={passwordRef}
                    error={fieldErrorOf('password')}
                    value={password}
                    onChange={(event) => { setPassword(event.currentTarget.value); typed('password'); }}
                  />
                  {status.identity ? (
                    <>
                      <PasswordInput
                        classNames={mono}
                        label={t('backups.sync.identity.passphrase')}
                        description={t('backups.create.passphrase.description', { min: minPassphraseChars, max: maxPassphraseBytes })}
                        autoComplete="new-password"
                        disabled={locked}
                        ref={passphraseRef}
                        value={passphrase}
                        error={passphraseErr ?? fieldErrorOf('passphrase')}
                        onChange={(event) => { setPassphrase(event.currentTarget.value); typed('passphrase'); }}
                      />
                      <PasswordInput
                        classNames={mono}
                        label={t('backups.sync.identity.passphraseConfirm')}
                        autoComplete="new-password"
                        disabled={locked}
                        ref={passphraseConfirmRef}
                        value={passphraseConfirm}
                        error={confirmErr ?? fieldErrorOf('passphraseConfirm')}
                        onChange={(event) => { setPassphraseConfirm(event.currentTarget.value); typed('passphraseConfirm'); }}
                      />
                      {status.identityExported && <Text size="sm" role="status">{t('backups.sync.identity.exported')}</Text>}
                      <Group>
                        <Button variant={status.identityExported ? 'default' : 'filled'} loading={busy === 'export'} disabled={locked} onClick={exportIdentity}>
                          {t('backups.sync.identity.download')}
                        </Button>
                      </Group>
                    </>
                  ) : (
                    <Group>
                      <Button loading={busy === 'identity'} disabled={locked} onClick={generateIdentity}>
                        {t('backups.sync.identity.generate')}
                      </Button>
                    </Group>
                  )}
                  <Group>
                    <Button color="green" loading={busy === 'enable'} disabled={locked || !ready || edited} aria-describedby={missing.length > 0 ? 'sync-enable-missing' : undefined} onClick={enable}>
                      {t('backups.sync.enable')}
                    </Button>
                  </Group>
                  {missing.length > 0 && (
                    <div id="sync-enable-missing">
                      <Text size="sm" c="dimmed">{t('backups.sync.enable.missing')}</Text>
                      <List size="sm" c="dimmed">
                        {missing.map((item) => <List.Item key={item}>{item}</List.Item>)}
                      </List>
                    </div>
                  )}
                  {errorAt('identity')}
                </Stack>
              )}
              {!status.enabled && !occupied && !canExportSecrets && <Text size="sm" c="dimmed">{t('backups.sync.noExportSecrets')}</Text>}
            </Stack>
          );
        }}
      </Loaded>
    </Paper>
  );
}
