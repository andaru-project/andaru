import { AccordionChevron, Alert, Anchor, Button, Checkbox, Code, Collapse, CopyButton, FileInput, Group, List, Modal, NativeSelect, PasswordInput, Radio, Stack, Text, Textarea, TextInput, Title, UnstyledButton } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type ReactNode, type Ref, type RefObject } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { backupStoreOrder, maxPassphraseBytes, minPassphraseChars, restoreBlockers, validateNewBackupPassphrase } from '../backup';
import { triggerDownload } from '../download';
import { clock, windowEnd } from '../changes';
import { engineText, t, type EngineMessage } from '../i18n';
import { useProviderAccount } from '../providerAccount';
import { short } from '../sync';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Apply, Session, SyncJoin, SyncRestorePreview, SyncRole, SyncStatus } from '../types';
import { useVisiblePoll } from '../useResource';
import { LocalAccountNeeded } from './LocalAccountNeeded';
import { RestorePreviewSummary } from './RestorePreviewSummary';
import { SaveAlert } from './SaveAlert';
import { SyncSigners } from './SyncSigners';

interface SyncSetupProps {
  api: ApiClient;
  session: Session;
  status: SyncStatus;
  reload(): Promise<void>;
  // onRestored follows a restore from the repository: the settings, secrets and users changed.
  onRestored(): void;
  onSessionLost(): void;
}

type SyncField = 'password' | 'passphrase' | 'passphraseConfirm' | 'signers' | 'identityFile' | 'restorePassphrase' | 'rolePassword' | 'resetPassword';

type Busy = 'save' | 'confirm' | 'probe' | 'identity' | 'export' | 'enable' | 'disable' | 'fetch' | 'preview' | 'restore' | 'role' | 'reset';

// Where an action's error shows: beside the action.
const errorPlace: Record<Busy, 'settings' | 'identity' | 'disable' | 'restore' | 'role' | 'reset'> = {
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
  reset: 'reset',
};

// ActionError is an action's error, brought into view and focused when it shows.
export function ActionError({ message }: { message: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollIntoView?.({ block: 'nearest' });
    ref.current?.focus();
  }, []);
  return <SaveAlert ref={ref} tabIndex={-1} title={t('backups.sync.failed')}>{message}</SaveAlert>;
}

// EngineMessages lists engine messages, such as the warnings of a head's earlier commits.
export function EngineMessages({ messages }: { messages: EngineMessage[] }) {
  return <ul>{messages.map((m, i) => <li key={i}><Text size="sm">{engineText(m)}</Text></li>)}</ul>;
}

interface PasswordConfirmProps {
  opened: boolean;
  title: string;
  text: string;
  submit: string;
  // locked keeps the dialog open and its fields still; loading marks the submit as this dialog's.
  locked: boolean;
  loading: boolean;
  password: string;
  onPassword(value: string): void;
  error?: string;
  inputRef?: Ref<HTMLInputElement>;
  actionError: ReactNode;
  onSubmit(): void;
  onClose(): void;
}

// PasswordConfirm confirms a destructive sync action with the account's password.
export function PasswordConfirm({ opened, title, text, submit, locked, loading, password, onPassword, error, inputRef, actionError, onSubmit, onClose }: PasswordConfirmProps) {
  const providerAccount = useProviderAccount();
  return (
    <Modal
      opened={opened}
      onClose={() => { if (!locked) onClose(); }}
      closeOnClickOutside={!locked}
      closeOnEscape={!locked}
      title={title}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: locked }}
    >
      <form onSubmit={(event) => { event.preventDefault(); onSubmit(); }} noValidate>
        <Stack>
          <Text size="sm">{text}</Text>
          {providerAccount ? <LocalAccountNeeded /> : (
            <PasswordInput
              label={t('backups.sync.password.label')}
              autoComplete="current-password"
              disabled={locked}
              ref={inputRef}
              error={error}
              value={password}
              onChange={(event) => onPassword(event.currentTarget.value)}
            />
          )}
          {actionError}
          <Group justify="flex-end">
            <Button variant="default" disabled={locked} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" color="red" loading={loading} disabled={providerAccount || (locked && !loading)}>{submit}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

const mono = { input: 'mono-input' };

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

// SyncSetup sets up the settings repository: the remote and its host key, the node name, the role, the public keys
// to register, the identity file, and enabling; or restores or joins this node from a repository in use.
export function SyncSetup({ api, session, status, reload, onRestored, onSessionLost }: SyncSetupProps) {
  const timeZone = useTimeZone();
  const providerAccount = useProviderAccount();
  const canExportSecrets = session.capabilities.includes('backups.exportSecrets');
  const canRestore = canExportSecrets && session.capabilities.includes('backups.restore');
  // A switch to standby applies the standby configuration, as an apply does.
  const canApply = session.capabilities.includes('configuration.apply');
  // Review and apply shows the configuration with configuration.read, and an apply's Confirm also with confirm.
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canConfirm = canReadConfig && session.capabilities.includes('configuration.confirm');

  // A draft is null until edited, so the saved settings show.
  const [repositoryUrl, setRepositoryUrl] = useState<string | null>(null);
  const [nodeName, setNodeName] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [passphraseConfirm, setPassphraseConfirm] = useState('');
  const [signers, setSigners] = useState('');
  // The fetch this panel made and the signers it verified with: edited since, it no longer holds, as the engine keeps
  // the fetch's own; until the status shows that fetch, the one it shows is an older one. No ID: none made here.
  const [ownFetch, setOwnFetch] = useState<{ id?: string; signers: string }>({ signers: '' });
  const [identityFile, setIdentityFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  // The role picked, null until it differs from the node's, and the password its change takes.
  const [role, setRole] = useState<SyncRole | null>(null);
  const [rolePassword, setRolePassword] = useState('');
  // The apply of the standby configuration a switch to standby made, when its window ends (windowEnd), and whether a
  // switch was refused for want of the management settings' standby address and gateway.
  const [standbyApply, setStandbyApply] = useState<Apply | null>(null);
  const [standbyEnd, setStandbyEnd] = useState<number>();
  const [standbyMissing, setStandbyMissing] = useState(false);
  // A standby asked to apply its standby configuration again.
  const [reapply, setReapply] = useState(false);
  // The apply awaiting confirmation is followed until it no longer does: confirmed, rolled back or past its window (standbyEnd).
  const standbyAwaiting = standbyApply?.state === 'awaiting_confirmation' || standbyApply?.state === 'activating';
  const awaitedId = standbyAwaiting ? standbyApply.id : '';
  const followStandbyApply = useCallback(() => {
    // A poll answered late, after another found the apply done and a later switch made another, clears only its own.
    const done = () => setStandbyApply((current) => (current?.id === awaitedId ? null : current));
    void api.listApplies().then((applies) => {
      if (applies.pointers.pending === awaitedId) return;
      done();
      void reload(); // a rollback at its deadline may have put the role back
    }, () => {
      // Unreadable, as for an account without configuration.read: the status still says the role. The rollback timer
      // fires up to its margin (60 s) after the window ends, so the status is followed until then and a poll beyond it.
      if (standbyEnd !== undefined && standbyEnd + 65_000 <= performance.now()) done();
      void reload();
    });
  }, [api, awaitedId, standbyEnd, reload]);
  useVisiblePoll(followStandbyApply, 5_000, standbyAwaiting);
  // The status read active again after it read standby: the apply rolled back, as the role says even to an account
  // that cannot read the applies.
  const [sawStandby, setSawStandby] = useState(false);
  if (sawStandby !== (standbyAwaiting && (sawStandby || status.role === 'standby'))) setSawStandby(!sawStandby);
  if (sawStandby && status.role === 'active') setStandbyApply(null);
  // Start a new history asks for its confirmation, and the password it takes, in a dialog.
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetPassword, setResetPassword] = useState('');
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
  const resetPasswordRef = useRef<HTMLInputElement>(null);
  const fieldRefs: Record<SyncField, RefObject<HTMLElement | null>> = {
    password: passwordRef, passphrase: passphraseRef, passphraseConfirm: passphraseConfirmRef,
    signers: signersRef, identityFile: identityFileRef, restorePassphrase: restorePassphraseRef, rolePassword: rolePasswordRef, resetPassword: resetPasswordRef,
  };
  const refuse = (field: SyncField, message: string) => {
    setError(null);
    setFieldError({ field, message });
    fieldRefs[field].current?.focus();
  };
  const fieldErrorOf = (field: SyncField) => (fieldError?.field === field ? fieldError.message : undefined);
  const typed = (field: SyncField) => { if (fieldError?.field === field) setFieldError(null); };

  // The restore is confirmed for the preview on show: one a poll took away (another session fetched) is not.
  const previewShown = Boolean(preview && status.fetch && !status.fetch.pending && !status.fetch.error && status.fetch.join === join && status.fetch.id === preview.data.fetch);
  if (confirmRestore && !previewShown) setConfirmRestore(false);
  // A mapping is for the fetch its plan was read from: kept for another, it would be sent with no control showing it.
  if (joinPlan && status.fetch?.id !== joinPlan.fetch) {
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
      void reload();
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
    setStandbyApply(null);
    setStandbyMissing(false);
    void run('role', async () => {
      try {
        const answer = await api.setSyncRole(next, rolePassword).finally(() => setRolePassword(''));
        setStandbyApply(answer.apply ?? null);
        setStandbyEnd(windowEnd(answer.apply, performance.now()));
        setReapply(false);
      } catch (err) {
        setStandbyMissing(err instanceof ApiError && err.code === 'STANDBY_MISSING');
        throw err;
      }
      setRole(null);
    });
  }

  function reset() {
    if (!resetPassword) return refuse('resetPassword', t('backups.sync.passwordRequired'));
    void run('reset', async () => {
      await api.resetSync(resetPassword).finally(() => setResetPassword(''));
      setConfirmReset(false);
    });
  }

  function fetchHead() {
    const lines = signerLines(signers);
    if (lines.length === 0) return refuse('signers', t('backups.sync.restore.signersRequired'));
    forgetFetched();
    void run('fetch', async () => {
      const { id } = await api.fetchSyncRestore(lines, join);
      // A refused fetch leaves the engine's last one, verified with the signers before.
      setOwnFetch({ id, signers: lines.join('\n') });
    });
  }

  function pickMode(next: boolean) {
    setJoin(next);
    forgetFetched();
  }

  // What was read from the fetch shown: a new fetch, mode or signers make it another's.
  function forgetFetched() {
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
      }).catch((err: unknown) => {
        // A restore that stopped after saving the stores still changed the settings and users (the status says how
        // to finish); the 503 is told apart only from the status, so any one refreshes the app.
        if (err instanceof ApiError && err.status === 503) onRestored();
        throw err;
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

  const probe = status.probe;
  // A repository that holds commits before this node's first one belongs to another node: it is restored from.
  const occupied = probe?.empty === false && !status.head;
  // A restore or join stopped before its commit is restored or joined again, probe or none (the engine needs none).
  const restoreAgain = occupied || (status.unfinished?.key === 'api.sync.restoreUnfinished' && !status.head);
  const offered = probe?.hostKey !== status.hostKey ? probe?.hostKey : undefined;
  // Only a probe made with the pinned key says whether the repository is empty.
  const probed = Boolean(probe && !probe.pending && !probe.error && probe.empty !== undefined);
  // A node with a history of its own continues it: only one without asks whether the repository is empty. A host key
  // the repository offers in place of the pinned one is replaced first, and a check still running answers first.
  const ready = Boolean(status.hostKey) && !offered && !probe?.pending && status.identityExported && (status.head ? true : probed && !occupied);
  const edited = (repositoryUrl ?? status.repositoryUrl) !== status.repositoryUrl || (nodeName ?? status.nodeName) !== status.nodeName;
  const keyFor = { repositoryUrl: status.repositoryUrl, nodeName: status.nodeName, hostKey: offered };
  const passphraseErr = passphrase ? validateNewBackupPassphrase(passphrase) : undefined;
  // A verified head to restore from; a preview holds only while it is the head fetched.
  const fetched = Boolean(status.fetch && !status.fetch.pending && !status.fetch.error && status.fetch.join === join && status.fetch.head && signerLines(signers).join('\n') === ownFetch.signers && (!ownFetch.id || status.fetch.id === ownFetch.id));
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
    status.hostKey && (offered ? t('backups.sync.enable.missing.replaceHostKey') : !probed && !status.head && t('backups.sync.enable.missing.check')),
    !status.identity && t('backups.sync.enable.missing.generate'),
    !status.identityExported && t('backups.sync.enable.missing.identity'),
  ].filter((item): item is string => Boolean(item));
  // A history to start over from: commits, an identity or a head taken; only with sync disabled.
  const resettable = !status.enabled && canExportSecrets && Boolean(status.head || status.identity || status.accepted);
  if (confirmReset && !resettable && busy !== 'reset') {
    // Another session enabled sync meanwhile: the confirmation and its password go.
    setConfirmReset(false);
    setResetPassword('');
  }
  // Where each action's error shows, when it is on the page now: an error whose place a reload took away shows
  // at the top.
  const places = {
    settings: !status.enabled,
    identity: !status.enabled && !restoreAgain && canExportSecrets && Boolean(status.repositoryUrl),
    disable: status.enabled,
    restore: !status.enabled && restoreAgain && canRestore,
    role: true,
    reset: resettable,
  };
  const picked = role !== null && role !== status.role ? role : reapply ? 'standby' : null;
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
      {error && !places[errorPlace[error.kind]] && <ActionError key={error.n} message={error.message} />}
      {restored && (
        <Alert color="green" role="status" title={t(restored === 'join' ? 'backups.sync.join.doneTitle' : 'backups.sync.restore.doneTitle')}>
          <Stack gap="xs">
            <Text size="sm">{t(restored === 'join' ? 'backups.sync.join.done' : 'backups.sync.restore.done')}</Text>
            {/* A standby accepts no apply: it takes over first. Only an account that can apply and confirm is sent to do it. */}
            {status.role === 'standby' ? <Text size="sm">{t(canConfirm && canApply ? 'backups.sync.restore.standby' : 'backups.sync.restore.standbyNeedsOperator')}</Text> : (
              <Text size="sm">
                {t('backups.sync.restore.notApplied')}{' '}
                {canConfirm && canApply
                  ? <><Anchor component={Link} to="/changes">{t('backups.restore.openChanges')}</Anchor>{' '}{t('backups.sync.restore.toActivate')}</>
                  : t('backups.sync.restore.needsOperator')}
              </Text>
            )}
          </Stack>
        </Alert>
      )}
      {/* The restore's own failure already says it. */}
      {status.unfinished && !(error?.kind === 'restore' && error.message === engineText(status.unfinished)) && (
        <Alert color="orange" role="alert" title={t('backups.sync.unfinished.title')}>{engineText(status.unfinished)}</Alert>
      )}

      <Stack gap="xs">
        <Radio.Group label={t('backups.sync.role.label')} description={t('backups.sync.role.description')} value={picked ?? status.role} onChange={(value) => setRole(value as SyncRole)}>
          <Group mt="xs">
            {/* Neither switch is made while the apply awaits confirmation. */}
            <Radio value="active" label={t('backups.sync.role.active')} disabled={locked || standbyAwaiting} />
            <Radio value="standby" label={t('backups.sync.role.standby')} disabled={locked || standbyAwaiting || !canApply} />
          </Group>
        </Radio.Group>
        {!picked && status.role === 'standby' && canApply && !standbyAwaiting && (
          <Group><Button size="xs" variant="default" disabled={locked} onClick={() => setReapply(true)}>{t('backups.sync.role.reapply')}</Button></Group>
        )}
        {picked && (
          <form onSubmit={(event) => { event.preventDefault(); changeRole(picked); }} noValidate>
            <Stack gap="xs">
              {picked === 'standby' && <Alert color="yellow" role="status" title={t('backups.sync.role.standbyApplies.title')}>{t('backups.sync.role.standbyApplies.text')}</Alert>}
              {providerAccount ? <LocalAccountNeeded /> : (
                <>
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
                    <Button type="submit" loading={busy === 'role'} disabled={locked}>{picked === status.role ? t('backups.sync.role.reapply') : t(`backups.sync.role.change.${picked}`)}</Button>
                  </Group>
                </>
              )}
            </Stack>
          </form>
        )}
        {errorAt('role')}
        {standbyMissing && error?.kind === 'role' && <Anchor component={Link} to="/network/interfaces" size="sm">{t('backups.sync.role.openManagement')}</Anchor>}
        {standbyAwaiting && (
          <Alert color="orange" role="status" title={t('backups.sync.role.standbyAwaiting.title')}>
            <Stack gap="xs">
              <Text size="sm">{t('backups.sync.role.standbyAwaiting.text', { id: standbyApply.id, time: standbyApply.deadline ? clock(standbyApply.deadline, timeZone) : t('pending.unknownTime') })}</Text>
              {canConfirm
                ? <Anchor component={Link} to="/changes" size="sm">{t('backups.sync.role.standbyAwaiting.review')}</Anchor>
                : <Text size="sm">{t('backups.sync.role.standbyAwaiting.ask')}{' '}<Code>{t('backups.sync.role.standbyAwaiting.command', { id: standbyApply.id })}</Code></Text>}
            </Stack>
          </Alert>
        )}
        {(standbyApply?.state === 'failed' || standbyApply?.state === 'rolled_back') && (
          <Alert color="red" role="alert" title={t('backups.sync.role.standbyFailed')}>{standbyApply.reason && engineText(standbyApply.reason)}</Alert>
        )}
      </Stack>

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
      {status.repositoryUrl && !restoreAgain && (
        <SyncSigners api={api} signers={status.allowedSigners} canEdit={canExportSecrets} onSaved={() => void reload()} onSessionLost={onSessionLost} />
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
      {!status.enabled && restoreAgain && canRestore && (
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
            description={t(join ? 'backups.sync.join.signers.description' : 'backups.sync.restore.signers.description')}
            autosize
            minRows={2}
            disabled={locked}
            ref={signersRef}
            error={fieldErrorOf('signers')}
            value={signers}
            onChange={(event) => { setSigners(event.currentTarget.value); forgetFetched(); typed('signers'); }}
          />
          <Group>
            <Button variant={fetched ? 'default' : 'filled'} loading={busy === 'fetch'} disabled={locked || edited} onClick={fetchHead}>
              {t('backups.sync.restore.fetch')}
            </Button>
          </Group>
          {status.fetch?.pending && status.fetch.join === join && <Text size="sm" c="dimmed" role="status">{t('backups.sync.restore.fetching')}</Text>}
          {status.fetch?.error && status.fetch.join === join && <Alert color="red" role="alert" title={t('backups.sync.restore.fetchFailed')}>{engineText(status.fetch.error)}</Alert>}
          {fetched && status.fetch?.head && (
            <>
              <Alert color="yellow" role="status" title={t('backups.sync.restore.headTitle')}>
                <Stack gap={4}>
                  <Text size="sm">
                    {t('backups.sync.restore.head', { commit: short(status.fetch.head), principal: status.fetch.principal ?? '', date: formatTimestamp(status.fetch.date ?? '', timeZone) })}
                  </Text>
                  {status.fetch.subject && <Text size="sm">{t('backups.sync.restore.subject', { subject: status.fetch.subject })}</Text>}
                  {status.fetch.version && <Text size="sm">{t('backups.sync.restore.savedVersion', { version: status.fetch.version })}</Text>}
                  {/* The signers this fetch verifies with, which another session may have made: a restore or join keeps them but for other keys under this node's own name. */}
                  {status.fetch.allowedSigners && status.fetch.allowedSigners.length > 0 && (
                    <>
                      <Text size="sm">{t('backups.sync.restore.fetchSigners')}</Text>
                      <List size="sm">
                        {status.fetch.allowedSigners.map((s) => <List.Item key={`${s.principal} ${s.key}`}><Text span ff="monospace" inherit style={{ overflowWrap: 'anywhere' }}>{`${s.principal} ${s.fingerprint}`}</Text></List.Item>)}
                      </List>
                    </>
                  )}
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
                  <EngineMessages messages={shown.history} />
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
                  {providerAccount ? <LocalAccountNeeded /> : (
                    <>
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
      {!status.enabled && restoreAgain && !canRestore && (
        <Text size="sm" c="dimmed">
          {t(!canExportSecrets && !session.capabilities.includes('backups.restore') ? 'backups.sync.restore.needsBoth' : canExportSecrets ? 'backups.sync.restore.needsRestore' : 'backups.sync.restore.needsExportSecrets')}
        </Text>
      )}
      {!status.enabled && !restoreAgain && canExportSecrets && status.repositoryUrl && (
        <Stack gap="xs">
          <Title order={4} size="h5">{t('backups.sync.identity.title')}</Title>
          <Text size="sm" c="dimmed">{t('backups.sync.identity.text')}</Text>
          {providerAccount ? <LocalAccountNeeded /> : (
            <>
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
            </>
          )}
          {errorAt('identity')}
        </Stack>
      )}
      {!status.enabled && !restoreAgain && !canExportSecrets && <Text size="sm" c="dimmed">{t('backups.sync.noExportSecrets')}</Text>}
      {resettable && (
        <Stack gap="xs">
          <Title order={4} size="h5">{t('backups.sync.reset.title')}</Title>
          <Text size="sm" c="dimmed">{t('backups.sync.reset.text')}</Text>
          <Group>
            <Button color="red" variant="light" disabled={locked} onClick={() => { setError(null); setFieldError(null); setConfirmReset(true); }}>{t('backups.sync.reset')}</Button>
          </Group>
          {!confirmReset && errorAt('reset')}
          <PasswordConfirm
            opened={confirmReset}
            title={t('backups.sync.reset.confirmTitle')}
            text={t('backups.sync.reset.confirmText')}
            submit={t('backups.sync.reset')}
            locked={locked}
            loading={busy === 'reset'}
            password={resetPassword}
            onPassword={(value) => { setResetPassword(value); typed('resetPassword'); }}
            error={fieldErrorOf('resetPassword')}
            inputRef={resetPasswordRef}
            actionError={confirmReset && errorAt('reset')}
            onSubmit={reset}
            onClose={() => { setConfirmReset(false); setResetPassword(''); }}
          />
        </Stack>
      )}
    </Stack>
  );
}

// signerLines are the allowed signers' lines as the engine takes them: trimmed, blank ones left out.
function signerLines(text: string) {
  return text.split('\n').map((line) => line.trim()).filter(Boolean);
}
