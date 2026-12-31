import {
  Alert,
  Anchor,
  Badge,
  Button,
  Checkbox,
  Divider,
  FileInput,
  Group,
  Modal,
  Paper,
  PasswordInput,
  Stack,
  Switch,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { triggerDownload } from '../download';
import {
  backupFilename,
  backupStoreOrder,
  backupStores,
  maxBackupUploadBytes,
  maxBackupUploadLabel,
  maxPassphraseBytes,
  minPassphraseChars,
  restoreBlockers,
  validateBackupPassphrase,
  validateNewBackupPassphrase,
} from '../backup';
import { bytes } from '../format';
import { t } from '../i18n';
import { useProviderAccount } from '../providerAccount';
import { formatTimestamp, useTimeZone } from '../timezone';
import { FactoryResetPanel, type FactoryResetStarted } from './FactoryResetPanel';
import { LocalAccountNeeded } from './LocalAccountNeeded';
import { RestorePreviewSummary } from './RestorePreviewSummary';
import { SaveAlert } from './SaveAlert';
import { SyncPanel } from './SyncPanel';
import type {
  BackupManifest,
  BackupStore,
  RestorePreviewResponse,
  RestoreSavedResponse,
  Session,
} from '../types';

interface BackupScreenProps {
  api: ApiClient;
  session: Session;
  hostname?: string;
  onRestored(): void;
  onFactoryReset(reset: FactoryResetStarted): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };
const zipExtension = '.zip';

function archiveFileError(file: File | null): string | undefined {
  if (!file) return t('backups.archive.missing');
  if (file.size === 0) return t('backups.archive.empty');
  if (file.size > maxBackupUploadBytes) return t('backups.archive.tooLarge', { limit: maxBackupUploadLabel });
  return undefined;
}

export function BackupScreen({ api, session, hostname, onRestored, onFactoryReset, onSessionLost }: BackupScreenProps) {
  const timeZone = useTimeZone();
  const canCreate = session.capabilities.includes('backups.create');
  const canExportSecrets = session.capabilities.includes('backups.exportSecrets');
  const canRestore = session.capabilities.includes('backups.restore');
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canReadStatus = session.capabilities.includes('status.read');

  // Create backup state.
  const [includeSecrets, setIncludeSecrets] = useState(false);
  const [includeCredentials, setIncludeCredentials] = useState(false);
  const [includeNetplane, setIncludeNetplane] = useState(false);
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [exportPassphraseConfirm, setExportPassphraseConfirm] = useState('');
  const [accountPassword, setAccountPassword] = useState('');
  const [createBusy, setCreateBusy] = useState(false);
  const providerAccount = useProviderAccount();
  const [createError, setCreateError] = useState('');
  const [createSuccess, setCreateSuccess] = useState<{
    filename: string;
    encrypted: boolean;
    size: number;
    savedVersion: string;
    identityRevision: string;
    capturedAt: string;
  } | null>(null);

  // Restore backup state.
  const [archiveFile, setArchiveFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreBusy, setRestoreBusy] = useState<null | 'inspect' | 'preview' | 'restore'>(null);
  const [inspectError, setInspectError] = useState('');
  const [manifest, setManifest] = useState<BackupManifest | null>(null);
  const [selectedStores, setSelectedStores] = useState<BackupStore[]>([]);
  const [previewError, setPreviewError] = useState('');
  const [previewState, setPreviewState] = useState<{ data: RestorePreviewResponse; operationId: string } | null>(null);
  const [confirming, setConfirming] = useState(false);
  // Restoring decrypts and replaces secrets and accounts, so it asks for the account password again.
  const [restorePassword, setRestorePassword] = useState('');
  const [restorePasswordError, setRestorePasswordError] = useState('');
  const [restoreError, setRestoreError] = useState('');
  const [restoreResult, setRestoreResult] = useState<{
    response: RestoreSavedResponse;
    restoredStores: BackupStore[];
  } | null>(null);

  const restoreFlowBusy = restoreBusy !== null;
  const sensitiveExport = canExportSecrets && (includeSecrets || includeCredentials || includeNetplane);
  const exportPassphraseErr = sensitiveExport && exportPassphrase ? validateNewBackupPassphrase(exportPassphrase) : undefined;
  const exportConfirmErr = sensitiveExport && exportPassphraseConfirm && exportPassphraseConfirm !== exportPassphrase
    ? t('backups.passphrase.mismatch')
    : undefined;

  function clearPreview() {
    setPreviewState(null);
    setRestorePassword('');
    setRestorePasswordError('');
    setPreviewError('');
    setConfirming(false);
    setRestoreError('');
  }

  function resetRestoreFlow(clearResult = true) {
    setInspectError('');
    setManifest(null);
    setSelectedStores([]);
    clearPreview();
    if (clearResult) setRestoreResult(null);
  }

  function toggleSensitive(kind: 'secrets' | 'credentials' | 'netplane', checked: boolean) {
    const nextSecrets = kind === 'secrets' ? checked : includeSecrets;
    const nextCredentials = kind === 'credentials' ? checked : includeCredentials;
    const nextNetplane = kind === 'netplane' ? checked : includeNetplane;
    setIncludeSecrets(nextSecrets);
    setIncludeCredentials(nextCredentials);
    setIncludeNetplane(nextNetplane);
    setCreateError('');
    if (!nextSecrets && !nextCredentials && !nextNetplane) {
      setExportPassphrase('');
      setExportPassphraseConfirm('');
      setAccountPassword('');
    }
  }

  async function handleCreateBackup(event: FormEvent) {
    event.preventDefault();
    if (createBusy) return;
    setCreateError('');
    setCreateSuccess(null);

    if (sensitiveExport) {
      const passErr = validateNewBackupPassphrase(exportPassphrase);
      if (passErr) {
        setCreateError(passErr);
        return;
      }
      if (exportPassphrase !== exportPassphraseConfirm) {
        setCreateError(t('backups.passphrase.mismatch'));
        return;
      }
      if (!accountPassword) {
        setCreateError(t('backups.create.passwordRequired'));
        return;
      }
    }

    setCreateBusy(true);
    try {
      const download = await api.createBackup(
        sensitiveExport
          ? {
              includeSecrets,
              includeCredentials,
              includeNetplane,
              passphrase: exportPassphrase,
              password: accountPassword,
            }
          : { includeSecrets: false },
      );
      const filename = backupFilename(hostname, download.savedVersion, download.capturedAt, download.encrypted);
      triggerDownload(download.blob, filename);
      setExportPassphrase('');
      setExportPassphraseConfirm('');
      setAccountPassword('');
      setCreateSuccess({
        filename,
        encrypted: download.encrypted,
        size: download.blob.size,
        savedVersion: download.savedVersion,
        identityRevision: download.identityRevision,
        capturedAt: download.capturedAt,
      });
    } catch (error) {
      reportError(error, onSessionLost, setCreateError);
    } finally {
      setCreateBusy(false);
    }
  }

  function handleFileChange(file: File | null) {
    setArchiveFile(file);
    setRestorePassphrase('');
    resetRestoreFlow(true);
    if (file) {
      const fileErr = archiveFileError(file);
      if (fileErr) setInspectError(fileErr);
    }
  }

  function handleRestorePassphraseChange(value: string) {
    setRestorePassphrase(value);
    resetRestoreFlow(false);
  }

  async function handleInspect(event: FormEvent) {
    event.preventDefault();
    if (restoreFlowBusy) return;
    const fileErr = archiveFileError(archiveFile);
    if (fileErr || !archiveFile) {
      setInspectError(fileErr ?? t('backups.archive.missing'));
      return;
    }
    if (restorePassphrase) {
      const passErr = validateBackupPassphrase(restorePassphrase);
      if (passErr) {
        setInspectError(passErr);
        return;
      }
    }

    setRestoreBusy('inspect');
    resetRestoreFlow(true);
    try {
      const res = await api.inspectBackup(archiveFile, restorePassphrase || undefined);
      setManifest(res.manifest);
      setSelectedStores(backupStoreOrder.filter((store) => res.manifest.scopes.includes(store)));
    } catch (error) {
      reportError(error, onSessionLost, setInspectError);
    } finally {
      setRestoreBusy(null);
    }
  }

  function handleStoresChange(values: string[]) {
    const selected = new Set(values);
    setSelectedStores(backupStoreOrder.filter((store) => selected.has(store)));
    clearPreview();
  }

  function reportRestoreFailure(error: unknown, setMessage: (msg: string) => void) {
    if (error instanceof ApiError && error.code === 'SETTINGS_UPGRADE_PENDING') {
      setMessage(t('backups.restore.upgradePending'));
      return;
    }
    reportError(error, onSessionLost, setMessage);
  }

  async function handlePreviewRestore() {
    if (restoreFlowBusy || !archiveFile || selectedStores.length === 0) return;
    setRestoreBusy('preview');
    clearPreview();
    try {
      const res = await api.previewRestore(archiveFile, {
        ...(restorePassphrase ? { passphrase: restorePassphrase } : {}),
        stores: selectedStores,
      });
      setPreviewState({ data: res, operationId: crypto.randomUUID() });
    } catch (error) {
      reportRestoreFailure(error, setPreviewError);
    } finally {
      setRestoreBusy(null);
    }
  }

  const includesConfig = selectedStores.includes('configuration') || selectedStores.includes('configurationSecrets') || selectedStores.includes('netplane');
  const includesIdentity = selectedStores.includes('users') || selectedStores.includes('userCredentials');

  async function handleExecuteRestore() {
    if (restoreFlowBusy || !archiveFile || !previewState || selectedStores.length === 0) return;
    setRestoreBusy('restore');
    setRestoreError('');
    try {
      const expectedSavedVersion = previewState.data.expectedSavedVersion;
      const saved = await api.executeRestore(archiveFile, {
        ...(restorePassphrase ? { passphrase: restorePassphrase } : {}),
        stores: selectedStores,
        operationId: previewState.operationId,
        ...(includesConfig && expectedSavedVersion !== undefined && expectedSavedVersion !== ''
          ? { expectedSavedVersion }
          : {}),
        ...(includesIdentity ? { expectedIdentityRevision: previewState.data.expectedIdentityRevision } : {}),
        password: restorePassword,
      }).finally(() => setRestorePassword(''));
      const restoredStores = [...selectedStores];
      setRestorePassphrase('');
      setArchiveFile(null);
      resetRestoreFlow(false);
      setRestoreResult({ response: saved, restoredStores });
      onRestored();
    } catch (error) {
      if (error instanceof ApiError && error.status === 412) {
        clearPreview();
        setRestoreError(t('backups.restore.stale'));
        return;
      }
      if (error instanceof ApiError && (error.code === 'RESTORE_ABANDONED' || error.code === 'IDEMPOTENCY_CONFLICT')) {
        clearPreview();
        setRestoreError(`${error.message} ${t('backups.restore.startFresh')}`);
        return;
      }
      setConfirming(false);
      reportRestoreFailure(error, setRestoreError);
    } finally {
      setRestoreBusy(null);
    }
  }

  const preview = previewState?.data ?? null;
  const blockers = preview ? restoreBlockers(preview) : [];
  const availableStores = manifest ? backupStoreOrder.filter((store) => manifest.scopes.includes(store)) : [];

  return (
    <Stack className="details" gap="md">
      <div>
        <Title order={2}>{t('page.system.backups')}</Title>
        <Text c="dimmed">{t('backups.intro')}</Text>
      </div>

      {canCreate && (
        <Paper withBorder p="lg">
          <form onSubmit={(event) => void handleCreateBackup(event)} noValidate>
            <Stack gap="sm">
              <Title order={3} size="h4">{t('backups.create.title')}</Title>
              <Text size="sm" c="dimmed">
                {t('backups.create.standard.before')}{' '}<Text span ff="monospace" inherit>{zipExtension}</Text>{' '}{t('backups.create.standard.after')}
              </Text>

              {createError && <Alert color="red" role="alert" title={t('backups.create.failed')}>{createError}</Alert>}
              {createSuccess && (
                <Alert color="green" role="status" title={t('backups.create.downloaded')}>
                  {t('backups.create.saved')}{' '}<Text span ff="monospace" inherit>{createSuccess.filename}</Text> ({bytes(createSuccess.size)},{' '}
                  {createSuccess.encrypted ? t('backups.create.encrypted') : t('backups.create.plain')})
                  {createSuccess.savedVersion ? ` · ${t('backups.create.configVersion', { version: createSuccess.savedVersion })}` : ''}
                  {createSuccess.identityRevision ? ` · ${t('backups.create.identityRevision', { revision: createSuccess.identityRevision })}` : ''}
                  {createSuccess.capturedAt ? ` · ${formatTimestamp(createSuccess.capturedAt, timeZone)}` : ''}.
                </Alert>
              )}

              {canExportSecrets ? (
                <Stack gap="xs">
                  <Switch
                    label={t('backups.create.includeSecrets.label')}
                    description={t('backups.create.includeSecrets.description')}
                    checked={includeSecrets}
                    disabled={createBusy}
                    onChange={(event) => toggleSensitive('secrets', event.currentTarget.checked)}
                  />
                  <Switch
                    label={t('backups.create.includeCredentials.label')}
                    description={t('backups.create.includeCredentials.description')}
                    checked={includeCredentials}
                    disabled={createBusy}
                    onChange={(event) => toggleSensitive('credentials', event.currentTarget.checked)}
                  />
                  <Switch
                    label={t('backups.create.includeNetplane.label')}
                    description={t('backups.create.includeNetplane.description')}
                    checked={includeNetplane}
                    disabled={createBusy}
                    onChange={(event) => toggleSensitive('netplane', event.currentTarget.checked)}
                  />
                </Stack>
              ) : (
                <Text size="sm" c="dimmed">
                  {t('backups.create.noExportSecrets')}
                </Text>
              )}

              {sensitiveExport && providerAccount && <LocalAccountNeeded />}
              {sensitiveExport && !providerAccount && (
                <Stack gap="xs">
                  <Alert color="yellow" role="status" title={t('backups.create.encryptedExport.title')}>
                    {t('backups.create.encryptedExport.text')}
                  </Alert>
                  <PasswordInput
                    classNames={mono}
                    label={t('backups.create.passphrase.label')}
                    description={t('backups.create.passphrase.description', { min: minPassphraseChars, max: maxPassphraseBytes })}
                    autoComplete="new-password"
                    required
                    disabled={createBusy}
                    value={exportPassphrase}
                    error={exportPassphraseErr}
                    onChange={(event) => setExportPassphrase(event.currentTarget.value)}
                  />
                  <PasswordInput
                    classNames={mono}
                    label={t('backups.create.passphraseConfirm')}
                    autoComplete="new-password"
                    required
                    disabled={createBusy}
                    value={exportPassphraseConfirm}
                    error={exportConfirmErr}
                    onChange={(event) => setExportPassphraseConfirm(event.currentTarget.value)}
                  />
                  <PasswordInput
                    label={t('backups.create.password.label')}
                    description={t('backups.create.password.description')}
                    autoComplete="current-password"
                    required
                    disabled={createBusy}
                    value={accountPassword}
                    onChange={(event) => setAccountPassword(event.currentTarget.value)}
                  />
                </Stack>
              )}

              <Group>
                <Button type="submit" loading={createBusy} disabled={sensitiveExport && providerAccount}>
                  {sensitiveExport ? t('backups.create.downloadEncrypted') : t('backups.create.download')}
                </Button>
              </Group>
            </Stack>
          </form>
        </Paper>
      )}

      {canCreate && <SyncPanel api={api} session={session} onRestored={onRestored} onSessionLost={onSessionLost} />}
      {/* The settings repository is set up, and restored from, with the permissions to create backups and to export
          secrets: say what is missing rather than leave it out. */}
      {!canCreate && canRestore && (
        <Paper withBorder p="lg">
          <Stack gap="xs">
            <Title order={3} size="h4">{t('backups.sync.title')}</Title>
            <Text size="sm" c="dimmed">{t(canExportSecrets ? 'backups.sync.needsCreate' : 'backups.sync.needsCreateAndExport')}</Text>
          </Stack>
        </Paper>
      )}

      {canRestore && !canExportSecrets && (
        <Paper withBorder p="lg">
          <Stack gap="xs">
            <Title order={3} size="h4">{t('backups.restore.title')}</Title>
            <Text size="sm" c="dimmed">{t('backups.restore.needsExport')}</Text>
          </Stack>
        </Paper>
      )}

      {canRestore && canExportSecrets && (
        <Paper withBorder p="lg">
          <Stack gap="md">
            <div>
              <Title order={3} size="h4">{t('backups.restore.title')}</Title>
              <Text size="sm" c="dimmed">
                {t('backups.restore.intro')}
              </Text>
            </div>

            {restoreResult && (
              <Alert color="green" role="status" title={restoreResult.response.replayed ? t('backups.restore.replayed') : t('backups.restore.done')}>
                <Stack gap="xs">
                  <Text size="sm">
                    {t('backups.restore.restored', { stores: restoreResult.restoredStores.map((store) => backupStores[store].label).join(', ') })}
                    {restoreResult.response.savedVersion ? ` ${t('backups.restore.savedVersion', { version: restoreResult.response.savedVersion })}` : ''}
                    {restoreResult.response.identityRevision !== undefined ? ` ${t('backups.restore.identityRevision', { revision: restoreResult.response.identityRevision })}` : ''}
                  </Text>
                  {(restoreResult.restoredStores.includes('configuration') || restoreResult.restoredStores.includes('configurationSecrets')) && (
                    <Text size="sm">
                      {t('backups.restore.notApplied')}{' '}
                      {canReadConfig
                        ? <><Anchor component={Link} to="/changes">{t('backups.restore.openChanges')}</Anchor>{' '}{t('backups.restore.toActivate')}</>
                        : t('backups.restore.needsOperator')}
                    </Text>
                  )}
                  {restoreResult.response.unresolvedSecrets.length > 0 && (
                    <Text size="sm">
                      {t('backups.restore.unresolved')}{' '}
                      <Text span ff="monospace" inherit>{restoreResult.response.unresolvedSecrets.join(', ')}</Text>.
                      {canReadStatus && <> <Anchor component={Link} to="/network/interfaces">{t('backups.restore.openInterfaces')}</Anchor></>}
                    </Text>
                  )}
                </Stack>
              </Alert>
            )}

            <form onSubmit={(event) => void handleInspect(event)} noValidate>
              <Stack gap="xs">
                <FileInput
                  label={t('backups.archive.label')}
                  description={t('backups.archive.description', { limit: maxBackupUploadLabel })}
                  placeholder={t('backups.archive.placeholder')}
                  accept=".zip,.age,application/zip,application/octet-stream"
                  clearable
                  clearButtonProps={{ 'aria-label': t('backups.archive.clear') }}
                  disabled={restoreFlowBusy}
                  value={archiveFile}
                  onChange={handleFileChange}
                />
                <PasswordInput
                  classNames={mono}
                  label={t('backups.archive.passphrase.label')}
                  description={t('backups.archive.passphrase.description')}
                  autoComplete="off"
                  disabled={restoreFlowBusy}
                  value={restorePassphrase}
                  onChange={(event) => handleRestorePassphraseChange(event.currentTarget.value)}
                />
                {inspectError && <Alert color="red" role="alert" title={t('backups.archive.inspectFailed')}>{inspectError}</Alert>}
                <Group>
                  <Button type="submit" variant="default" loading={restoreBusy === 'inspect'} disabled={!archiveFile || restoreFlowBusy}>
                    {t('backups.archive.inspect')}
                  </Button>
                </Group>
              </Stack>
            </form>

            {manifest && (
              <>
                <Divider />
                <Stack gap="sm">
                  <Title order={4} size="h5">{t('backups.manifest.title')}</Title>
                  <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('backups.manifest.label')}>
                    <Table.Tbody>
                      <Table.Tr><Table.Th scope="row">{t('backups.manifest.backupId')}</Table.Th><Table.Td><Text ff="monospace" size="sm" style={{ overflowWrap: 'anywhere' }}>{manifest.backupId}</Text></Table.Td></Table.Tr>
                      <Table.Tr><Table.Th scope="row">{t('backups.manifest.captured')}</Table.Th><Table.Td>{formatTimestamp(manifest.createdAt, timeZone)}</Table.Td></Table.Tr>
                      <Table.Tr><Table.Th scope="row">{t('backups.manifest.andaruVersion')}</Table.Th><Table.Td><Text ff="monospace" size="sm">{manifest.andaruVersion}</Text></Table.Td></Table.Tr>
                      <Table.Tr><Table.Th scope="row">{t('backups.manifest.savedVersion')}</Table.Th><Table.Td><Text ff="monospace" size="sm">{manifest.savedVersion}</Text></Table.Td></Table.Tr>
                      <Table.Tr>
                        <Table.Th scope="row">{t('backups.manifest.stores')}</Table.Th>
                        <Table.Td>
                          <Group gap={6}>
                            {availableStores.map((store) => <Badge key={store} size="sm" variant="light">{backupStores[store].label}</Badge>)}
                          </Group>
                        </Table.Td>
                      </Table.Tr>
                    </Table.Tbody>
                  </Table>

                  {manifest.savedButUnappliedAreas.length > 0 && (
                    <Alert color="yellow" role="status" title={t('backups.manifest.unapplied.title')}>
                      {t('backups.manifest.unapplied.text', { areas: manifest.savedButUnappliedAreas.join(', ') })}
                    </Alert>
                  )}

                  <Checkbox.Group label={t('backups.restore.stores')} value={selectedStores} onChange={handleStoresChange}>
                    <Stack gap="xs" mt={4}>
                      {availableStores.map((store) => (
                        <Checkbox
                          key={store}
                          value={store}
                          label={backupStores[store].label}
                          description={backupStores[store].description}
                          disabled={restoreFlowBusy}
                        />
                      ))}
                    </Stack>
                  </Checkbox.Group>

                  {previewError && <Alert color="red" role="alert" title={t('backups.restore.previewFailed')}>{previewError}</Alert>}
                  {restoreError && !preview && <SaveAlert title={t('backups.restore.failed')}>{restoreError}</SaveAlert>}
                  <Group>
                    <Button
                      loading={restoreBusy === 'preview'}
                      disabled={selectedStores.length === 0 || restoreFlowBusy}
                      onClick={() => void handlePreviewRestore()}
                    >
                      {t('backups.restore.preview')}
                    </Button>
                  </Group>
                </Stack>
              </>
            )}

            {preview && (
              <>
                <Divider />
                <Stack gap="sm">
                  <Title order={4} size="h5">{t('backups.preview.title')}</Title>
                  <RestorePreviewSummary preview={preview} stores={selectedStores} />

                  {restoreError && <SaveAlert title={t('backups.restore.failed')}>{restoreError}</SaveAlert>}

                  {blockers.length === 0 && (
                    <>
                      <Text size="sm" c="dimmed">
                        {t('backups.preview.writes')}
                        {includesIdentity ? ` ${t('backups.signOutWarning')}` : ''}
                      </Text>
                      {providerAccount ? <LocalAccountNeeded /> : (
                        <>
                          <PasswordInput
                            label={t('backups.sync.password.label')}
                            description={t('backups.restore.password.description')}
                            autoComplete="current-password"
                            disabled={restoreFlowBusy}
                            error={restorePasswordError || undefined}
                            value={restorePassword}
                            onChange={(event) => { setRestorePassword(event.currentTarget.value); setRestorePasswordError(''); }}
                          />
                          <Group>
                            <Button
                              color="red"
                              variant="light"
                              disabled={restoreFlowBusy}
                              onClick={() => (restorePassword ? setConfirming(true) : setRestorePasswordError(t('backups.sync.passwordRequired')))}
                            >
                              {t('backups.preview.restore')}
                            </Button>
                          </Group>
                        </>
                      )}
                    </>
                  )}
                </Stack>
              </>
            )}
          </Stack>
        </Paper>
      )}

      {/* A factory reset follows the restore's rule: an account needs permission to restore and to export secrets. */}
      {canRestore && canExportSecrets && <FactoryResetPanel api={api} onStarted={onFactoryReset} onSessionLost={onSessionLost} />}

      <Modal
        opened={confirming && preview !== null}
        onClose={() => { if (!restoreFlowBusy) setConfirming(false); }}
        closeOnClickOutside={!restoreFlowBusy}
        closeOnEscape={!restoreFlowBusy}
        title={t('backups.confirm.title')}
        centered
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: restoreFlowBusy }}
      >
        <Stack>
          <Text size="sm">
            {t('backups.confirm.text', { stores: selectedStores.map((store) => backupStores[store].label).join(', ') })}
            {includesIdentity ? ` ${t('backups.signOutWarning')}` : ''}
          </Text>
          <Group justify="flex-end">
            <Button variant="default" disabled={restoreFlowBusy} onClick={() => setConfirming(false)}>{t('common.cancel')}</Button>
            <Button color="red" loading={restoreBusy === 'restore'} disabled={restoreFlowBusy} onClick={() => void handleExecuteRestore()}>{t('backups.confirm.restore')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
