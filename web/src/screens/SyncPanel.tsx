import { Alert, Badge, Button, CopyButton, Group, Paper, PasswordInput, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { maxPassphraseBytes, validateBackupPassphrase } from '../backup';
import { triggerDownload } from '../download';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface SyncPanelProps {
  api: ApiClient;
  session: Session;
  onSessionLost(): void;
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

// SyncPanel sets up the settings repository: the remote and its host key, the node name, the public keys to
// register, the identity file, and enabling; and shows the last commit and push.
export function SyncPanel({ api, session, onSessionLost }: SyncPanelProps) {
  const timeZone = useTimeZone();
  const canExportSecrets = session.capabilities.includes('backups.exportSecrets');
  const load = useCallback(() => api.syncStatus(), [api]);
  const resource = useResource(load, onSessionLost);
  // A pending probe is followed closely, but not past a minute: one stuck that long is probed again by hand.
  const probeAt = resource.data?.probe?.pending ? resource.data.probe.at : undefined;
  const { refresh } = resource;
  const pollProbe = useCallback(() => { if (probeAt && Date.now() - Date.parse(probeAt) < 60_000) refresh(); }, [probeAt, refresh]);
  useVisiblePoll(pollProbe, 2_000, Boolean(probeAt));
  // Enabled, the last commit and push change on their own.
  useVisiblePoll(refresh, 15_000, Boolean(resource.data?.enabled));

  // A draft is null until edited, so the saved settings show.
  const [repositoryUrl, setRepositoryUrl] = useState<string | null>(null);
  const [nodeName, setNodeName] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [passphraseConfirm, setPassphraseConfirm] = useState('');
  const [busy, setBusy] = useState<null | 'save' | 'confirm' | 'probe' | 'identity' | 'export' | 'enable' | 'disable'>(null);
  const [error, setError] = useState('');
  const locked = busy !== null;

  async function run(kind: NonNullable<typeof busy>, action: () => Promise<unknown>) {
    if (busy) return;
    setBusy(kind);
    setError('');
    try {
      await action();
    } catch (err) {
      reportError(err, onSessionLost, setError);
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
    const invalid = validateBackupPassphrase(passphrase);
    if (invalid) return setError(invalid);
    if (passphrase !== passphraseConfirm) return setError(t('backups.passphrase.mismatch'));
    if (!password) return setError(t('backups.sync.passwordRequired'));
    void run('export', async () => {
      const download = await api.exportSyncIdentity(password, passphrase).finally(() => setPassword(''));
      triggerDownload(download.blob, download.filename);
      setPassphrase('');
      setPassphraseConfirm('');
    });
  }

  function generateIdentity() {
    if (!password) return setError(t('backups.sync.passwordRequired'));
    void run('identity', () => api.generateSyncIdentity(password).finally(() => setPassword('')));
  }

  function enable() {
    if (!password) return setError(t('backups.sync.passwordRequired'));
    void run('enable', () => api.enableSync(password).finally(() => setPassword('')));
  }

  return (
    <Paper withBorder p="lg">
      <Loaded resource={resource} what={t('backups.sync.title')}>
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
          const passphraseErr = passphrase ? validateBackupPassphrase(passphrase) : undefined;
          const confirmErr = passphraseConfirm && passphraseConfirm !== passphrase ? t('backups.passphrase.mismatch') : undefined;
          return (
            <Stack gap="sm">
              <Group gap="xs">
                <Title order={3} size="h4">{t('backups.sync.title')}</Title>
                <Badge variant="light" color={status.enabled ? 'green' : 'gray'}>{status.enabled ? t('common.enabled') : t('common.disabled')}</Badge>
              </Group>
              <Text size="sm" c="dimmed">{t('backups.sync.intro')}</Text>

              {error && <Alert color="red" role="alert" title={t('backups.sync.failed')}>{error}</Alert>}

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

              {status.hostKey && !offered && (
                <Text size="sm">
                  {t('backups.sync.hostKey.pinned')}{' '}<Text span ff="monospace" inherit style={{ overflowWrap: 'anywhere' }}>{status.hostKeyFingerprint}</Text>
                </Text>
              )}
              {status.deployKey && (
                <PublicKey label={t('backups.sync.keys.deploy')} value={status.deployKey} description={t('backups.sync.keys.deployText')} />
              )}
              {status.signingKey && (
                <PublicKey label={t('backups.sync.keys.signing')} value={status.signingKey} description={t('backups.sync.keys.signingText')} />
              )}

              {status.enabled && (
                <Group>
                  <Button variant="default" loading={busy === 'disable'} disabled={locked} onClick={() => void run('disable', () => api.disableSync())}>
                    {t('backups.sync.disable')}
                  </Button>
                </Group>
              )}
              {!status.enabled && canExportSecrets && status.repositoryUrl && (
              <Stack gap="xs">
                <Title order={4} size="h5">{t('backups.sync.identity.title')}</Title>
                <Text size="sm" c="dimmed">{t('backups.sync.identity.text')}</Text>
                <PasswordInput
                  label={t('backups.sync.password.label')}
                  description={t('backups.sync.password.description')}
                  autoComplete="current-password"
                  disabled={locked}
                  value={password}
                  onChange={(event) => setPassword(event.currentTarget.value)}
                />
                {status.identity ? (
                  <>
                    <PasswordInput
                      classNames={mono}
                      label={t('backups.sync.identity.passphrase')}
                      description={t('backups.create.passphrase.description', { max: maxPassphraseBytes })}
                      autoComplete="new-password"
                      disabled={locked}
                      value={passphrase}
                      error={passphraseErr}
                      onChange={(event) => setPassphrase(event.currentTarget.value)}
                    />
                    <PasswordInput
                      classNames={mono}
                      label={t('backups.sync.identity.passphraseConfirm')}
                      autoComplete="new-password"
                      disabled={locked}
                      value={passphraseConfirm}
                      error={confirmErr}
                      onChange={(event) => setPassphraseConfirm(event.currentTarget.value)}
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
                          <Button color="green" loading={busy === 'enable'} disabled={locked || !ready} onClick={enable}>
                            {t('backups.sync.enable')}
                          </Button>
                        </Group>
                      </Stack>
              )}
              {!status.enabled && !canExportSecrets && <Text size="sm" c="dimmed">{t('backups.sync.noExportSecrets')}</Text>}
            </Stack>
          );
        }}
      </Loaded>
    </Paper>
  );
}
