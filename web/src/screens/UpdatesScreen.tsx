import { AccordionChevron, Alert, Badge, Box, Button, Collapse, Group, List, Modal, Paper, Progress, Stack, Table, Text, Title, UnstyledButton } from '@mantine/core';
import { useState, type ReactNode } from 'react';
import { reportError, type ApiClient } from '../api';
import { bytes } from '../format';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { FailedUpdate, Session, UpdateDeployment, UpdateDownloadEstimate, UpdateProgress, UpdateStatus } from '../types';
import { useVisiblePoll, type Resource } from '../useResource';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';

interface UpdatesScreenProps {
  api: ApiClient;
  session: Session;
  update: Resource<UpdateStatus | undefined>;
  onSessionLost(): void;
}

const applyCapability = 'configuration.apply';

type UpdateAction = 'check' | 'stage' | 'rollback' | 'reboot';

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <Table.Tr><Table.Th scope="row">{label}</Table.Th><Table.Td>{children}</Table.Td></Table.Tr>;
}

function Facts({ children }: { children: ReactNode }) {
  return <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0}><Table.Tbody>{children}</Table.Tbody></Table>;
}

function formatWhen(iso: string | undefined, timeZone: string): string {
  if (!iso) return '—';
  const formatted = formatTimestamp(iso, timeZone);
  return formatted === '—' ? iso : formatted;
}

function shortDigest(digest?: string): string {
  if (!digest) return '—';
  return digest.length > 24 ? `${digest.slice(0, 19)}…` : digest;
}

const fallbackStateMeta: Record<UpdateStatus['state'], { color: string; label: string }> = {
  unchecked: { color: 'gray', label: t('updates.state.unchecked') },
  up_to_date: { color: 'green', label: t('updates.state.up_to_date') },
  available: { color: 'orange', label: t('updates.state.available') },
  staged: { color: 'teal', label: t('updates.state.staged') },
  checking: { color: 'blue', label: t('updates.state.checking') },
  staging: { color: 'blue', label: t('updates.state.staging') },
  rolling_back: { color: 'yellow', label: t('updates.state.rolling_back') },
  error: { color: 'red', label: t('updates.state.error') },
  unsupported: { color: 'gray', label: t('updates.state.unsupported') },
};

// Show "Active" on the Running image card whenever a separate card below already owns the update state,
// so the running image never claims to be staged or downloading; fall back to the state label otherwise.
function runningBadge(status: UpdateStatus): { color: string; label: string } {
  const hasStagedCard = Boolean(status.staged || status.rebootNeeded);
  const hasAvailableCard = Boolean(status.available && !status.staged && !status.rollbackQueued);
  const hasRollbackCard = Boolean(status.rollback);
  if (
    (status.state === 'staged' && hasStagedCard)
    || status.state === 'staging'
    || (status.state === 'available' && hasAvailableCard)
    || (status.state === 'rolling_back' && hasRollbackCard)
    || (status.state === 'up_to_date' && status.failed?.place)
  ) {
    return { color: 'blue', label: t('updates.state.active') };
  }
  return fallbackStateMeta[status.state] ?? fallbackStateMeta.unsupported;
}

function DeploymentRows({ deployment }: { deployment: UpdateDeployment }) {
  const timeZone = useTimeZone();
  return (
    <>
      {deployment.version && <Row label={t('updates.deployment.version')}><Text span ff="monospace" fw={600}>{deployment.version}</Text></Row>}
      {deployment.image && <Row label={t('updates.deployment.image')}><Text span ff="monospace" size="sm">{deployment.image}</Text></Row>}
      {deployment.digest && <Row label={t('updates.deployment.digest')}><Text span ff="monospace" size="sm" title={deployment.digest}>{shortDigest(deployment.digest)}</Text></Row>}
      {deployment.timestamp && <Row label={t('updates.deployment.built')}>{formatWhen(deployment.timestamp, timeZone)}</Row>}
      {deployment.signature && (
        <Row label={t('updates.deployment.signature')}>
          <Badge size="xs" variant="light" color={deployment.signature === 'containerPolicy' ? 'green' : 'gray'} className="plain-badge">
            {deployment.signature === 'containerPolicy' ? t('updates.deployment.verified') : deployment.signature}
          </Badge>
        </Row>
      )}
    </>
  );
}

function formatDownloadEstimate(estimate: UpdateDownloadEstimate): string {
  if (estimate.downloadLayers === 0 && estimate.downloadBytes === 0) {
    return estimate.totalLayers
      ? t('updates.download.metadataCached', { count: estimate.totalLayers })
      : t('updates.download.metadata');
  }
  const layerPart = estimate.totalLayers
    ? t('updates.layersOf', { done: estimate.downloadLayers, total: estimate.totalLayers, count: estimate.totalLayers })
    : t('updates.download.layers', { count: estimate.downloadLayers });
  const fullImagePart = estimate.totalBytes && estimate.totalBytes > estimate.downloadBytes
    ? `; ${t('updates.download.fullImage', { size: bytes(estimate.totalBytes) })}`
    : '';
  return `${bytes(estimate.downloadBytes)} (${layerPart}${fullImagePart})`;
}

const progressPhases: Record<string, { badge: string; title: string; fallbackDetail: string }> = {
  starting: { badge: t('updates.phase.starting.badge'), title: t('updates.phase.starting.title'), fallbackDetail: t('updates.phase.starting.detail') },
  pulling: { badge: t('updates.phase.pulling.badge'), title: t('updates.phase.pulling.title'), fallbackDetail: t('updates.phase.pulling.detail') },
  importing: { badge: t('updates.phase.importing.badge'), title: t('updates.phase.importing.title'), fallbackDetail: t('updates.phase.importing.detail') },
  staging: { badge: t('updates.phase.staging.badge'), title: t('updates.phase.staging.title'), fallbackDetail: t('updates.phase.staging.detail') },
};

function clampPercent(done: number, total: number): number {
  return Math.min(100, Math.max(0, Math.round((done / total) * 100)));
}

function phaseMeta(progress?: UpdateProgress): { badge: string; title: string; fallbackDetail: string } {
  const known = progress?.phase
    ? (Object.hasOwn(progressPhases, progress.phase) ? progressPhases[progress.phase] : undefined)
    : progressPhases.starting;
  if (known) return known;
  return {
    badge: t('updates.phase.pulling.badge'),
    title: progress?.description || t('updates.state.staging'),
    fallbackDetail: t('updates.phase.working'),
  };
}

function UpdateProgressPanel({ progress }: { progress?: UpdateProgress }) {
  const meta = phaseMeta(progress);
  const bytesTotal = progress?.bytesTotal ?? 0;
  const bytesDone = progress?.bytes ?? 0;
  const stepsTotal = progress?.stepsTotal ?? 0;
  const stepsDone = progress?.steps ?? 0;
  const stepsCached = progress?.stepsCached ?? 0;

  let pct: number | null = null;
  let detail = meta.fallbackDetail;

  if (bytesTotal > 0) {
    pct = clampPercent(bytesDone, bytesTotal);
    const parts = [t('updates.progress.bytes', { done: bytes(bytesDone), total: bytes(bytesTotal) })];
    if (stepsTotal > 0) {
      parts.push(`${t('updates.layersOf', { done: stepsDone, total: stepsTotal, count: stepsTotal })}${stepsCached > 0 ? ` (${t('updates.progress.cached', { count: stepsCached })})` : ''}`);
    }
    detail = parts.join(' · ');
  } else if (stepsTotal > 1) {
    pct = clampPercent(stepsDone, stepsTotal);
    detail = t('updates.progress.steps', { done: stepsDone, total: stepsTotal });
  }

  return (
    <Stack gap={6}>
      <Group justify="space-between" gap="xs" wrap="nowrap">
        <Text size="sm" fw={500} role="status">{meta.title}</Text>
        {pct !== null && <Text size="sm" fw={600} className="tabular">{pct}%</Text>}
      </Group>
      {pct !== null ? (
        <Progress value={pct} size="md" aria-label={meta.title} />
      ) : (
        <Progress.Root size="md">
          <Progress.Section value={100} animated withAria={false} role="progressbar" aria-label={meta.title} aria-valuetext={t('updates.progress.inProgress')} />
        </Progress.Root>
      )}
      <Text size="xs" c="dimmed" className="tabular">{detail}</Text>
    </Stack>
  );
}

function DeploymentSection({
  id,
  title,
  badgeColor,
  badgeVariant,
  badgeLabel,
  deployment,
  extraRows,
  extra,
  note,
  action,
  collapsible,
}: {
  id: string;
  title: string;
  badgeColor: string;
  badgeVariant: 'filled' | 'light';
  badgeLabel: string;
  deployment?: UpdateDeployment;
  extraRows?: ReactNode;
  extra?: ReactNode;
  note?: string;
  action?: ReactNode;
  /** collapsible starts the section closed: its title opens it, and its badge stays in view. */
  collapsible?: boolean;
}) {
  const [open, setOpen] = useState(!collapsible);
  const body = `${id}-body`;
  const content = <DeploymentContent deployment={deployment} extraRows={extraRows} extra={extra} note={note} action={action} />;
  return (
    <Paper component="section" withBorder p="md" aria-labelledby={id}>
      <Group justify="space-between" mb={collapsible ? 0 : 'sm'}>
        <Title order={3} size="h5" id={id}>
          {collapsible ? (
            <UnstyledButton className="section-toggle" aria-expanded={open} aria-controls={body} onClick={() => setOpen((o) => !o)}>
              <AccordionChevron aria-hidden />
              <span>{title}</span>
            </UnstyledButton>
          ) : (
            title
          )}
        </Title>
        <Badge color={badgeColor} variant={badgeVariant}>{badgeLabel}</Badge>
      </Group>
      {collapsible ? (
        <Collapse expanded={open} id={body}>
          <Box pt="sm">{content}</Box>
        </Collapse>
      ) : (
        content
      )}
    </Paper>
  );
}

function DeploymentContent({ deployment, extraRows, extra, note, action }: { deployment?: UpdateDeployment; extraRows?: ReactNode; extra?: ReactNode; note?: string; action?: ReactNode }) {
  return (
    <Stack gap="sm">
      {(deployment || extraRows) && (
        <Facts>
          {deployment && <DeploymentRows deployment={deployment} />}
          {extraRows}
        </Facts>
      )}
      {extra}
      {note && <Text size="sm" c="dimmed">{note}</Text>}
      {action && <Group>{action}</Group>}
    </Stack>
  );
}

// FailedSection is the last update that did not pass its check. It starts closed once its image is no longer on offer.
function FailedSection({ failed, canReadLogs, action }: { failed: FailedUpdate; canReadLogs: boolean; action?: ReactNode }) {
  const timeZone = useTimeZone();
  const reason = engineText(failed.reason);
  // Nothing failed as far as the box knows, and somebody may have wanted it: a warning, as its notification is.
  const left = failed.reason?.key === 'update.why.left';
  const found = (Array.isArray(failed.found) ? failed.found : []).map(engineText).filter(Boolean);
  return (
    <DeploymentSection
      key={failed.place ? 'offered' : 'past'}
      id="updates-failed"
      collapsible={!failed.place}
      title={failed.reverted ? t('updates.failed.undoneTitle') : t('updates.failed.title')}
      badgeColor={left ? 'orange' : 'red'}
      badgeVariant={left ? 'filled' : 'light'}
      badgeLabel={left ? t('updates.failed.leftBadge') : t('updates.failed.badge')}
      deployment={{ version: failed.version, digest: failed.digest }}
      extraRows={
        <>
          {failed.booted && <Row label={t('updates.failed.booted')}>{formatWhen(failed.booted, timeZone)}</Row>}
          {failed.reverted && failed.at && <Row label={t('updates.failed.at')}>{formatWhen(failed.at, timeZone)}</Row>}
        </>
      }
      extra={(reason || found.length > 0) && (
        <Stack gap="xs">
          {reason && <Text size="sm" className="notification-detail">{reason}</Text>}
          {found.length > 0 && (
            <div>
              <Text size="sm">{t('updates.failed.found')}</Text>
              <List size="sm">{found.map((text, index) => <List.Item key={index}>{text}</List.Item>)}</List>
            </div>
          )}
        </Stack>
      )}
      note={[
        failed.reverted ? t('updates.failed.undoneNote') : failed.place === 'booted' ? t('updates.failed.staysNote') : '',
        failed.booted && canReadLogs ? t('updates.failed.logs') : '',
        action ? t('updates.failed.againNote') : '',
      ].filter(Boolean).join(' ')}
      action={action}
    />
  );
}

function bootedIdentity(status?: UpdateStatus): string {
  const b = status?.booted;
  return b ? `${b.digest ?? ''}|${b.version ?? ''}` : '';
}

// retryOf is the way to the failed image once more: it is on the disk still, or is what an update gets. There is none while
// another is staged, which a rollback would discard.
function retryOf(status: UpdateStatus): 'rollback' | 'stage' | undefined {
  if (status.staged) return undefined;
  return status.failed?.place === 'rollback' ? 'rollback' : status.failed?.place === 'available' ? 'stage' : undefined;
}

export function UpdatesScreen({ api, session, update, onSessionLost }: UpdatesScreenProps) {
  const timeZone = useTimeZone();
  const canManage = session.capabilities.includes(applyCapability);
  const [busy, setBusy] = useState<UpdateAction | null>(null);
  const [actionError, setActionError] = useState('');
  const [rebootedFrom, setRebootedFrom] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmKind, setConfirmKind] = useState<'reboot' | 'rollback'>('reboot');

  const currentBooted = bootedIdentity(update.data);
  if (rebootedFrom !== null && currentBooted !== '' && currentBooted !== rebootedFrom) {
    setRebootedFrom(null);
  }
  const rebooting = rebootedFrom !== null;

  function openConfirm(kind: 'reboot' | 'rollback') {
    setConfirmKind(kind);
    setConfirmOpen(true);
  }
  const activeOp = update.data?.state === 'staging' || update.data?.state === 'checking' || update.data?.state === 'rolling_back';
  // Poll every 1.5 s while staging so download progress updates smoothly, and every 3 s for check/rollback.
  const pollMs = update.data?.state === 'staging' ? 1_500 : 3_000;
  useVisiblePoll(update.refresh, pollMs, activeOp && !rebooting);

  async function runAction(kind: UpdateAction, retry = false) {
    setBusy(kind);
    setActionError('');
    try {
      // Somebody else may have tried it again or staged another since this page read the status: a second rollback takes
      // the first back, and discards what is staged.
      if (retry && retryOf(await api.updateStatus()) !== kind) {
        setActionError(t('updates.failed.changed'));
        await update.reload();
        return;
      }
      if (kind === 'check') await api.checkUpdate();
      else if (kind === 'stage') await api.stageUpdate();
      else if (kind === 'rollback') await api.rollbackUpdate();
      else {
        await api.rebootSystem();
        setRebootedFrom(currentBooted);
        return;
      }
      await update.reload();
    } catch (error) {
      reportError(error, onSessionLost, setActionError);
      void update.reload();
    } finally {
      setBusy(null);
    }
  }

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('page.system.updates')}</Title>
          <Text c="dimmed">{t('updates.intro')}</Text>
        </div>
        {canManage && (
          <Button
            variant="default"
            loading={busy === 'check'}
            disabled={busy !== null || activeOp || rebooting}
            onClick={() => void runAction('check')}
          >
            {t('updates.check')}
          </Button>
        )}
      </Group>

      {actionError && <SaveAlert title={t('updates.actionFailed')}>{actionError}</SaveAlert>}
      {rebooting && (
        <Alert color="teal" role="status" title={t('updates.rebooting.title')}>
          {t('updates.rebooting.text')}
        </Alert>
      )}
      {!canManage && (
        <Alert color="blue" variant="light" role="status" title={t('updates.readOnly.title')}>
          {t('updates.readOnly.text')}
        </Alert>
      )}

      <Loaded resource={update} what={t('updates.what')}>
        {(status) => {
          if (!status) return null;
          const badge = runningBadge(status);
          const inProgress = busy !== null || activeOp;

          if (!status.supported) {
            return (
              <Paper component="section" withBorder p="md" aria-labelledby="updates-unsupported">
                <Stack gap="xs">
                  <Group justify="space-between">
                    <Title order={3} size="h5" id="updates-unsupported">{t('updates.unsupported.title')}</Title>
                    <Badge color="gray" variant="light">{badge.label}</Badge>
                  </Group>
                  <Text size="sm" c="dimmed">
                    {t('updates.unsupported.text')}
                  </Text>
                  {status.checkedAt && <Text size="xs" c="dimmed" className="tabular">{t('updates.lastCheckedAt', { time: formatWhen(status.checkedAt, timeZone) })}</Text>}
                </Stack>
              </Paper>
            );
          }

          const pendingDeployment = status.staged ?? (status.rollbackQueued ? status.rollback : undefined);
          const showAvailableCard = Boolean(status.available && !status.staged && !status.rollbackQueued);
          const failed = status.failed;
          const again = retryOf(status);
          const stagedAgain = failed?.place === 'staged' && !status.staged;
          const queuedBack = Boolean(status.rollbackQueued && !status.staged && !stagedAgain);
          const stageBadge = phaseMeta(status.progress).badge;
          const errorText = status.state === 'error' && status.error ? engineText(status.error) : '';

          return (
            <Stack>
              {errorText && (
                <Alert color="orange" role="alert" title={t('updates.checkError')}>
                  {errorText}
                </Alert>
              )}

              <Paper component="section" withBorder p="md" aria-labelledby="updates-current">
                <Group justify="space-between" mb="sm">
                  <Title order={3} size="h5" id="updates-current">{t('updates.running')}</Title>
                  <Badge color={badge.color} variant="light">
                    {badge.label}
                  </Badge>
                </Group>
                <Facts>
                  {status.booted && <DeploymentRows deployment={status.booted} />}
                  <Row label={t('updates.lastChecked')}>{formatWhen(status.checkedAt, timeZone)}</Row>
                </Facts>
              </Paper>

              {(status.staged || status.rebootNeeded) && (
                <DeploymentSection
                  id="updates-staged"
                  title={queuedBack ? t('updates.staged.rollbackTitle') : t('updates.staged.title')}
                  badgeColor="teal"
                  badgeVariant="filled"
                  badgeLabel={t('updates.staged.badge')}
                  deployment={pendingDeployment}
                  note={
                    queuedBack
                      ? t('updates.staged.rollbackNote')
                      : failed?.place === 'staged' ? t('updates.staged.againNote') : t('updates.staged.note')
                  }
                  action={
                    canManage ? (
                      <Button
                        color="teal"
                        loading={busy === 'reboot'}
                        disabled={inProgress || rebooting}
                        onClick={() => openConfirm('reboot')}
                      >
                        {t('updates.staged.reboot')}
                      </Button>
                    ) : undefined
                  }
                />
              )}

              {showAvailableCard && (
                <DeploymentSection
                  id="updates-available"
                  title={t('updates.available.title')}
                  badgeColor={status.state === 'staging' ? 'blue' : 'orange'}
                  badgeVariant="filled"
                  badgeLabel={status.state === 'staging' ? stageBadge : t('updates.available.badge')}
                  deployment={status.available}
                  extraRows={status.download ? (
                    <Row label={t('updates.available.size')}>
                      <Text span size="sm" className="tabular">{formatDownloadEstimate(status.download)}</Text>
                    </Row>
                  ) : undefined}
                  extra={status.state === 'staging' ? <UpdateProgressPanel progress={status.progress} /> : undefined}
                  note={t('updates.available.note')}
                  action={
                    canManage ? (
                      <Button
                        loading={busy === 'stage' || status.state === 'staging'}
                        disabled={inProgress || rebooting}
                        onClick={() => void runAction('stage')}
                      >
                        {t('updates.available.stage')}
                      </Button>
                    ) : undefined
                  }
                />
              )}

              {failed && (
                <FailedSection
                  failed={failed}
                  canReadLogs={session.capabilities.includes('logs.read')}
                  action={
                    canManage && again ? (
                      <Button
                        variant="default"
                        loading={busy === again || (again === 'stage' && status.state === 'staging') || (again === 'rollback' && status.state === 'rolling_back')}
                        disabled={inProgress || rebooting}
                        onClick={() => void runAction(again, true)}
                      >
                        {t('updates.failed.again')}
                      </Button>
                    ) : undefined
                  }
                />
              )}

              {status.state === 'staging' && !showAvailableCard && (
                <DeploymentSection
                  id="updates-progress"
                  title={t('updates.progress.title')}
                  badgeColor="blue"
                  badgeVariant="filled"
                  badgeLabel={stageBadge}
                  extra={<UpdateProgressPanel progress={status.progress} />}
                />
              )}

              {status.rollback && failed?.place !== 'rollback' && !stagedAgain && (
                <DeploymentSection
                  // A new previous image, after a reboot, starts collapsed again.
                  key={status.rollback.digest ?? status.rollback.version}
                  id="updates-rollback"
                  collapsible
                  title={t('updates.rollback.title')}
                  badgeColor={status.state === 'rolling_back' ? 'yellow' : 'gray'}
                  badgeVariant="light"
                  badgeLabel={status.state === 'rolling_back' ? t('updates.state.rolling_back') : status.rollbackQueued ? t('updates.rollback.queued') : t('updates.rollback.retained')}
                  deployment={status.rollback}
                  action={
                    canManage && !status.rollbackQueued ? (
                      <Button
                        variant="light"
                        color="orange"
                        loading={busy === 'rollback' || status.state === 'rolling_back'}
                        disabled={inProgress || rebooting}
                        onClick={() => openConfirm('rollback')}
                      >
                        {t('updates.rollback.action')}
                      </Button>
                    ) : undefined
                  }
                />
              )}
            </Stack>
          );
        }}
      </Loaded>

      {/* The dialog stays open, locked, until the engine has answered. */}
      <Modal
        opened={confirmOpen}
        onClose={() => { if (busy === null) setConfirmOpen(false); }}
        title={confirmKind === 'reboot' ? t('updates.confirm.rebootTitle') : t('updates.confirm.rollbackTitle')}
        centered
        lockScroll={false}
        closeOnEscape={busy === null}
        closeOnClickOutside={busy === null}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy !== null }}
      >
        <Stack>
          <Text size="sm">
            {confirmKind === 'reboot'
              ? t('updates.confirm.rebootText')
              : t('updates.confirm.rollbackText')}
          </Text>
          <Group justify="flex-end">
            <Button variant="default" disabled={busy !== null} onClick={() => setConfirmOpen(false)}>{t('common.cancel')}</Button>
            <Button
              color={confirmKind === 'reboot' ? 'teal' : 'orange'}
              loading={busy === confirmKind}
              disabled={busy !== null && busy !== confirmKind}
              onClick={() => void runAction(confirmKind).finally(() => setConfirmOpen(false))}
            >
              {confirmKind === 'reboot' ? t('updates.confirm.reboot') : t('updates.confirm.rollback')}
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
