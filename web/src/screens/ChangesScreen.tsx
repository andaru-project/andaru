import { Alert, Anchor, Badge, Button, Code, Group, List, Loader, Paper, Radio, ScrollArea, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError, withoutAnswer } from '../api';
import { engineText, t } from '../i18n';
import { clock, describe, differences, fieldChanges, liveApply, newer, referenceNames, resolveReferences, stateLabels, useCountdown, useSecondsLeft, type ChangeState } from '../changes';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Finding, Session, VersionInfo } from '../types';
import { useResource } from '../useResource';
import { HistoryRetentionPanel } from './HistoryRetentionPanel';
import { ReloadButton } from './ReloadButton';

interface ChangesScreenProps {
  api: ApiClient;
  session: Session;
  state: ChangeState | undefined;
  stateError: string;
  connected: boolean;
  onChanged(): void;
  onSessionLost(): void;
}

// compact shows one field's value on a line, as JSON: an empty string and the text "5" stay tellable from nothing and 5.
function compact(value: unknown) {
  return JSON.stringify(value);
}

function pretty(value: unknown) {
  return value === undefined ? '' : JSON.stringify(value, null, 2);
}

function FindingsList({ findings }: { findings: Finding[] }) {
  return <List size="sm">{findings.map((finding, index) => <List.Item key={index}>{finding.message}{finding.path && <> <Code>{finding.path}</Code></>}</List.Item>)}</List>;
}

// Refusal is why the last press of Apply applied nothing, as far as this page knows.
interface Refusal {
  version: string;
  // lost says that no answer came, or none that can be read: an apply newer than lastApply then answers in its place.
  lost: boolean;
  lastApply: string;
  // message is empty when the findings say it all.
  message: string;
  findings: Finding[];
  // standby says the engine refused because this node is a standby: the message links to its role.
  standby: boolean;
}

// RefusalAlert stands by the Apply button: the page is long, and its top is out of sight there. It takes the focus,
// which the button lost while it was disabled, unless the person took it elsewhere meanwhile.
function RefusalAlert({ refusal, canChangeRole, button }: { refusal: Refusal; canChangeRole: boolean; button: RefObject<HTMLButtonElement | null> }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (document.activeElement !== document.body && document.activeElement !== button.current) return;
    ref.current?.scrollIntoView?.({ block: 'nearest' });
    ref.current?.focus();
  }, [button]);
  return (
    <Alert ref={ref} tabIndex={-1} color="red" role="alert" title={refusal.lost ? t('changes.applyLost.title') : t('changes.notApplied', { version: refusal.version })}>
      <Stack gap="xs">
        {refusal.message && <Text size="sm">{refusal.message}{refusal.standby && canChangeRole && <>{' '}<Anchor component={Link} to="/system/backups" inherit>{t('changes.standby.openRole')}</Anchor></>}</Text>}
        {refusal.findings.length > 0 && <FindingsList findings={refusal.findings} />}
      </Stack>
    </Alert>
  );
}

export function ChangesScreen({ api, session, state, stateError, connected, onChanged, onSessionLost }: ChangesScreenProps) {
  const timeZone = useTimeZone();
  const canApply = session.capabilities.includes('configuration.apply');
  // The role is changed on System › Backups, with backups.create.
  const canChangeRole = session.capabilities.includes('backups.create');
  const canConfirm = session.capabilities.includes('configuration.confirm');
  const live = state ? liveApply(state.applies) : null;
  const latest = state?.applies.items[0];
  const [confirmWindow, setConfirmWindow] = useState('120');
  const [busy, setBusy] = useState('');
  // applying is the saved version this tab's apply request sent, while it runs: a reload meanwhile reviews another.
  const [applying, setApplying] = useState('');
  const [message, setMessage] = useState('');
  const applyButton = useRef<HTMLButtonElement>(null);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const remaining = useCountdown(state?.windowEnd);
  const over = useSecondsLeft(state?.windowEnd) === 0; // the engine confirms nothing after that

  // The review reads its own live and head versions and keeps them until reloaded, so a save made
  // meanwhile never swaps what Apply sends.
  const load = useCallback(async () => {
    const [applies, first] = await Promise.all([api.listApplies(), api.versions(100)]);
    const liveAtLoad = liveApply(applies);
    const liveSaved = liveAtLoad?.savedVersion ?? '0';
    // The newest apply the review saw, and the live one: live moved in the shell's change state makes the review stale;
    // an apply that failed or was rolled back to it left live as the review read it.
    const reviewed = first.items[0]?.id ?? '0';
    const base = { lastApply: applies.items[0]?.id ?? '0', liveId: applies.pointers.live ?? '', reviewed };
    if (!applies.unapplied) return { ...base, unapplied: false, changes: null };
    // A standby configuration runs, which no saved version describes: nothing to tell the saved one's difference from.
    if (liveAtLoad?.standby) return { ...base, unapplied: true, changes: { baseline: null, preview: await api.previewNetwork(reviewed), versions: [] } };
    const saved: VersionInfo[] = [];
    let page = first;
    collect: for (;;) {
      for (const info of page.items) {
        if (!newer(info.id, liveSaved)) break collect;
        saved.push(info);
      }
      if (!page.nextBefore) break;
      page = await api.versions(100, page.nextBefore);
    }
    if (saved.length === 0) return { ...base, unapplied: applies.unapplied, changes: null };
    // shortcut: one request per saved version since the live one; a server-side difference (spec call 10) replaces it.
    const [baseline, preview, ...versions] = await Promise.all([api.version(liveSaved), api.previewNetwork(reviewed), ...saved.map((info) => api.version(info.id))]);
    return { ...base, unapplied: applies.unapplied, changes: { baseline, preview, versions } };
  }, [api]);
  const review = useResource(load, onSessionLost);
  const reloadReview = review.reload;
  const refreshReview = review.refresh;

  // A reload the user asks for starts over: old answers no longer describe the review.
  const asked = { loading: review.loading, reload: () => {
    setMessage('');
    setRefusal(null);
    onChanged();
    return reloadReview();
  } };

  const reconnect = useCallback(() => {
    setMessage('');
    setRefusal(null);
    refreshReview();
  }, [refreshReview]);

  const wasConnected = useRef(connected);
  useEffect(() => {
    if (connected && !wasConnected.current) reconnect();
    wasConnected.current = connected;
  }, [connected, reconnect]);

  async function apply(reviewed: string) {
    setBusy('apply');
    setApplying(reviewed);
    setMessage('');
    setRefusal(null);
    try {
      setMessage(describe(await api.apply(reviewed, Number(confirmWindow))));
      void reloadReview();
    } catch (error) {
      const { status = 0, code = '', findings = [] } = error instanceof ApiError ? error : {};
      const lost = !(error instanceof ApiError) || withoutAnswer(error);
      // The review may know an apply that the shell has not heard of yet; that one says nothing about this press.
      const seen = [latest?.id ?? '0', review.data?.lastApply ?? '0'];
      const refuse = (message: string) => setRefusal({ version: reviewed, lost, lastApply: newer(seen[1], seen[0]) ? seen[1] : seen[0], message: findings.length > 0 ? '' : message, findings, standby: status === 409 && code === 'STANDBY' });
      if (status === 412 && code === 'PRECONDITION_FAILED') {
        refuse(t('changes.reviewOutdated'));
        void reloadReview();
      } else if (lost) {
        refuse(t('changes.applyLost.text'));
      } else {
        reportError(error, onSessionLost, refuse);
      }
    } finally {
      setBusy('');
      setApplying('');
      onChanged();
    }
  }

  async function finish(id: string, action: 'confirmation' | 'rollback') {
    setBusy(action);
    setMessage('');
    setRefusal(null);
    try {
      setMessage(describe(await api.finishApply(id, action)));
    } catch (error) {
      reportError(error, onSessionLost, setMessage);
    } finally {
      setBusy('');
      onChanged();
      void reloadReview();
    }
  }

  if (!state) return stateError ? <Stack><Title order={2}>{t('page.changes')}</Title><Alert color="red" role="alert" title={t('changes.requestFailed')}>{stateError}</Alert></Stack> : <Loader aria-label={t('changes.loading')} />;

  const detail = review.data;
  const changes = detail?.changes;
  // Stale only when the shell has seen something newer than the review; a review newer than the
  // shell's last read (another session applied meanwhile) is not stale. Live moves with a newer apply, or with a
  // rollback of the one the review saw.
  const liveMoved = Boolean(detail) && !newer(detail?.lastApply ?? '0', latest?.id ?? '0') && (state.applies.pointers.live ?? '') !== detail?.liveId;
  const stale = !detail ? '' : newer(state.head, detail.reviewed) ? t('changes.stale.newVersion', { version: state.head }) : state.applies.unapplied && !detail.unapplied ? t('changes.stale.unapplied', { version: state.head }) : liveMoved ? t('changes.stale.live') : '';
  const changed = changes?.baseline ? differences(changes.baseline.value, changes.versions[0].value, changes.versions.flatMap((version) => version.changes)) : [];
  const names = changes?.baseline ? referenceNames(changes.baseline.value, changes.versions[0].value) : new Map<string, string>();
  const applyShown = detail && changes;
  const answered = refusal?.lost && newer(latest?.id ?? '0', refusal.lastApply);
  const refusalAlert = refusal && !answered && <RefusalAlert refusal={refusal} canChangeRole={canChangeRole} button={applyButton} />;
  const errors = changes?.preview.findings.filter((finding) => finding.severity === 'error') ?? [];
  const warnings = changes?.preview.findings.filter((finding) => finding.severity === 'warning') ?? [];
  const inFlight = latest?.state === 'awaiting_confirmation' || latest?.state === 'activating';
  const latestReason = latest?.reason ? engineText(latest.reason) : '';
  const deadline = latest?.deadline ? clock(latest.deadline, timeZone) : t('changes.itsDeadline');

  return (
    <Stack>
      <div><Title order={2}>{t('page.changes')}</Title><Text c="dimmed">{t('changes.description')}</Text></div>
      {stateError && connected && <Alert color="red" role="alert" title={t('changes.requestFailed')}>{stateError}</Alert>}
      {/* One notice for both, so that its button, and the focus on it, stays when a reload turns one into the other. */}
      {(review.error ? connected || !detail : stale) && (
        <Alert color={review.error ? 'red' : 'yellow'} role={review.error ? 'alert' : 'status'} title={review.error ? t('changes.reviewFailed') : stale}>
          <Stack gap="xs" align="flex-start">
            {review.error && <Text size="sm">{review.error}</Text>}
            <ReloadButton resource={asked} />
          </Stack>
        </Alert>
      )}
      {message && <Alert color="blue" role="status">{message}</Alert>}
      {!applyShown && refusalAlert}
      {!canApply && <Alert color="gray" role="status">{t('changes.reviewOnly')}</Alert>}

      {busy === 'apply' && <Alert color="blue" role="status" title={t('changes.applying.title')}><Group><Loader size="sm" /><Text size="sm">{t('changes.applying.text', { version: applying })}</Text></Group></Alert>}
      {latest?.state === 'awaiting_confirmation' && (
        <Alert color={connected ? 'orange' : 'red'} title={connected ? t('changes.state.awaiting_confirmation') : t('changes.connectionLost')}>
          <Stack gap="xs">
            <Text size="sm">{connected
              ? t('changes.awaiting.live', { id: latest.id, version: latest.savedVersion, deadline: remaining ? t('changes.awaiting.deadlineLeft', { deadline, remaining }) : deadline })
              : t('changes.awaiting.lost', { deadline })}</Text>
            <Group>
              {canConfirm && <Button size="xs" loading={busy === 'confirmation'} disabled={Boolean(busy) || over} onClick={() => void finish(latest.id, 'confirmation')}>{t('pending.confirm')}</Button>}
              {canApply && <Button size="xs" color="red" variant="default" loading={busy === 'rollback'} disabled={Boolean(busy)} onClick={() => void finish(latest.id, 'rollback')}>{t('pending.rollBack')}</Button>}
            </Group>
          </Stack>
        </Alert>
      )}
      {latest?.state === 'activating' && (latest.savedVersion !== applying || latestReason) && <Alert color="blue" role="status" title={t('changes.state.activating')}>{t('changes.activating', { version: latest.savedVersion })}{latestReason && ` ${latestReason}`}</Alert>}
      {(latest?.state === 'failed' || latest?.state === 'rolled_back') && <Alert color="red" role="status" title={latest.state === 'failed' ? t('pending.failed') : t('pending.rolledBack')}>{t('changes.applyOf', { id: latest.id, version: latest.savedVersion })}{latestReason && ` ${latestReason}`}</Alert>}
      {latest?.state === 'confirmed' && latest.id === live?.id && !state.applies.unapplied && <Alert color="green" role="status" title={t('changes.state.confirmed')}>{t('changes.confirmedText', { id: latest.id, version: latest.savedVersion })}</Alert>}

      {live?.standby && <Alert color="yellow" role="status" title={t('changes.standby.live.title')}>{t('changes.standby.live.text', { id: live.id, version: live.savedVersion })}</Alert>}
      <Paper withBorder p="md">
        <Title order={3} size="h4">{t('changes.live.title')}</Title>
        {live ? <Text>{t('changes.live.text', { id: live.id, version: live.savedVersion, state: stateLabels[live.state] })}</Text> : <Text>{t('changes.live.none')}</Text>}
      </Paper>

      {(detail || review.loading) && (
        <Paper withBorder p="md">
          <Stack>
            <Title order={3} size="h4">{t('changes.review.title')}</Title>
            {!detail ? <Loader aria-label={t('changes.review.loading')} /> : !changes ? (!(review.error && connected) && <Text role="status">{t('changes.review.nothing')}</Text>) : !changes.baseline ? <Text role="status">{t('changes.review.standby', { version: detail.reviewed })}</Text> : (
              <>
                <Stack gap="xs">{changes.versions.map((version) => <div key={version.id}><Text fw={600} className="tabular">{t('changes.review.version', { version: version.id, actor: version.actor, time: formatTimestamp(version.createdAt, timeZone) })}</Text><Text size="sm" c="dimmed">{t('changes.review.objects', { count: version.changes.length })}</Text></div>)}</Stack>
                {changed.length === 0 ? <Text role="status">{t('changes.review.noDifference')}</Text> : changed.map((item) => (
                  <div key={`${item.collection} ${item.id}`} aria-label={t(`changes.kind.label.${item.kind}`, { label: item.label })}>
                    <Group gap="xs"><Badge variant="light" color="gray">{t(`changes.kind.${item.kind}`)}</Badge><Text fw={600}>{item.label}</Text><Text size="sm" c="dimmed">{item.collection}</Text></Group>
                    {item.kind === 'changed' ? (
                      <ScrollArea><Table withTableBorder className="data-table"><Table.Thead><Table.Tr><Table.Th>{t('changes.column.field')}</Table.Th><Table.Th>{t('changes.column.live')}</Table.Th><Table.Th>{t('changes.column.saved')}</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
                        {fieldChanges(item.before, item.after).map((change) => (
                          <Table.Tr key={change.field}>
                            <Table.Td data-label={t('changes.column.field')}><Text ff="monospace" size="sm">{change.field || t('changes.wholeValue')}</Text></Table.Td>
                            <Table.Td data-label={t('changes.column.live')}>{change.before === undefined ? <Text c="dimmed" size="sm">{t('changes.notSet')}</Text> : <Code className="diff-old">{compact(resolveReferences(change.before, names, item.collection, change.field))}</Code>}</Table.Td>
                            <Table.Td data-label={t('changes.column.saved')}>{change.after === undefined ? <Text c="dimmed" size="sm">{t('changes.notSet')}</Text> : <Code className="diff-new">{compact(resolveReferences(change.after, names, item.collection, change.field))}</Code>}</Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody></Table></ScrollArea>
                    ) : <Code block className={item.kind === 'created' ? 'diff-new' : 'diff-old'}>{pretty(resolveReferences(item.kind === 'created' ? item.after : item.before, names, item.collection))}</Code>}
                  </div>
                ))}
              </>
            )}
          </Stack>
        </Paper>
      )}

      {applyShown && (
        <Paper withBorder p="md">
          <Stack>
            <Title order={3} size="h4">{t('changes.preview.title')}</Title>
            {changes.preview.findings.length === 0 && !(refusalAlert && refusal.version === detail.reviewed) && <Text>{t('changes.preview.clean', { version: detail.reviewed })}</Text>}
            {errors.length > 0 && <Alert color="red" role="alert" title={t('changes.preview.errors')}><FindingsList findings={errors} /></Alert>}
            {warnings.length > 0 && <Alert color="yellow" title={t('changes.preview.warnings')}><FindingsList findings={warnings} /></Alert>}
            {refusalAlert}
            {canApply && (
              <Group align="flex-end">
                <Radio.Group label={t('changes.confirmWindow')} value={confirmWindow} onChange={setConfirmWindow}>
                  <Group mt="xs">{['60', '120', '300'].map((seconds) => <Radio key={seconds} value={seconds} label={t('changes.seconds', { count: Number(seconds) })} />)}</Group>
                </Radio.Group>
                <Button ref={applyButton} disabled={!changes.preview.realizable || inFlight || Boolean(busy) || review.loading || Boolean(stale) || Boolean(review.error)} onClick={() => void apply(detail.reviewed)}>{t('changes.apply', { version: detail.reviewed })}</Button>
              </Group>
            )}
          </Stack>
        </Paper>
      )}

      <Paper withBorder p="md">
        <Title order={3} size="h4" mb="sm">{t('changes.history.title')}</Title>
        {state.applies.items.length === 0 ? <Text>{t('changes.history.none')}</Text> : (
          <ScrollArea><Table className="data-table" striped aria-label={t('changes.history.label')}><Table.Thead><Table.Tr><Table.Th>{t('changes.history.apply')}</Table.Th><Table.Th>{t('changes.history.state')}</Table.Th><Table.Th>{t('changes.history.savedVersion')}</Table.Th><Table.Th>{t('changes.history.time')}</Table.Th><Table.Th>{t('changes.history.reason')}</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
            {state.applies.items.slice(0, 20).map((item) => <Table.Tr key={item.id}><Table.Td data-label={t('changes.history.apply')} className="tabular">{item.id}</Table.Td><Table.Td data-label={t('changes.history.state')}>{stateLabels[item.state]}</Table.Td><Table.Td data-label={t('changes.history.savedVersion')} className="tabular">{item.savedVersion}</Table.Td><Table.Td data-label={t('changes.history.time')} className="tabular">{formatTimestamp(item.createdAt, timeZone)}</Table.Td><Table.Td data-label={t('changes.history.reason')}>{(item.reason && engineText(item.reason)) || '—'}</Table.Td></Table.Tr>)}
          </Table.Tbody></Table></ScrollArea>
        )}
      </Paper>

      <HistoryRetentionPanel api={api} canWrite={session.capabilities.includes('configuration.write')} onSaved={onChanged} onSessionLost={onSessionLost} />
    </Stack>
  );
}
