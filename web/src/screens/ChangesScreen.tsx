import { Alert, Anchor, Badge, Button, Code, Group, List, Loader, Paper, Radio, ScrollArea, Stack, Table, Text, Title, type ButtonProps } from '@mantine/core';
import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError, withoutAnswer } from '../api';
import { findingPlace } from '../findingPlace';
import { engineText, t } from '../i18n';
import { askedFor, clock, describe, differences, fieldChanges, liveApply, newer, referenceNames, resolveReferences, stateLabels, useCountdown, useSecondsLeft, type ChangeState, windowEnd } from '../changes';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Apply, Finding, Session, VersionInfo } from '../types';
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

// declaration is the version that was checked, whose objects the findings count.
function FindingsList({ findings, declaration, capabilities }: { findings: Finding[]; declaration?: Record<string, unknown>; capabilities: string[] }) {
  return (
    <List size="sm">
      {findings.map((finding, index) => {
        const place = findingPlace(finding, declaration, capabilities);
        return <List.Item key={index}>{finding.message}{place && <div>{place.to ? <Anchor component={Link} to={place.to} inherit>{place.text}</Anchor> : place.text}</div>}</List.Item>;
      })}
    </List>
  );
}

// Refusal is why the last press of Apply applied nothing, as far as this page knows.
interface Refusal {
  version: string;
  // lost says that no answer came, or none that can be read: an apply newer than lastApply then answers in its place.
  lost: boolean;
  lastApply: string;
  // shown is the newest apply that this page knew at the press.
  shown: string;
  // message is empty when the findings say it all.
  message: string;
  findings: Finding[];
  // declaration is the refused version, as read before the press: a reload may review another one meanwhile.
  declaration?: Record<string, unknown>;
  // standby says the engine refused because this node is a standby: the message links to its role.
  standby: boolean;
  // waits says the engine refused because another apply was in progress: no longer true once that one ended.
  waits: boolean;
}

// focusFree says that nobody took the focus elsewhere: the button that was pressed is disabled, or gone, and lost it.
const focusFree = () => document.activeElement === document.body || document.activeElement?.matches(':disabled') === true;

// useAnswerFocus shows what a press led to, and gives it the focus the button lost: the page is long, and its top may be
// out of sight of its buttons. It stays in view while the page above it is read again, until the person scrolls.
function useAnswerFocus<T extends HTMLElement>(may = true) {
  const ref = useRef<T>(null);
  const [takes] = useState(() => may && focusFree());
  const place = useRef<number>(undefined);
  const scrolled = useRef(false);
  useEffect(() => {
    // The second is for a notice that moves: the one it replaces held the focus until now.
    if (takes || (may && document.activeElement === document.body)) ref.current?.focus({ preventScroll: true });
    const events = ['wheel', 'touchmove', 'keydown'];
    const stop = () => { scrolled.current = true; };
    for (const event of events) window.addEventListener(event, stop, { passive: true });
    return () => { for (const event of events) window.removeEventListener(event, stop); };
  // eslint-disable-next-line react-hooks/exhaustive-deps -- only as it appears
  }, []);
  useEffect(() => {
    const element = ref.current;
    if (!element || element !== document.activeElement || scrolled.current) return;
    const now = Math.round(element.getBoundingClientRect().top + window.scrollY);
    if (now === place.current) return;
    place.current = now;
    element.scrollIntoView({ block: 'nearest' });
  });
  return { ref, takes };
}

// byApply marks Apply, the wait and what answers them.
const byApply = { 'data-by-apply': true };

// RefusalAlert stands by the Apply button. may is false when it moves while newer news appears, which takes the focus.
function RefusalAlert({ refusal, may, capabilities }: { refusal: Refusal; may: boolean; capabilities: string[] }) {
  const { ref } = useAnswerFocus<HTMLDivElement>(may);
  return (
    <Alert {...byApply} ref={ref} tabIndex={-1} color="red" role="alert" title={refusal.lost ? t('changes.applyLost.title') : t('changes.notApplied', { version: refusal.version })}>
      <Stack gap="xs">
        {/* The role is changed on System › Backups, with backups.create. */}
        {refusal.message && <Text size="sm">{refusal.message}{refusal.standby && capabilities.includes('backups.create') && <>{' '}<Anchor component={Link} to="/system/backups" inherit>{t('changes.standby.openRole')}</Anchor></>}</Text>}
        {refusal.findings.length > 0 && <FindingsList findings={refusal.findings} declaration={refusal.declaration} capabilities={capabilities} />}
      </Stack>
    </Alert>
  );
}

// EndAlert stands by the Apply button too, where the wait was: the apply that this page saw run was rolled back, or failed.
// wasHere says that the person was last at the wait or its answers (byApply), and not elsewhere on the page.
function EndAlert({ apply, wasHere }: { apply: Apply; wasHere(): boolean }) {
  const [may] = useState(wasHere);
  const { ref } = useAnswerFocus<HTMLDivElement>(may);
  const wanted = askedFor(apply);
  return <Alert {...byApply} ref={ref} tabIndex={-1} color={wanted ? 'blue' : 'red'} role={wanted ? 'status' : 'alert'} title={endTitle(apply)}>{[stayedLive(apply) ? '' : t('changes.notLive', { id: apply.id, version: apply.savedVersion }), apply.reason && engineText(apply.reason)].filter(Boolean).join(' ')}</Alert>;
}

// stayedLive says that nothing could be restored after the apply: what it applied stays live.
const stayedLive = (apply: Apply) => apply.reason?.key === 'generation.nothingToRestore';

const endTitle = (apply: Apply) => t(apply.state === 'failed' ? 'pending.failed' : 'pending.rolledBack');

// MessageAlert is the answer to Confirm or Roll back.
function MessageAlert({ message }: { message: string }) {
  const { ref } = useAnswerFocus<HTMLDivElement>();
  return <Alert {...byApply} ref={ref} tabIndex={-1} color="blue" role="status">{message}</Alert>;
}

// LateButton ignores presses in its first second: it can appear right under the second tap of a double tap on Apply.
function LateButton({ onPress, ...props }: ButtonProps & { onPress(): void }) {
  const shown = useRef(Infinity);
  useEffect(() => { shown.current = performance.now(); }, []);
  return <Button size="xs" {...props} onClick={() => { if (performance.now() - shown.current >= 1000) onPress(); }} />;
}

// AwaitingCard stands where the Apply button was while an apply waits to be confirmed. pressed says that it was applied
// here: the heading then takes the focus, not Confirm, where a stray Enter would give up the way back.
function AwaitingCard({ pressed, connected, id, children }: { pressed: boolean; connected: boolean; id: string; children: ReactNode }) {
  const { ref, takes } = useAnswerFocus<HTMLHeadingElement>(pressed);
  return (
    <Alert {...byApply} color={connected ? 'orange' : 'red'} role="group" aria-label={t('changes.state.awaiting_confirmation')}>
      <Stack gap="xs">
        {/* A screen reader hears it once: with the focus, or as a status when the person is elsewhere. */}
        <div role={takes ? undefined : 'status'}><Title ref={ref} id={id} tabIndex={-1} order={3} size="h4" style={{ scrollMarginTop: '1rem' }}>{t('changes.state.awaiting_confirmation')}</Title></div>
        {children}
      </Stack>
    </Alert>
  );
}

// progress orders what is known of one apply. Activating with a reason is a restore that failed, after the wait.
function progress(apply: Apply) {
  if (apply.state === 'activating' && !apply.reason) return 0;
  return apply.state === 'awaiting_confirmation' ? 1 : 2;
}

export function ChangesScreen({ api, session, state, stateError, connected, onChanged, onSessionLost }: ChangesScreenProps) {
  const timeZone = useTimeZone();
  const canApply = session.capabilities.includes('configuration.apply');
  const canConfirm = session.capabilities.includes('configuration.confirm');
  const live = state ? liveApply(state.applies) : null;
  // answer is what the engine last answered to a press, and when its window ends. It counts while it is ahead of what the
  // shell has read.
  const [answer, setAnswer] = useState<{ apply: Apply; end?: number } | null>(null);
  const heard = state?.applies.items[0];
  const ahead = answer && (!heard || newer(answer.apply.id, heard.id) || (answer.apply.id === heard.id && progress(answer.apply) > progress(heard)));
  const latest = ahead ? answer.apply : heard;
  const end = ahead ? answer.end : state?.windowEnd;
  const awaitingId = useId();
  const [confirmWindow, setConfirmWindow] = useState('120');
  // sent is the request that runs: Apply of a saved version, when after was the newest apply this page knew, or an answer to
  // one apply. It counts until its apply has ended: the request can hang for minutes on a connection the apply cut.
  const [sent, setSent] = useState<{ action: 'apply'; version: string; after: string } | { action: 'confirmation' | 'rollback'; id: string } | null>(null);
  const ended = sent && state?.applies.items.find((item) => ['confirmed', 'rolled_back', 'failed'].includes(item.state) && (sent.action === 'apply' ? item.savedVersion === sent.version && !item.standby && newer(item.id, sent.after) : item.id === sent.id));
  const busy = sent && !ended ? sent.action : '';
  // A reload meanwhile reviews another version than the one that is applied.
  const applying = sent?.action === 'apply' && !ended ? sent.version : '';
  // message is about one apply, and goes with it.
  const [message, setMessage] = useState({ apply: '', text: '' });
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  // ran is the last apply that this page saw run, or sent: how it ends is said by the Apply button too.
  const [ran, setRan] = useState('');
  const inFlight = latest?.state === 'awaiting_confirmation' || latest?.state === 'activating';
  const runs = inFlight || (sent?.action === 'apply' && ended && ended.id === latest?.id) ? latest?.id : '';
  if (runs && runs !== ran) setRan(runs);
  // here says that the focus, or a click, was last by the Apply button. A button that goes or is disabled drops the focus
  // without a word, which changes nothing. Not pointerdown: a finger that scrolls gives one too.
  const here = useRef(false);
  useEffect(() => {
    const note = (event: Event) => { here.current = event.target instanceof Element && event.target.closest('[data-by-apply]') !== null; };
    for (const type of ['focusin', 'click']) document.addEventListener(type, note, true);
    return () => { for (const type of ['focusin', 'click']) document.removeEventListener(type, note, true); };
  }, []);
  const remaining = useCountdown(end);
  const over = useSecondsLeft(end) === 0; // the engine confirms nothing after that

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
    if (liveAtLoad?.standby) {
      const [preview, { value }] = await Promise.all([api.previewNetwork(reviewed), api.version(reviewed)]);
      return { ...base, unapplied: true, changes: { baseline: null, preview, versions: [], saved: value } };
    }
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
    return { ...base, unapplied: applies.unapplied, changes: { baseline, preview, versions, saved: versions[0].value } };
  }, [api]);
  const review = useResource(load, onSessionLost);
  const reloadReview = review.reload;
  const refreshReview = review.refresh;

  // press counts Apply, Confirm and Roll back: an answer that comes after a later one says nothing new.
  const press = useRef(0);

  // A reload the user asks for starts over: old answers no longer describe the review.
  const asked = { loading: review.loading, reload: () => {
    setMessage({ apply: '', text: '' });
    setRefusal(null);
    setRan('');
    // A request that still hangs although its apply has ended tells nothing new, also when it is answered later.
    if (ended) {
      press.current++;
      setSent(null);
    }
    onChanged();
    return reloadReview();
  } };

  const reconnect = useCallback(() => {
    setMessage({ apply: '', text: '' });
    // One whose answer was lost stays, until an apply shows that it started.
    setRefusal((current) => current?.lost ? current : null);
    refreshReview();
  }, [refreshReview]);

  const wasConnected = useRef(connected);
  useEffect(() => {
    if (connected && !wasConnected.current) reconnect();
    wasConnected.current = connected;
  }, [connected, reconnect]);

  async function apply(reviewed: string, declaration?: Record<string, unknown>) {
    const mine = ++press.current;
    // The review may know an apply that the shell has not heard of yet; that one says nothing about this press.
    const seen = [latest?.id ?? '0', review.data?.lastApply ?? '0'];
    const last = newer(seen[1], seen[0]) ? seen[1] : seen[0];
    setSent({ action: 'apply', version: reviewed, after: last });
    setMessage({ apply: '', text: '' });
    setRefusal(null);
    setRan('');
    try {
      const result = await api.apply(reviewed, Number(confirmWindow));
      const text = describe(result); // throws for an answer that broke off
      if (mine !== press.current) return;
      setAnswer({ apply: result, end: windowEnd(result, performance.now()) });
      setRan(result.id);
      if (result.state === 'confirmed') setMessage({ apply: result.id, text });
      void reloadReview();
    } catch (error) {
      if (mine !== press.current) return;
      const { status = 0, code = '', findings = [] } = error instanceof ApiError ? error : {};
      const lost = !(error instanceof ApiError) || withoutAnswer(error);
      // One that only the review knew can be the one that was in the way, which the shell has yet to see end.
      const waits = code === 'APPLY_IN_PROGRESS';
      const refuse = (message: string) => setRefusal({ version: reviewed, lost, lastApply: waits ? seen[0] : last, shown: seen[0], message: findings.length > 0 ? '' : message, findings, declaration, standby: status === 409 && code === 'STANDBY', waits });
      if (status === 412 && code === 'PRECONDITION_FAILED') {
        refuse(t('changes.reviewOutdated'));
        void reloadReview();
      } else if (lost) {
        refuse(t('changes.applyLost.text'));
      } else {
        reportError(error, onSessionLost, refuse);
      }
    } finally {
      if (mine === press.current) setSent(null);
      onChanged();
    }
  }

  async function finish(id: string, action: 'confirmation' | 'rollback') {
    const mine = ++press.current;
    setSent({ action, id });
    setMessage({ apply: '', text: '' });
    setRefusal(null);
    try {
      const result = await api.finishApply(id, action);
      const text = describe(result);
      if (mine !== press.current) return;
      setAnswer({ apply: result, end: windowEnd(result, performance.now()) });
      setMessage({ apply: id, text });
    } catch (error) {
      if (mine === press.current) reportError(error, onSessionLost, (text) => setMessage({ apply: id, text }));
    } finally {
      if (mine === press.current) setSent(null);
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
  const liveMoved = Boolean(detail) && !newer(detail?.lastApply ?? '0', heard?.id ?? '0') && (state.applies.pointers.live ?? '') !== detail?.liveId;
  const stale = !detail ? '' : newer(state.head, detail.reviewed) ? t('changes.stale.newVersion', { version: state.head }) : state.applies.unapplied && !detail.unapplied && !newer(detail.lastApply, heard?.id ?? '0') ? t('changes.stale.unapplied', { version: state.head }) : liveMoved ? t('changes.stale.live') : '';
  const changed = changes?.baseline ? differences(changes.baseline.value, changes.versions[0].value, changes.versions.flatMap((version) => version.changes)) : [];
  const names = changes?.baseline ? referenceNames(changes.baseline.value, changes.versions[0].value) : new Map<string, string>();
  const declaration = changes?.saved;
  const applyShown = detail && changes;
  // An apply that came after says what became of a lost one, and one of the same version that went live disproves the refusal,
  // for good: it must not come back over the notice that this apply was rolled back.
  const answered = refusal && [latest, ...state.applies.items].find((item) => item && newer(item.id, refusal.lastApply) && (refusal.lost || (refusal.waits && item === latest && progress(item) === 2) || (item.savedVersion === refusal.version && !item.standby && ['awaiting_confirmation', 'confirmed', 'rolled_back'].includes(item.state))));
  if (answered) {
    setRefusal(null);
    // The apply whose answer was lost is this page's own: its wait takes the focus like one that was answered.
    if (refusal.lost && answered.savedVersion === refusal.version && !answered.standby) {
      setAnswer({ apply: answered });
      setRan(answered.id);
    }
  }
  const unsuccessful = latest?.state === 'failed' || latest?.state === 'rolled_back';
  // The refusal of a version says it for a failed apply of that version too, but not for one of the standby configuration.
  const refusalSaysIt = Boolean(refusal) && !answered && refusal?.version === latest?.savedVersion && !latest?.standby;
  const endAlert = unsuccessful && latest.id === ran && !refusalSaysIt && <EndAlert key={latest.id} apply={latest} wasHere={() => here.current} />;
  const refusalAlert = refusal && !answered && <RefusalAlert refusal={refusal} may={!endAlert} capabilities={session.capabilities} />;
  const awaiting = latest?.state === 'awaiting_confirmation';
  // Not while the request of Apply is out: the apply may have cut its connection, and must be confirmed all the same.
  const finishing = busy === 'confirmation' || busy === 'rollback';
  const running = busy === 'apply' || inFlight;
  const errors = changes?.preview.findings.filter((finding) => finding.severity === 'error') ?? [];
  const warnings = changes?.preview.findings.filter((finding) => finding.severity === 'warning') ?? [];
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
      {awaiting && canConfirm && <Alert color="orange" role="note"><Group justify="space-between"><Text size="sm">{t(latest.standby ? 'changes.awaiting.top.standby' : 'changes.awaiting.top')}</Text><Button size="xs" variant="default" onClick={() => { const card = document.getElementById(awaitingId); card?.scrollIntoView({ block: 'center' }); card?.focus({ preventScroll: true }); }}>{t('changes.awaiting.show')}</Button></Group></Alert>}
      {!canApply && <Alert color="gray" role="status">{t('changes.reviewOnly')}</Alert>}

      {/* Unless a refusal below says it, or came after it: an apply that the page told of before, and that left nothing behind would read as what was refused. */}
      {unsuccessful && !refusalSaysIt && !(refusalAlert && latest.id === refusal.shown && !stayedLive(latest)) && <Alert color={askedFor(latest) ? 'blue' : 'red'} role={endAlert ? 'note' : 'status'} title={endTitle(latest)}>{t('changes.applyOf', { id: latest.id, version: latest.savedVersion, time: formatTimestamp(latest.createdAt, timeZone) })}{latestReason && ` ${latestReason}`}</Alert>}
      {latest?.state === 'confirmed' && latest.id === live?.id && !state.applies.unapplied && <Alert color="green" role="status" title={t('changes.state.confirmed')}>{t('changes.confirmedText', { id: latest.id, version: latest.savedVersion })}</Alert>}

      {live?.standby && <Alert color="yellow" role="status" title={t('changes.standby.live.title')}>{t('changes.standby.live.text', { id: live.id, version: live.savedVersion })}</Alert>}
      <Paper withBorder p="md">
        <Title order={3} size="h4">{t('changes.live.title')}</Title>
        {live ? <Text>{t('changes.live.text', { id: live.id, version: live.savedVersion, state: stateLabels[live.state] })}</Text> : <Text>{t('changes.live.none')}</Text>}
      </Paper>

      {/* Not while an apply waits: that every change is live would sound finished. Nor when an outdated review says so. */}
      {!awaiting && (detail ? changes || (!stale && !endAlert) : review.loading) && (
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

      {busy === 'apply' && !awaiting && <Alert {...byApply} color="blue" role="status" title={t('changes.applying.title')}><Group><Loader size="sm" /><Text size="sm">{t('changes.applying.text', { version: applying })}</Text></Group></Alert>}
      {latest?.state === 'activating' && (latest.savedVersion !== applying || latestReason) && <Alert {...byApply} color="blue" role="status" title={t('changes.state.activating')}>{t('changes.activating', { version: latest.savedVersion })}{latestReason && ` ${latestReason}`}</Alert>}
      {awaiting && (
        <AwaitingCard key={latest.id} id={awaitingId} connected={connected} pressed={answer?.apply.id === latest.id || latest.savedVersion === applying}>
          {connected
            ? <Text size="sm">{t(latest.standby ? 'changes.awaiting.live.standby' : 'changes.awaiting.live', { version: latest.savedVersion, deadline: remaining ? t('changes.awaiting.deadlineLeft', { deadline, remaining }) : deadline })}</Text>
            : <Alert color="red" p={0} title={t('changes.connectionLost')}>{t('changes.awaiting.lost', { deadline })}</Alert>}
          <Group>
            {canConfirm && <LateButton loading={busy === 'confirmation'} disabled={finishing || over} onPress={() => void finish(latest.id, 'confirmation')}>{t('pending.confirm')}</LateButton>}
            {canApply && <LateButton color="red" variant="default" loading={busy === 'rollback'} disabled={finishing} onPress={() => void finish(latest.id, 'rollback')}>{t('pending.rollBack')}</LateButton>}
          </Group>
        </AwaitingCard>
      )}
      {message.text && message.apply === latest?.id && !endAlert && <MessageAlert message={message.text} />}
      {(!applyShown || running) && <>{refusalAlert}{endAlert}</>}
      {applyShown && !running && (
        <Paper withBorder p="md">
          <Stack>
            <Title order={3} size="h4">{t('changes.preview.title')}</Title>
            {changes.preview.findings.length === 0 && !(refusalAlert && refusal.version === detail.reviewed) && !(endAlert && latest.savedVersion === detail.reviewed) && <Text>{t('changes.preview.clean', { version: detail.reviewed })}</Text>}
            {errors.length > 0 && <Alert color="red" role="alert" title={t('changes.preview.errors')}><FindingsList findings={errors} declaration={declaration} capabilities={session.capabilities} /></Alert>}
            {warnings.length > 0 && <Alert color="yellow" title={t('changes.preview.warnings')}><FindingsList findings={warnings} declaration={declaration} capabilities={session.capabilities} /></Alert>}
            {refusalAlert}
            {endAlert}
            {canApply && (
              <Group align="flex-end">
                <Radio.Group label={t('changes.confirmWindow')} value={confirmWindow} onChange={setConfirmWindow}>
                  <Group mt="xs">{['60', '120', '300'].map((seconds) => <Radio key={seconds} value={seconds} label={t('changes.seconds', { count: Number(seconds) })} />)}</Group>
                </Radio.Group>
                <Button {...byApply} disabled={!changes.preview.realizable || Boolean(busy) || review.loading || Boolean(stale) || Boolean(review.error)} onClick={() => void apply(detail.reviewed, declaration)}>{t('changes.apply', { version: detail.reviewed })}</Button>
              </Group>
            )}
          </Stack>
        </Paper>
      )}

      <Paper withBorder p="md">
        <Title order={3} size="h4" mb="sm">{t('changes.history.title')}</Title>
        {state.applies.items.length === 0 ? <Text>{t('changes.history.none')}</Text> : (
          <ScrollArea><Table className="data-table compact" striped aria-label={t('changes.history.label')}><Table.Thead><Table.Tr><Table.Th>{t('changes.history.apply')}</Table.Th><Table.Th>{t('changes.history.state')}</Table.Th><Table.Th>{t('changes.history.savedVersion')}</Table.Th><Table.Th>{t('changes.history.time')}</Table.Th><Table.Th>{t('changes.history.reason')}</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
            {state.applies.items.slice(0, 20).map((item) => <Table.Tr key={item.id}><Table.Td data-label={t('changes.history.apply')} className="tabular labelled">{item.id}</Table.Td><Table.Td data-label={t('changes.history.state')} className="beside">{stateLabels[item.state]}</Table.Td><Table.Td data-label={t('changes.history.savedVersion')} className="tabular labelled">{item.savedVersion}</Table.Td><Table.Td data-label={t('changes.history.time')} className="tabular">{formatTimestamp(item.createdAt, timeZone)}</Table.Td><Table.Td data-label={t('changes.history.reason')} className={item.reason ? undefined : 'no-value'}>{(item.reason && engineText(item.reason)) || '—'}</Table.Td></Table.Tr>)}
          </Table.Tbody></Table></ScrollArea>
        )}
      </Paper>

      <HistoryRetentionPanel api={api} canWrite={session.capabilities.includes('configuration.write')} onSaved={onChanged} onSessionLost={onSessionLost} />
    </Stack>
  );
}
