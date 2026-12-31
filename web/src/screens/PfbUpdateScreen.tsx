import { AccordionChevron, Alert, Anchor, Badge, Button, Collapse, Group, Paper, Radio, ScrollArea, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError, withoutAnswer } from '../api';
import type { ChangeState } from '../changes';
import { engineText, t } from '../i18n';
import { countryNames, someNames } from '../pfbCountries';
import { familyName, feedCheck, feedPath, pfbClasses, pfbDefaultSettings, pfbForced, slotLabel, type PfbClass, type PfbFailure, type PfbForced, type PfbSlot, type PfbStatus } from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface PfbUpdateScreenProps { api: ApiClient; session: Session; changes?: ChangeState; onSessionLost(): void }

const triggers = ['scheduled', 'retry', 'manual', 'apply'] as const;
const triggerLabel = (trigger: string) => ((triggers as readonly string[]).includes(trigger) ? t(`pfb.update.trigger.${trigger as typeof triggers[number]}`) : t('pfb.update.trigger.other'));

// What a failure is about: a list, a feed, countries, AS numbers, the set of all lists of a class, or what all lists share.
function failureSubject(f: PfbFailure): string {
  const family = f.family === 'ipv4' || f.family === 'ipv6' ? familyName[f.family] : '';
  switch (f.kind) {
    case 'list': return t('pfb.failure.list', { list: f.name, family });
    case 'feed': return t('pfb.failure.feed', { feed: f.name, family });
    case 'country': return t('pfb.failure.countries', { countries: countryNames(f.refs ?? [], 3), family });
    case 'asn': return t('pfb.failure.asns', { numbers: someNames(f.refs ?? [], 3), family });
    // A combined list is named by its class.
    case 'combined': return t('pfb.failure.combined', { name: pfbClasses.includes(f.name as PfbClass) ? t(`aliases.list.combined.${f.name as PfbClass}`) : f.name, family });
    default: return t('pfb.failure.shared');
  }
}

// lastCheck is when a feed that fails was last checked with success. The status knows it of feeds alone.
function lastCheck(status: PfbStatus, f: PfbFailure, timeZone: string): string {
  if (f.kind !== 'feed') return '—';
  const checked = feedCheck(status, f.id);
  return checked ? formatTimestamp(checked, timeZone) : t('pfb.failures.neverChecked');
}

function FailuresTable({ status, timeZone, links }: { status: PfbStatus; timeZone: string; links: boolean }) {
  return (
    <ScrollArea>
      <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.failures.title')}>
        <Table.Thead><Table.Tr><Table.Th>{t('pfb.failures.column.what')}</Table.Th><Table.Th>{t('pfb.failures.column.since')}</Table.Th><Table.Th>{t('pfb.failures.column.checked')}</Table.Th><Table.Th>{t('pfb.failures.column.reason')}</Table.Th></Table.Tr></Table.Thead>
        <Table.Tbody>
          {status.failures.map((f, i) => (
            <Table.Tr key={`${f.kind}/${f.id}/${f.name}/${f.family}/${i}`}>
              <Table.Td data-label={t('pfb.failures.column.what')}>{links && f.kind === 'feed' ? <Anchor component={Link} to={feedPath(f)} size="sm" fw={600}>{failureSubject(f)}</Anchor> : <Text size="sm" fw={600}>{failureSubject(f)}</Text>}</Table.Td>
              <Table.Td className="labelled" data-label={t('pfb.failures.column.since')}><Text size="sm" className="tabular">{f.since ? formatTimestamp(f.since, timeZone) : '—'}</Text></Table.Td>
              <Table.Td className="labelled" data-label={t('pfb.failures.column.checked')}><Text size="sm" className="tabular">{lastCheck(status, f, timeZone)}</Text></Table.Td>
              <Table.Td data-label={t('pfb.failures.column.reason')}>
                <Text size="sm">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

// waitReason says why the lists are not made from the running settings yet, and when that changes.
function waitReason(s: PfbStatus, timeZone: string): string {
  if (s.applyPending) return t('pfb.update.wait.apply');
  if (s.updating) return t('pfb.update.wait.running');
  if (s.nextUpdate) return t('pfb.update.wait.at', { time: formatTimestamp(s.nextUpdate, timeZone) });
  if (!s.core) return t('pfb.update.wait.core');
  return t('pfb.update.wait.due');
}

// result is how the last Update ended: one that succeeded while lists or feeds are still failing did not wholly. Core keeps
// a failure's first time, so one older than the Update is still open after it.
function result(s: PfbStatus): { key: 'success' | 'failed' | 'skipped' | 'partly' | 'unknown'; color: string } {
  const r = s.update?.result;
  if (r === 'success') return (s.failures ?? []).some(Boolean) ? { key: 'partly', color: 'orange' } : { key: 'success', color: 'green' };
  if (r === 'failed') return { key: 'failed', color: 'red' };
  if (r === 'skipped') return { key: 'skipped', color: 'gray' };
  return { key: 'unknown', color: 'gray' };
}

// state is the sentence that the page opens with while both parts of pfBlockerNG run: what goes on, else how the last Update ended.
function state(s: PfbStatus): string {
  if (s.updating) return t('pfb.update.state.updating');
  if (s.waiting) return t('pfb.update.state.waiting');
  return s.update ? t(`pfb.update.state.${result(s).key}`) : t('pfb.update.last.none');
}

// scheduleText says what the saved settings schedule, and that they are only the saved ones unless they are known to be in effect: the
// next check follows the running ones.
function scheduleText(ip: { scheduledUpdates: boolean; updateAt: PfbSlot }, savedOnly: boolean): string {
  if (!ip.scheduledUpdates) return t(savedOnly ? 'pfb.update.schedule.savedOff' : 'pfb.update.schedule.off');
  return t(savedOnly ? 'pfb.update.schedule.savedOn' : 'pfb.update.schedule.on', { slot: slotLabel(ip.updateAt) });
}

// failed says how much fails now: how many feeds, each of which can fail in two ways at once, when nothing else does.
function failed(failures: PfbFailure[]): string {
  return failures.every((f) => f.kind === 'feed') ? t('pfb.update.failedFeeds', { count: new Set(failures.map((f) => f.id)).size }) : t('pfb.update.failures', { count: failures.length });
}

export function PfbUpdateScreen({ api, session, changes, onSessionLost }: PfbUpdateScreenProps) {
  const timeZone = useTimeZone();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('status.read');
  const canReadConfig = session.capabilities.includes('configuration.read');
  const status = useResource(useCallback(() => (canReadStatus ? api.pfbStatus() : Promise.resolve(undefined)), [api, canReadStatus]), onSessionLost);
  // Read again when the saved configuration changes.
  const head = changes?.head;
  const settings = useResource(useCallback(() => (canReadConfig ? api.pfbSettings() : Promise.resolve(undefined)), [api, canReadConfig, head]), onSessionLost); // eslint-disable-line react/exhaustive-deps
  const updating = Boolean(status.data?.updating);
  useVisiblePoll(status.refresh, updating ? 3_000 : 15_000, canReadStatus);
  useVisiblePoll(settings.refresh, 15_000, settings.error !== '');
  const [asking, setAsking] = useState<PfbForced | 'plain'>();
  const [more, setMore] = useState(false);
  const [forced, setForced] = useState<PfbForced>('scheduled');
  const [asked, setAsked] = useState(false);
  const [error, setError] = useState('');
  const [lost, setLost] = useState('');
  const unapplied = Boolean(changes?.applies.unapplied);
  // The schedule is only a saved one while an apply waits to be confirmed, or while it is not known whether it is applied.
  const savedOnly = !changes || unapplied || Boolean(changes.applies.pointers.pending);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function updateNow(kind?: PfbForced) {
    setAsking(kind ?? 'plain');
    setAsked(false);
    setError('');
    setLost('');
    try {
      await api.pfbUpdateNow(kind);
      if (!mounted.current) return;
      setAsked(true);
      // Busy until the state shows the Update, so a second click does not ask again.
      await status.reload();
    } catch (requestError) {
      if (!mounted.current) return;
      const uncertain = requestError instanceof ApiError && requestError.code === 'UPDATE_UNCERTAIN';
      if (uncertain || withoutAnswer(requestError)) {
        // The Update may run. A read that fails too is repeated once the connection is back.
        setLost(uncertain ? requestError.message : t('pfb.update.now.lostText'));
        await status.reload();
      } else reportError(requestError, onSessionLost, setError);
    } finally {
      if (mounted.current) setAsking(undefined);
    }
  }

  const nextCheck = status.data?.nextScheduled && t('pfb.update.nextScheduled', { time: formatTimestamp(status.data.nextScheduled, timeZone) });
  const ip = settings.data === undefined ? undefined : settings.data?.value ?? pfbDefaultSettings;
  return (
    <Stack>
      <Title order={2}>{t('pfb.update.title')}</Title>
      {error && <Alert color="red" role="alert" title={t('pfb.update.now.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {lost && <Alert color="yellow" role="alert" title={t('pfb.update.now.lost')} withCloseButton onClose={() => setLost('')}>{lost}</Alert>}
      {asked && <Alert color="blue" role="status" title={t('pfb.update.now.asked')} withCloseButton onClose={() => setAsked(false)}>{t('pfb.update.now.askedText')}</Alert>}
      {canReadStatus && (
        <Loaded resource={status} what={t('pfb.update.what')}>
          {(s) => {
            if (!s) return null;
            const failures = s.failures ?? [];
            const down = (['core', 'outpost'] as const).filter((part) => !s[part]);
            const held = s.applyPending || s.updating;
            return (
            <Stack>
              {!s.enabled ? (
                <Alert role="status" title={t('pfb.update.off.title')}>{t('pfb.update.off.text')} {canReadConfig && <Anchor component={Link} to="/pfblockerng/ip">{t('pfb.update.off.link')}</Anchor>}</Alert>
              ) : (
                <Paper withBorder p="md" component="section" aria-label={t('pfb.update.state.title')}>
                  <Stack gap="xs">
                    {down.length === 0 && <Title order={3} size="h4">{state(s)}</Title>}
                    {down.map((part) => <Title order={3} size="h4" className="error-text" key={part}>{t(`pfb.update.state.${part}Off`)}</Title>)}
                    {down.map((part) => <Text size="sm" key={part}>{t(`pfb.update.state.${part}OffText`)}</Text>)}
                    {s.waiting && <Text size="sm">{waitReason(s, timeZone)}</Text>}
                    {unapplied && <Text size="sm">{t('pfb.update.unapplied')}</Text>}
                    {s.update && (
                      <Group gap="xs">
                        <Text size="sm">{t(s.updating ? 'pfb.update.last.running' : 'pfb.update.last.ended', { trigger: triggerLabel(s.update.trigger), time: formatTimestamp(s.update.startedAt, timeZone) })}</Text>
                        {/* The heading says how it ended, unless it says something else. */}
                        {!s.updating && (s.waiting || down.length > 0) && <Badge variant="light" color={result(s).color}>{t(`pfb.update.result.${result(s).key}`)}</Badge>}
                      </Group>
                    )}
                    {s.update?.result === 'skipped' && !s.updating && <Text size="sm" c="dimmed">{t('pfb.update.result.skippedText')}</Text>}
                    {s.update?.result === 'failed' && !s.updating && <Text size="sm" c="dimmed">{t('pfb.update.result.failedText')}</Text>}
                    {failures.length > 0 && <Group><Anchor href="#pfb-failures" size="sm">{failed(failures)}</Anchor></Group>}
                    {canWrite && (
                      <Stack gap="xs" mt="xs">
                        <Group gap="sm">
                          <Button variant={more ? 'default' : 'filled'} loading={asking === 'plain'} disabled={held || asking !== undefined} onClick={() => void updateNow()}>{t('pfb.update.now.button')}</Button>
                          <Button variant="default" aria-expanded={more} aria-controls="pfb-more" leftSection={<AccordionChevron className="nav-chevron" data-open={more || undefined} aria-hidden />} onClick={() => setMore(!more)}>{t('pfb.update.more')}</Button>
                        </Group>
                        <Text size="sm" c="dimmed">{t(s.applyPending ? 'pfb.update.now.pending' : s.updating ? 'pfb.update.now.running' : 'pfb.update.now.all')}</Text>
                        <Collapse expanded={more} id="pfb-more">
                          <Stack gap="sm" align="flex-start">
                            <Radio.Group label={t('pfb.update.kind')} value={forced} onChange={(v) => setForced(v as PfbForced)}>
                              <Stack gap="xs" mt="xs">
                                {pfbForced.map((kind) => <Radio key={kind} value={kind} label={t(`pfb.update.kind.${kind}`)} description={t(`pfb.update.kind.${kind}.help`)} />)}
                              </Stack>
                            </Radio.Group>
                            <Button loading={asking === forced} disabled={held || asking !== undefined} onClick={() => void updateNow(forced)}>{t('pfb.update.kind.start')}</Button>
                          </Stack>
                        </Collapse>
                      </Stack>
                    )}
                  </Stack>
                </Paper>
              )}
              {/* Without Core no failure is known: say none only when Core answers. */}
              {(s.core || failures.length > 0) && <section aria-labelledby="pfb-failures">
                <Title order={3} size="h5" id="pfb-failures" mb="xs">{t('pfb.failures.title')}</Title>
                {failures.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.failures.none')}</Text> : (
                  <Stack gap="xs">
                    <Text size="sm" c="dimmed">{t('pfb.failures.kept')}</Text>
                    <FailuresTable status={s} timeZone={timeZone} links={canReadConfig} />
                  </Stack>
                )}
              </section>}
            </Stack>
            );
          }}
        </Loaded>
      )}
      {!canReadStatus && <Text size="sm" c="dimmed">{t('pfb.update.noStatus')}</Text>}
      {!canReadConfig && nextCheck && <Text size="sm">{nextCheck}</Text>}
      {canReadConfig && (
        <Loaded resource={settings} what={t('pfb.update.schedule.what')}>
          {() => ip && (
            <Stack gap={4} align="flex-start">
              <Text size="sm">
                {scheduleText(ip, savedOnly)}
                {(savedOnly || ip.scheduledUpdates) && nextCheck && <> {nextCheck}</>}
              </Text>
              <Anchor component={Link} to="/pfblockerng/general" size="sm">{t('pfb.update.schedule.change')}</Anchor>
            </Stack>
          )}
        </Loaded>
      )}
    </Stack>
  );
}
