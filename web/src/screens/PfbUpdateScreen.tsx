import { Alert, Anchor, Badge, Button, Group, Paper, ScrollArea, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiClient, reportError } from '../api';
import { engineText, t } from '../i18n';
import { failedPart, familyName, pfbClasses, pfbDefaultSettings, slotLabel, type PfbClass, type PfbFailure, type PfbStatus } from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface PfbUpdateScreenProps { api: ApiClient; session: Session; onSessionLost(): void }

const triggers = ['scheduled', 'retry', 'manual', 'apply'] as const;
const triggerLabel = (trigger: string) => ((triggers as readonly string[]).includes(trigger) ? t(`pfb.update.trigger.${trigger as typeof triggers[number]}`) : t('pfb.update.trigger.other'));

// What a failure is about: a list of the administrator's, the set of all lists of a class, or what all lists share.
function failureSubject(f: PfbFailure): string {
  const family = f.family === 'ipv4' || f.family === 'ipv6' ? familyName[f.family] : '';
  if (f.id) return f.family ? t('pfb.failure.list', { list: f.name, family }) : f.name;
  // A combined list is named by its class.
  if (f.name) return t('pfb.failure.combined', { name: pfbClasses.includes(f.name as PfbClass) ? t(`aliases.list.combined.${f.name as PfbClass}`) : f.name, family });
  return t('pfb.failure.shared');
}

function FailuresTable({ failures, timeZone }: { failures: PfbFailure[]; timeZone: string }) {
  return (
    <ScrollArea>
      <Table className="data-table" verticalSpacing="xs" aria-label={t('pfb.failures.title')}>
        <Table.Thead><Table.Tr><Table.Th>{t('pfb.failures.column.list')}</Table.Th><Table.Th>{t('pfb.failures.column.feed')}</Table.Th><Table.Th>{t('pfb.failures.column.since')}</Table.Th><Table.Th>{t('pfb.failures.column.reason')}</Table.Th></Table.Tr></Table.Thead>
        <Table.Tbody>
          {failures.map((f, i) => (
            <Table.Tr key={`${f.id}/${f.name}/${f.family}/${f.feed}/${i}`}>
              <Table.Td data-label={t('pfb.failures.column.list')}><Text size="sm" fw={600}>{failureSubject(f)}</Text></Table.Td>
              <Table.Td data-label={t('pfb.failures.column.feed')}><Text size="sm" ff={f.feed ? 'monospace' : undefined} c={f.feed || f.countries?.length ? undefined : 'dimmed'}>{failedPart(f) || '—'}</Text></Table.Td>
              <Table.Td data-label={t('pfb.failures.column.since')}><Text size="sm" className="tabular">{f.since ? formatTimestamp(f.since, timeZone) : '—'}</Text></Table.Td>
              <Table.Td data-label={t('pfb.failures.column.reason')}>
                <Text size="sm">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
                {f.oldSource && <Text size="xs" c="dimmed">{t('pfb.failures.oldSource')}</Text>}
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

export function PfbUpdateScreen({ api, session, onSessionLost }: PfbUpdateScreenProps) {
  const timeZone = useTimeZone();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('status.read');
  const canReadConfig = session.capabilities.includes('configuration.read');
  const status = useResource(useCallback(() => (canReadStatus ? api.pfbStatus() : Promise.resolve(undefined)), [api, canReadStatus]), onSessionLost);
  const settings = useResource(useCallback(() => (canReadConfig ? api.pfbSettings() : Promise.resolve(undefined)), [api, canReadConfig]), onSessionLost);
  const updating = Boolean(status.data?.updating);
  useVisiblePoll(status.refresh, updating ? 3_000 : 15_000, canReadStatus);
  const [asking, setAsking] = useState(false);
  const [asked, setAsked] = useState(false);
  const [error, setError] = useState('');
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function updateNow() {
    setAsking(true);
    setAsked(false);
    setError('');
    try {
      await api.pfbUpdateNow();
      if (!mounted.current) return;
      setAsked(true);
      // Busy until the state shows the Update, so a second click does not ask again.
      await status.reload();
    } catch (requestError) {
      if (mounted.current) reportError(requestError, onSessionLost, setError);
    } finally {
      if (mounted.current) setAsking(false);
    }
  }

  const ip = settings.data === undefined ? undefined : settings.data?.value ?? pfbDefaultSettings;
  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.update.title')}</Title>
          <Text c="dimmed">{t('pfb.update.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={status.loading && canReadStatus} onClick={() => { void status.reload(); void settings.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      {error && <Alert color="red" role="alert" title={t('pfb.update.now.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {asked && <Alert color="blue" role="status" title={t('pfb.update.now.asked')} withCloseButton closeButtonLabel={t('common.dismissNotice')} onClose={() => setAsked(false)}>{t('pfb.update.now.askedText')}</Alert>}
      {canReadStatus && (
        <Loaded resource={status} what={t('pfb.update.what')}>
          {(s) => s && (
            <Stack>
              {!s.enabled ? (
                <Alert role="status" title={t('pfb.update.off.title')}>{t('pfb.update.off.text')} {canReadConfig && <Anchor component={Link} to="/pfblockerng/ip">{t('pfb.update.off.link')}</Anchor>}</Alert>
              ) : (
                <Paper withBorder p="md" component="section" aria-labelledby="pfb-state">
                  <Stack gap="xs">
                    <Title order={3} size="h5" id="pfb-state">{t('pfb.update.state.title')}</Title>
                    {s.core && s.outpost ? <Group><Badge variant="light" color="green">{t('pfb.update.state.running')}</Badge></Group> : (
                      (['core', 'outpost'] as const).filter((part) => !s[part]).map((part) => (
                        <Stack key={part} gap={2}>
                          <Group><Badge variant="light" color="red">{t(`pfb.update.state.${part}Off`)}</Badge></Group>
                          <Text size="sm" c="dimmed">{t(`pfb.update.state.${part}OffText`)}</Text>
                        </Stack>
                      ))
                    )}
                    <Text size="sm">
                      {s.update
                        ? t(s.updating ? 'pfb.update.last.running' : 'pfb.update.last.ended', { trigger: triggerLabel(s.update.trigger), time: formatTimestamp(s.update.startedAt, timeZone) })
                        : t('pfb.update.last.none')}
                    </Text>
                    {s.update && !s.updating && (
                      <Group gap="xs">
                        <Badge variant="light" color={result(s).color}>{t(`pfb.update.result.${result(s).key}`)}</Badge>
                        {s.update.finishedAt && <Text size="xs" c="dimmed" className="tabular">{t('pfb.update.last.finished', { time: formatTimestamp(s.update.finishedAt, timeZone) })}</Text>}
                      </Group>
                    )}
                    {s.update?.result === 'skipped' && !s.updating && <Text size="xs" c="dimmed">{t('pfb.update.result.skippedText')}</Text>}
                    {s.update?.result === 'failed' && !s.updating && <Text size="xs" c="dimmed">{t('pfb.update.result.failedText')}</Text>}
                    {s.waiting ? (
                      <Alert color="yellow" role="status" title={t('pfb.update.wait.title')}>{waitReason(s, timeZone)}</Alert>
                    ) : !(s.failures ?? []).some((f) => f?.oldSource) && <Text size="sm">{t('pfb.update.current')}</Text>}
                    {s.nextScheduled && <Text size="sm" className="tabular">{t('pfb.update.nextScheduled', { time: formatTimestamp(s.nextScheduled, timeZone) })}</Text>}
                    {canWrite && (
                      <Stack gap={4} align="flex-start">
                        <Button size="xs" loading={asking} disabled={s.applyPending || s.updating} onClick={() => void updateNow()}>{t('pfb.update.now.button')}</Button>
                        <Text size="xs" c="dimmed">
                          {s.applyPending ? t('pfb.update.now.pending') : s.updating ? t('pfb.update.now.running') : s.waiting ? t('pfb.update.now.waiting') : t('pfb.update.now.all')}
                        </Text>
                      </Stack>
                    )}
                  </Stack>
                </Paper>
              )}
              {/* Without Core no failure is known: say none only when Core answers. */}
              {(s.core || (s.failures ?? []).length > 0) && <section aria-labelledby="pfb-failures">
                <Title order={3} size="h5" id="pfb-failures" mb="xs">{t('pfb.failures.title')}</Title>
                {(s.failures ?? []).length === 0 ? <Text size="sm" c="dimmed">{t('pfb.failures.none')}</Text> : (
                  <Stack gap="xs">
                    <Text size="sm" c="dimmed">{t('pfb.failures.kept')}</Text>
                    <FailuresTable failures={s.failures} timeZone={timeZone} />
                  </Stack>
                )}
              </section>}
            </Stack>
          )}
        </Loaded>
      )}
      {!canReadStatus && <Text size="sm" c="dimmed">{t('pfb.update.noStatus')}</Text>}
      {canReadConfig && (
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-schedule">
          <Stack gap="xs">
            <Title order={3} size="h5" id="pfb-schedule">{t('pfb.update.schedule.title')}</Title>
            <Loaded resource={settings} what={t('pfb.update.schedule.what')}>
              {() => ip && (
                <Stack gap={4}>
                  <Text size="sm">{ip.scheduledUpdates ? t('pfb.update.schedule.on', { slot: slotLabel(ip.updateAt) }) : t('pfb.update.schedule.off')}</Text>
                  <Text size="sm" c="dimmed">{t('pfb.update.schedule.lists')}</Text>
                  <Text size="sm" c="dimmed">{t('pfb.update.schedule.saved')}</Text>
                  {ip.applyWindow && <Text size="sm">{t('pfb.update.schedule.window', { window: ip.applyWindow.replace('-', '–') })}</Text>}
                  <Text size="sm"><Anchor component={Link} to="/pfblockerng/general">{t('pfb.update.schedule.change')}</Anchor></Text>
                </Stack>
              )}
            </Loaded>
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
