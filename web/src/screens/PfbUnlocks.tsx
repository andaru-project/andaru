import { Alert, Button, Group, NativeSelect, Paper, ScrollArea, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useImperativeHandle, useRef, useState, type FormEvent, type Ref } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { useCountdown } from '../changes';
import { t } from '../i18n';
import { someNames } from '../pfbCountries';
import { pfbUnlockDefault, pfbUnlockDurations, type PfbUnlock, type PfbUnlockDuration } from '../pfblockerng';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

const firstRows = 20;

// The refusals that are about the address, which its field shows.
const ofAddress = ['INVALID_ADDRESS', 'NOT_BLOCKED', 'CUSTOM_SOURCE'];

function TimeLeft({ end }: { end: number }) {
  return <Text size="sm" className="tabular">{useCountdown(end)}</Text>;
}

// UnlocksSection shows the blocked addresses that are let through for a while, adds one and ends one. It is no part of the
// settings' form: each button acts at once. ref reads the unlocks again, for the page's Refresh. While it is not
// shown it does not poll, and keeps its height for when it is again: what is below then stays where it was scrolled to.
export function UnlocksSection({ api, shown, canChange, onSessionLost, ref }: { api: ApiClient; shown: boolean; canChange: boolean; onSessionLost(): void; ref?: Ref<{ reload(): void }> }) {
  const resource = useResource(useCallback(async () => {
    const sent = performance.now(); // counted from here, a slow answer shows too little time left, never too much
    return { ...await api.pfbUnlocks(), sent };
  }, [api]), onSessionLost);
  const { reload, refresh } = resource;
  useVisiblePoll(refresh, 10_000, shown);
  const wasShown = useRef(shown);
  useEffect(() => {
    if (shown && !wasShown.current) void reload(); // not refresh: a read still out may be from before
    wasShown.current = shown;
  }, [reload, shown]);
  useImperativeHandle(ref, () => ({ reload: () => void reload() }), [reload]);
  const [address, setAddress] = useState('');
  const [duration, setDuration] = useState<PfbUnlockDuration>(pfbUnlockDefault);
  const [fieldError, setFieldError] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [all, setAll] = useState(false);
  const field = useRef<HTMLInputElement>(null);

  async function change(what: string, send: () => Promise<unknown>) {
    setBusy(what);
    setFieldError('');
    setError('');
    let failed: ApiError | undefined;
    try {
      await send();
    } catch (requestError) {
      failed = requestError instanceof ApiError ? requestError : new ApiError(0, '', '');
      if (ofAddress.includes(failed.code)) setFieldError(failed.message);
      // An unlock that has ended meanwhile is what was asked for.
      else if (failed.code === 'NOT_UNLOCKED') failed = undefined;
      else reportError(requestError, onSessionLost, setError);
    }
    // Where nothing answers, a read would only say the same again. The poll goes on.
    if (![0, 401, 503].includes(failed?.status ?? 200)) await reload();
    setBusy('');
    // The button that was used may be gone, or off until now. Somebody who went elsewhere meanwhile stays there.
    const at = document.activeElement;
    if (failed?.status !== 401 && (!at || at === document.body || at.matches(':disabled'))) field.current?.focus();
    return !failed;
  }
  async function unlock(event: FormEvent) {
    event.preventDefault();
    const typed = address.trim();
    if (!typed) {
      setFieldError(t('pfb.unlocks.addressNeeded'));
      field.current?.focus();
      return;
    }
    if (await change('add', () => api.pfbUnlock(typed, duration))) {
      setAddress('');
      setDuration(pfbUnlockDefault); // a day chosen once is not a day for the next address
    }
  }
  const row = (u: PfbUnlock, sent: number) => {
    const names = (u.lists ?? []).map((l) => l?.name).filter(Boolean);
    return (
      <Table.Tr key={u.address}>
        <Table.Td data-label={t('pfb.unlocks.column.address')}><Text size="sm" ff="monospace">{u.address}</Text></Table.Td>
        <Table.Td className="labelled" data-label={t('pfb.unlocks.column.lists')}><Text size="sm">{names.length > 0 ? someNames(names, 5) : t('pfb.unlocks.unknownList')}</Text></Table.Td>
        <Table.Td className="labelled" data-label={t('pfb.unlocks.column.left')}><TimeLeft end={sent + (Number(u.remainingSeconds) || 0) * 1000} /></Table.Td>
        {canChange && <Table.Td className="row-actions"><Button size="compact-xs" variant="default" loading={busy === u.address} disabled={busy !== ''} aria-label={t('pfb.unlocks.endOne', { address: u.address })} onClick={() => void change(u.address, () => api.pfbBlockAgain(u.address))}>{t('pfb.unlocks.end')}</Button></Table.Td>}
      </Table.Tr>
    );
  };

  return (
    <Paper withBorder p="md" component="section" aria-labelledby="pfb-unlocks">
      <Stack gap="sm">
        <Title order={3} size="h5" id="pfb-unlocks">{t('pfb.unlocks.title')}</Title>
        <Text size="sm" c="dimmed">{t('pfb.unlocks.intro')}{canChange && ` ${t('pfb.unlocks.lasting')}`}</Text>
        <Loaded resource={resource} what={t('pfb.unlocks.what')}>
          {(data) => {
            const unlocks = (data.unlocks ?? []).filter((u) => u?.address);
            if (!data.enabled) return <Text size="sm">{t('pfb.unlocks.off')}</Text>;
            return (
              <Stack gap="sm">
                {canChange && (
                  <form onSubmit={(e) => void unlock(e)} noValidate>
                    <div className="unlock-row">
                      <TextInput ref={field} classNames={{ input: 'mono-input' }} label={t('pfb.unlocks.address')} placeholder="198.51.100.7" maxLength={64} autoComplete="off" readOnly={busy === 'add'} value={address} error={fieldError} errorProps={{ role: 'alert' }} aria-invalid={fieldError ? true : undefined}
                        onChange={(e) => { setAddress(e.currentTarget.value); setFieldError(''); }} />
                      <NativeSelect label={t('pfb.unlocks.for')} data={pfbUnlockDurations.map((d) => ({ value: d, label: t(`pfb.unlocks.for.${d}`) }))} disabled={busy === 'add'} value={duration} onChange={(e) => setDuration(e.currentTarget.value as PfbUnlockDuration)} />
                      <Button type="submit" variant="light" loading={busy === 'add'} disabled={busy !== ''}>{t('pfb.unlocks.unlock')}</Button>
                    </div>
                  </form>
                )}
                {error && <Alert color="red" role="alert" title={t('pfb.unlocks.notChanged')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
                {data.queued && <Alert color="yellow" role="status" title={t('pfb.unlocks.queued.title')}>{t('pfb.unlocks.queued.text')}</Alert>}
                {unlocks.length === 0 ? !resource.error && <Text size="sm" c="dimmed">{t('pfb.unlocks.none')}</Text> : (
                  <ScrollArea>
                    <Table className="data-table compact" verticalSpacing="xs" aria-labelledby="pfb-unlocks">
                      <Table.Thead><Table.Tr><Table.Th>{t('pfb.unlocks.column.address')}</Table.Th><Table.Th>{t('pfb.unlocks.column.lists')}</Table.Th><Table.Th>{t('pfb.unlocks.column.left')}</Table.Th>{canChange && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                      <Table.Tbody>{(all ? unlocks : unlocks.slice(0, firstRows)).map((u) => row(u, data.sent))}</Table.Tbody>
                    </Table>
                  </ScrollArea>
                )}
                {!all && unlocks.length > firstRows && <Group><Button size="xs" variant="subtle" onClick={() => setAll(true)}>{t('pfb.unlocks.showAll', { count: unlocks.length })}</Button></Group>}
              </Stack>
            );
          }}
        </Loaded>
      </Stack>
    </Paper>
  );
}
