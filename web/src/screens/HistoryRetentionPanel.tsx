import { Alert, Button, Group, Loader, NumberInput, Paper, Stack, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { useResource } from '../useResource';

const defaultKeep = 100;
const minKeep = 10;
const maxKeep = 100000;

interface HistoryRetentionPanelProps {
  api: ApiClient;
  canWrite: boolean;
  onSaved(): void;
  onSessionLost(): void;
}

// HistoryRetentionPanel sets how many saved versions the history keeps, and says how many a lower value removes.
export function HistoryRetentionPanel({ api, canWrite, onSaved, onSessionLost }: HistoryRetentionPanelProps) {
  const load = useCallback(() => api.systemSettings(), [api]);
  const resource = useResource(load, onSessionLost);
  const [draft, setDraft] = useState<number | null>(null);
  const [count, setCount] = useState<{ keep: number; removes: number } | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const saved = resource.data?.value.history.keepSavedVersions ?? defaultKeep;
  const keep = draft ?? saved;
  const valid = Number.isInteger(keep) && keep >= minKeep && keep <= maxKeep;
  const lowered = resource.data !== undefined && valid && keep < saved;

  useEffect(() => {
    if (!lowered) return;
    let current = true;
    const timer = setTimeout(() => {
      api.retentionRemovals(keep).then((answer) => { if (current) setCount({ keep, removes: answer.removes }); }, () => {});
    }, 300);
    return () => { current = false; clearTimeout(timer); };
  }, [api, keep, lowered]);

  async function save() {
    setBusy(true);
    setMessage('');
    try {
      await api.saveSystemSettings({ history: { keepSavedVersions: keep } }, resource.data?.version ?? '0');
      setDraft(null);
      onSaved();
      await resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) onSessionLost();
      else setMessage(saveFailure(error, new Map(), t('changes.retention.what')));
    } finally {
      setBusy(false);
    }
  }

  if (resource.data === undefined) {
    return resource.error ? <Alert color="red" role="alert" title={t('changes.retention.requestFailed')}>{resource.error}</Alert> : <Loader aria-label={t('changes.retention.loading')} />;
  }
  const removes = lowered && count?.keep === keep ? count.removes : 0;
  return (
    <Paper withBorder p="md">
      <Stack>
        <div><Title order={3} size="h4">{t('changes.retention.title')}</Title><Text size="sm" c="dimmed">{t('changes.retention.description')}</Text></div>
        {message && <Alert color="red" role="alert">{message}</Alert>}
        <Group align="flex-end">
          <NumberInput label={t('changes.retention.keep')} min={minKeep} max={maxKeep} allowDecimal={false} allowNegative={false} value={keep} disabled={!canWrite || busy}
            onChange={(value) => setDraft(typeof value === 'number' ? value : Number.NaN)} error={valid ? undefined : t('changes.retention.range', { min: minKeep, max: maxKeep })} />
          {canWrite && <Button loading={busy} disabled={!valid || keep === saved} onClick={() => void save()}>{t('common.save')}</Button>}
        </Group>
        {removes > 0 && <Alert color="yellow" role="status">{t('changes.retention.removes', { count: removes })}</Alert>}
      </Stack>
    </Paper>
  );
}
