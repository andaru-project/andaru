import { Alert, Button, Group, Loader, NumberInput, Paper, Stack, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { useResource } from '../useResource';
import type { SavedObject, SystemSettings } from '../types';
import { SaveAlert } from './SaveAlert';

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
  // What is typed: a number, or the text of a cleared or partial input, judged when it is saved.
  const [draft, setDraft] = useState<number | string | null>(null);
  const [tried, setTried] = useState(false);
  const [notice, setNotice] = useState('');
  // A count holds for the value it was asked for while the setting stays at the version it was asked with.
  const [count, setCount] = useState<{ keep: number; version: string; removes: number; failed?: boolean } | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  // What a save answered stands until the setting is read again, so a failed reload does not show the old value.
  const [stored, setStored] = useState<{ read: typeof resource.data; answer: SavedObject<SystemSettings> } | null>(null);
  const current = stored && stored.read === resource.data ? stored.answer : resource.data;
  const saved = current?.value.history.keepSavedVersions ?? defaultKeep;
  const typed = draft ?? saved;
  const keep = typeof typed === 'number' ? typed : Number.NaN;
  const valid = Number.isInteger(keep) && keep >= minKeep && keep <= maxKeep;
  // Any change asks: a history held back by a pending apply can be longer than the setting.
  const changed = resource.data !== undefined && valid && keep !== saved;
  const version = current?.version ?? '0';

  useEffect(() => {
    if (!changed) return;
    let current = true;
    const timer = setTimeout(() => {
      api.retentionRemovals(keep).then(
        (answer) => { if (current) setCount({ keep, version, removes: answer.removes }); },
        (error: unknown) => {
          if (!current) return;
          if (error instanceof ApiError && error.status === 401) onSessionLost();
          else setCount({ keep, version, removes: 0, failed: true });
        },
      );
    }, 300);
    return () => { current = false; clearTimeout(timer); };
  }, [api, keep, changed, version, onSessionLost]);

  async function save() {
    if (!valid) {
      setTried(true);
      return;
    }
    setBusy(true);
    setMessage('');
    setNotice('');
    try {
      setStored({ read: resource.data, answer: await api.saveSystemSettings({ history: { keepSavedVersions: keep } }, version) });
      setDraft(null);
      setNotice(t('changes.retention.saved'));
      onSaved();
      await resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) onSessionLost();
      else setMessage(saveFailure(error, new Map(), t('changes.retention.what'), 'page'));
      // Changed or deleted elsewhere: read it again, keeping the draft, so the next save names its version.
      if (error instanceof ApiError && (error.status === 412 || error.status === 404)) void resource.reload();
    } finally {
      setBusy(false);
    }
  }

  if (resource.data === undefined) {
    return resource.error ? <Alert color="red" role="alert" title={t('changes.retention.requestFailed')}>{resource.error}</Alert> : <Loader aria-label={t('changes.retention.loading')} />;
  }
  // Save waits for the count: the warning comes before the change is saved.
  const counted = changed && count?.keep === keep && count.version === version ? count : null;
  return (
    <Paper withBorder p="md">
      <Stack>
        <div><Title order={3} size="h4">{t('changes.retention.title')}</Title><Text size="sm" c="dimmed">{t('changes.retention.description')}</Text></div>
        {message && <SaveAlert>{message}</SaveAlert>}
        <NumberInput label={t('changes.retention.keep')} min={minKeep} max={maxKeep} allowDecimal={false} allowNegative={false} value={typed} disabled={!canWrite || busy}
            onChange={(value) => { setDraft(value); setTried(false); setNotice(''); setMessage(''); }}
            // An emptied input is judged on save; a number out of range at once.
            error={valid || (typed === '' && !tried) ? undefined : t('changes.retention.range', { min: minKeep, max: maxKeep })}
            // The button sits beside the input box itself, so an error below it does not misalign it.
            inputContainer={(input) => (
              <Group gap="xs" wrap="nowrap" align="center">
                <div style={{ maxWidth: '12rem' }}>{input}</div>
                {canWrite && <Button className="no-shrink" loading={busy || (changed && !counted)} disabled={typed === saved || (typeof typed === 'number' && !valid) || (valid && !counted)} onClick={() => void save()}>{t('common.save')}</Button>}
              </Group>
            )} />
        {counted?.failed && <Alert color="yellow" role="status">{t('changes.retention.countFailed')}</Alert>}
        {counted && counted.removes > 0 && <Alert color="yellow" role="status">{t('changes.retention.removes', { count: counted.removes })}</Alert>}
        {notice && <Alert role="status">{notice}</Alert>}
      </Stack>
    </Paper>
  );
}
