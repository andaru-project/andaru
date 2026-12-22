import { Alert, Button, Fieldset, Group, NativeSelect, Paper, Stack, Switch, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useCallback, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { hourOptions, minuteOptions, settingsErrors, settingsPayload, weekdayOptions, type PfbIPSettings, type PfbSlot } from '../pfblockerng';
import type { SavedObject, Session } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';

interface PfbGeneralScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

const mono = { input: 'mono-input' };
// Example values, typed as is in any language.
const examples = { hosts: '192.0.2.10\n198.51.100.0/24' };

interface Draft {
  scheduledUpdates: boolean;
  updateAt: PfbSlot;
  windowOn: boolean;
  windowStart: string;
  windowEnd: string;
  maxFailures: string;
  blockPrivateHosts: boolean;
  allowedHosts: string;
}

function draftOf(s: PfbIPSettings | null): Draft {
  const [start, end] = (s?.applyWindow ?? '').split('-');
  return {
    scheduledUpdates: s?.scheduledUpdates ?? true,
    updateAt: s?.updateAt ?? { weekday: 7, hour: 0, minute: 0 },
    windowOn: Boolean(s?.applyWindow),
    windowStart: start || '00:00',
    windowEnd: end || '06:00',
    maxFailures: String(s?.maxFailures ?? 0),
    blockPrivateHosts: s?.blockPrivateHosts ?? true,
    allowedHosts: (s?.allowedHosts ?? []).join('\n'),
  };
}

const time = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;

// The general settings of pfBlockerNG, as its General page on pfSense has them: when lists update, and how downloads fail.
export function PfbGeneralScreen({ api, session, onSaved, onSessionLost }: PfbGeneralScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const resource = useResource(useCallback(async () => {
    const saved = await api.pfbSettings();
    return { saved };
  }, [api]), onSessionLost);
  return (
    <Stack>
      <div>
        <Title order={2}>{t('pfb.general.title')}</Title>
        <Text c="dimmed">{t('pfb.general.intro')}</Text>
      </div>
      <Loaded resource={resource} what={t('pfb.general.what')}>
        {({ saved }) => <GeneralForm key={saved?.version ?? '0'} api={api} saved={saved} canWrite={canWrite} onSessionLost={onSessionLost}
          onSaved={() => { onSaved(); void resource.reload(); }} onConflict={() => void resource.reload()} />}
      </Loaded>
    </Stack>
  );
}

function GeneralForm({ api, saved, canWrite, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; saved: SavedObject<PfbIPSettings> | null; canWrite: boolean; onSaved(): void; onConflict(): void; onSessionLost(): void;
}) {
  const [draft, setDraft] = useState(() => draftOf(saved?.value ?? null));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const patch = (change: Partial<Draft>) => { setDraft((d) => ({ ...d, ...change })); setDone(false); };
  const slot = (change: Partial<PfbSlot>) => patch({ updateAt: { ...draft.updateAt, ...change } });

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = new Map<string, string>();
    if (draft.windowOn && (!time.test(draft.windowStart) || !time.test(draft.windowEnd))) found.set('applyWindow', t('pfb.general.window.check'));
    if (found.size > 0) { setErrors(found); return; }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    const hosts = draft.allowedHosts.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
    try {
      await api.savePfbSettings(settingsPayload(saved?.value ?? null, {
        scheduledUpdates: draft.scheduledUpdates,
        updateAt: draft.updateAt,
        applyWindow: draft.windowOn ? `${draft.windowStart}-${draft.windowEnd}` : undefined,
        maxFailures: Number(draft.maxFailures),
        blockPrivateHosts: draft.blockPrivateHosts,
        allowedHosts: draft.blockPrivateHosts && hosts.length > 0 ? hosts : undefined,
      }), saved?.version ?? '0');
      setDone(true);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const fields = settingsErrors(error);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('pfb.settings.what')));
      if (error instanceof ApiError && error.status === 412) onConflict();
    } finally {
      setBusy(false);
    }
  }

  const err = (k: string) => errors.get(k);
  return (
    <form onSubmit={(e) => void submit(e)} noValidate>
      <Stack>
        {failure && <Alert color="red" role="alert" title={t('pfb.settings.notSaved')}>{failure}</Alert>}
        {done && <Alert color="green" role="status" title={t('pfb.settings.saved')} withCloseButton closeButtonLabel={t('common.dismissNotice')} onClose={() => setDone(false)}>{t('pfb.settings.savedText')}</Alert>}
        <Fieldset variant="unstyled" disabled={busy || !canWrite}>
          <Stack>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-scheduling">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-scheduling">{t('pfb.general.scheduling')}</Title>
                <Switch label={t('pfb.general.scheduled.label')} description={t('pfb.general.scheduled.help')} checked={draft.scheduledUpdates} error={err('scheduledUpdates')}
                  onChange={(e) => patch({ scheduledUpdates: e.currentTarget.checked })} />
                {draft.scheduledUpdates && (
                  <Stack gap={4}>
                    <Group gap="xs" align="flex-end" wrap="wrap">
                      <NativeSelect label={t('pfb.slot.weekday')} data={weekdayOptions()} value={String(draft.updateAt.weekday)} onChange={(e) => slot({ weekday: Number(e.currentTarget.value) })} />
                      <NativeSelect label={t('pfb.slot.hour')} data={hourOptions} value={String(draft.updateAt.hour)} onChange={(e) => slot({ hour: Number(e.currentTarget.value) })} />
                      <NativeSelect label={t('pfb.slot.minute')} data={minuteOptions} value={String(draft.updateAt.minute)} onChange={(e) => slot({ minute: Number(e.currentTarget.value) })} />
                    </Group>
                    <Text size="xs" c="dimmed">{t('pfb.general.updateAt.help')}</Text>
                    {err('updateAt') && <Text size="xs" className="error-text" role="alert">{err('updateAt')}</Text>}
                  </Stack>
                )}
                {!draft.scheduledUpdates && <Text size="sm" c="dimmed">{t('pfb.general.scheduled.offHelp')}</Text>}
                <Switch label={t('pfb.general.window.label')} description={t('pfb.general.window.help')} checked={draft.windowOn} onChange={(e) => patch({ windowOn: e.currentTarget.checked })} />
                {draft.windowOn && (
                  <Group gap="xs" align="flex-start" wrap="wrap">
                    <TextInput type="time" step={900} classNames={mono} label={t('pfb.general.window.start')} value={draft.windowStart} error={err('applyWindow')} onChange={(e) => patch({ windowStart: e.currentTarget.value })} />
                    <TextInput type="time" step={900} classNames={mono} label={t('pfb.general.window.end')} value={draft.windowEnd} onChange={(e) => patch({ windowEnd: e.currentTarget.value })} />
                  </Group>
                )}
              </Stack>
            </Paper>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-downloads">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-downloads">{t('pfb.general.downloads')}</Title>
                <NativeSelect label={t('pfb.general.maxFailures.label')} description={t('pfb.general.maxFailures.help')} error={err('maxFailures')} w="fit-content"
                  data={[{ value: '0', label: t('pfb.general.maxFailures.none') }, ...[1, 2, 3, 4, 5, 6].map((n) => ({ value: String(n), label: String(n) }))]}
                  value={draft.maxFailures} onChange={(e) => patch({ maxFailures: e.currentTarget.value })} />
                <Switch label={t('pfb.general.private.label')} description={t('pfb.general.private.help')} checked={draft.blockPrivateHosts} error={err('blockPrivateHosts')}
                  onChange={(e) => patch({ blockPrivateHosts: e.currentTarget.checked })} />
                {draft.blockPrivateHosts && (
                  <Textarea label={t('pfb.general.allowed.label')} description={t('pfb.general.allowed.help')} classNames={mono} autosize minRows={2} maxRows={8}
                    placeholder={examples.hosts} value={draft.allowedHosts} error={err('allowedHosts')} onChange={(e) => patch({ allowedHosts: e.currentTarget.value })} />
                )}
                <Text size="sm" c="dimmed">{t('pfb.general.scripts')}</Text>
              </Stack>
            </Paper>
          </Stack>
        </Fieldset>
        {canWrite ? (
          <Group justify="flex-end"><Button type="submit" loading={busy}>{t('common.save')}</Button></Group>
        ) : <Text size="sm" c="dimmed">{t('pfb.settings.readOnly')}</Text>}
      </Stack>
    </form>
  );
}
