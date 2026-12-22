import { Group, NativeSelect, Paper, Stack, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useCallback, useRef } from 'react';
import { ApiClient } from '../api';
import { t } from '../i18n';
import { pfbDefaultSettings, secretPayload, slotLabel, type PfbIPSettings, type PfbSlot } from '../pfblockerng';
import type { Session } from '../types';
import { usePfbSettingsForm, type LoadedSettings } from '../pfbSettingsForm';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { Linked, SecretField, SettingsFrame, SlotFields, Toggle } from './PfbSettingsForm';

interface PfbGeneralScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

const mono = { input: 'mono-input' };
// Example values, typed as is in any language.
const examples = { hosts: '192.0.2.10\n198.51.100.0/24', proxy: 'http://proxy.example.com:3128' };

interface Draft {
  scheduledUpdates: boolean;
  updateAt: PfbSlot;
  windowOn: boolean;
  windowStart: string;
  windowEnd: string;
  maxFailures: string;
  blockPrivateHosts: boolean;
  allowedHosts: string;
  checkText: boolean;
  proxyOn: boolean;
  proxyUrl: string;
  proxyUser: string;
  proxyPassword: string;
  dropPassword: boolean;
}

function draftOf(s: PfbIPSettings | null): Draft {
  const [start, end] = (s?.applyWindow ?? '').split('-');
  return {
    scheduledUpdates: s?.scheduledUpdates ?? pfbDefaultSettings.scheduledUpdates,
    updateAt: s?.updateAt ?? pfbDefaultSettings.updateAt,
    windowOn: Boolean(s?.applyWindow),
    windowStart: start || '00:00',
    windowEnd: end || '06:00',
    maxFailures: String(s?.maxFailures ?? 0),
    blockPrivateHosts: s?.blockPrivateHosts ?? pfbDefaultSettings.blockPrivateHosts,
    allowedHosts: (s?.allowedHosts ?? []).join('\n'),
    checkText: Boolean(s?.checkText),
    proxyOn: Boolean(s?.proxy),
    proxyUrl: s?.proxy?.url ?? '',
    proxyUser: s?.proxy?.username ?? '',
    proxyPassword: '',
    dropPassword: false,
  };
}

const time = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;

// The general settings of pfBlockerNG, as its General page on pfSense has them: when lists update, and how they download.
export function PfbGeneralScreen({ api, session, onSaved, onSessionLost }: PfbGeneralScreenProps) {
  const readSeq = useRef(0);
  const resource = useResource(useCallback(async () => {
    const seq = ++readSeq.current;
    return { saved: await api.pfbSettings(), seq } satisfies LoadedSettings;
  }, [api]), onSessionLost);
  return (
    <Stack>
      <div>
        <Title order={2}>{t('pfb.general.title')}</Title>
        <Text c="dimmed"><Linked text={(place) => t('pfb.general.intro', { place })} to="/pfblockerng/ip" place={t('page.pfblockerng.ip')} /></Text>
      </div>
      <Loaded resource={resource} what={t('pfb.general.what')}>
        {(loaded) => <GeneralForm api={api} loaded={loaded} readSeq={readSeq} canWrite={session.capabilities.includes('configuration.write')} onSessionLost={onSessionLost}
          onSaved={() => { onSaved(); void resource.reload(); }} onConflict={() => void resource.reload()} />}
      </Loaded>
    </Stack>
  );
}

function GeneralForm({ api, loaded, readSeq, canWrite, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; onSaved(): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  const storedPassword = saved?.proxy?.password;
  const readOnly = !canWrite;

  const minutes = (hhmm: string) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));
  const check = () => {
    const found = new Map<string, string>();
    if (draft.windowOn && (!time.test(draft.windowStart) || !time.test(draft.windowEnd))) found.set('applyWindow', t('pfb.general.window.check'));
    // Core looks each quarter hour, so a shorter window may never be seen open; it may run over midnight.
    else if (draft.windowOn && (minutes(draft.windowEnd) - minutes(draft.windowStart) + 1440) % 1440 < 15) found.set('applyWindow', t('pfb.general.window.short'));
    if (draft.proxyOn && !draft.proxyUrl.trim()) found.set('proxy/url', t('pfb.ipSettings.proxy.check'));
    return found;
  };
  const change = () => {
    const hosts = draft.allowedHosts.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
    const password = draft.dropPassword ? undefined : secretPayload(draft.proxyPassword, storedPassword, 'pfb_proxy');
    return {
      scheduledUpdates: draft.scheduledUpdates,
      updateAt: draft.updateAt,
      applyWindow: draft.windowOn ? `${draft.windowStart}-${draft.windowEnd}` : undefined,
      maxFailures: Number(draft.maxFailures),
      blockPrivateHosts: draft.blockPrivateHosts,
      // Kept while blocking is off, as the list it was.
      allowedHosts: hosts.length > 0 ? hosts : undefined,
      checkText: draft.checkText,
      proxy: draft.proxyOn ? { url: draft.proxyUrl.trim(), ...(draft.proxyUser ? { username: draft.proxyUser } : {}), ...(password ? { password } : {}) } : undefined,
    };
  };

  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('common.save')} onSubmit={(e) => void form.submit(e, check, change)}>
      <Stack>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-scheduling">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-scheduling">{t('pfb.general.scheduling')}</Title>
            <Toggle readOnly={readOnly} label={t('pfb.general.scheduled.label')} description={t('pfb.general.scheduled.help')} checked={draft.scheduledUpdates} error={err('scheduledUpdates')}
              onChange={(scheduledUpdates) => patch({ scheduledUpdates })} />
            {draft.scheduledUpdates && (readOnly ? <Text size="sm">{slotLabel(draft.updateAt)}</Text> : (
              <Stack gap={4}>
                <SlotFields slot={draft.updateAt} onChange={(updateAt) => patch({ updateAt })} />
                <Text size="xs" c="dimmed">{t('pfb.general.updateAt.help')}</Text>
                {err('updateAt') && <Text size="xs" className="error-text" role="alert">{err('updateAt')}</Text>}
              </Stack>
            ))}
            {!draft.scheduledUpdates && <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.general.scheduled.offHelp', { place })} to="/pfblockerng/update" place={t('page.pfblockerng.update')} /></Text>}
            <Toggle readOnly={readOnly} label={t('pfb.general.window.label')} description={t('pfb.general.window.help')} checked={draft.windowOn} onChange={(windowOn) => patch({ windowOn })} />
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
            <Toggle readOnly={readOnly} label={t('pfb.general.private.label')} description={t('pfb.general.private.help')} checked={draft.blockPrivateHosts} error={err('blockPrivateHosts')}
              onChange={(blockPrivateHosts) => patch({ blockPrivateHosts })} />
            {(draft.blockPrivateHosts || err('allowedHosts')) && ( // kept while blocking is off: shown again when refused
              <Textarea label={t('pfb.general.allowed.label')} description={t('pfb.general.allowed.help')} classNames={mono} autosize minRows={2} maxRows={8}
                placeholder={examples.hosts} value={draft.allowedHosts} error={err('allowedHosts')} onChange={(e) => patch({ allowedHosts: e.currentTarget.value })} />
            )}
            <Toggle readOnly={readOnly} label={t('pfb.ipSettings.checkText.label')} description={t('pfb.ipSettings.checkText.help')} checked={draft.checkText} error={err('checkText')}
              onChange={(checkText) => patch({ checkText })} />
            <Toggle readOnly={readOnly} label={t('pfb.ipSettings.proxy.label')} description={t('pfb.ipSettings.proxy.help')} checked={draft.proxyOn} onChange={(proxyOn) => patch({ proxyOn })} />
            {draft.proxyOn && (
              <Stack gap="xs" pl={{ base: 0, xs: 'xl' }}>
                <TextInput label={t('pfb.ipSettings.proxy.url')} description={t('pfb.ipSettings.proxy.urlHelp')} required classNames={mono} maxLength={512} placeholder={examples.proxy}
                  value={draft.proxyUrl} error={err('proxy/url') ?? err('proxy')} onChange={(e) => patch({ proxyUrl: e.currentTarget.value })} />
                <TextInput label={t('pfb.ipSettings.proxy.username')} maxLength={256} value={draft.proxyUser} error={err('proxy/username')} onChange={(e) => patch({ proxyUser: e.currentTarget.value })} />
                <SecretField label={t('common.password')} stored={storedPassword} value={draft.proxyPassword} dropped={draft.dropPassword} error={err('proxy/password')}
                  onChange={(proxyPassword) => patch({ proxyPassword, dropPassword: false })} onDrop={() => patch({ dropPassword: !draft.dropPassword, proxyPassword: '' })} />
              </Stack>
            )}
            <Text size="sm" c="dimmed">{t('pfb.general.scripts')}</Text>
          </Stack>
        </Paper>
      </Stack>
    </SettingsFrame>
  );
}
