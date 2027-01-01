import { Alert, Paper, Stack, Text, Title } from '@mantine/core';
import type { ApiClient } from '../api';
import { locale, t } from '../i18n';
import type { PfbIPSettings, PfbStatus } from '../pfblockerng';
import { usePfbSettingsForm, type FormOnTab, type LoadedSettings } from '../pfbSettingsForm';
import { Linked, SettingsFrame, Toggle } from '../screens/PfbSettingsForm';

const number = new Intl.NumberFormat(locale);
const draftOf = (s: PfbIPSettings | null) => ({ on: s?.haproxy ?? false });

// HAProxyForm is the switch that lets the HAProxy add-on ask pfBlockerNG about each client, and what pfBlockerNG says of it.
export function HAProxyForm({ api, loaded, readSeq, canWrite, status, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf, shown, onRefused, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  // What runs follows what is applied, not what is saved: Core's word of it, null when it is saved on and Core does not
  // answer HAProxy, and undefined, with no State section, when there is nothing to say.
  const state = status?.haproxy ?? (status && saved?.haproxy ? null : undefined);
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.haproxy.save')} onSubmit={(e) => void form.submit(e, () => new Map(), () => ({ haproxy: draft.on || undefined }))}>
      <Stack>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-haproxy">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-haproxy">{t('pfb.haproxy.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.haproxy.intro')}</Text>
            <Toggle readOnly={!canWrite} label={t('pfb.haproxy.on')} checked={draft.on} error={err('haproxy')} onChange={(on) => patch({ on })} />
            <Text size="sm">{t('pfb.haproxy.addon')}</Text>
            <Text size="sm">{t('pfb.haproxy.failOpen')}</Text>
            <Text size="sm" c="dimmed">{t('pfb.haproxy.when')}</Text>
          </Stack>
        </Paper>
        {state !== undefined && (
          <Paper withBorder p="md" component="section" aria-labelledby="pfb-haproxy-state">
            <Stack gap="sm">
              <Title order={3} size="h5" id="pfb-haproxy-state">{t('pfb.haproxy.state.title')}</Title>
              {state === null && <Text size="sm">{t('pfb.haproxy.state.notApplied')}</Text>}
              {state?.listening === null && <Alert color="orange" role="status">{t('pfb.haproxy.state.unknown')}</Alert>}
              {state?.listening === false && <Alert color="orange" role="status"><Linked text={(place) => t('pfb.haproxy.state.closed', { place })} to="/system/logs" place={t('pfb.page.logs')} /></Alert>}
              {state?.listening && (
                <>
                  <Text size="sm">{t('pfb.haproxy.state.listening')}</Text>
                  <Text size="sm" className="tabular">{t('pfb.haproxy.state.counts', { asked: number.format(state.asked), refused: number.format(state.refused), errors: number.format(state.errors) })}</Text>
                </>
              )}
            </Stack>
          </Paper>
        )}
      </Stack>
    </SettingsFrame>
  );
}
