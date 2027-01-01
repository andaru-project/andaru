import { Alert, Group, Paper, Stack, Text, Title } from '@mantine/core';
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
  // Core answers HAProxy from the IP groups and from CrowdSec: while neither is on, nothing answers, applied or not.
  const runs = Boolean(status?.lists.some((l) => l.family !== 'dns') || status?.crowdsec);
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
            <Text size="sm" c="dimmed">{t('pfb.haproxy.denyOnly')}</Text>
            <Text size="sm" c="dimmed">{t('pfb.haproxy.when')}</Text>
          </Stack>
        </Paper>
        {state !== undefined && (
          <Paper withBorder p="md" component="section" aria-labelledby="pfb-haproxy-state">
            <Stack gap="sm">
              <Title order={3} size="h5" id="pfb-haproxy-state">{t('pfb.haproxy.state.title')}</Title>
              {state === null && <Text size="sm">{t(runs ? 'pfb.haproxy.state.notApplied' : 'pfb.haproxy.state.nothingOn')}</Text>}
              {state?.listening === null && <Alert color="orange" role="status">{t('pfb.haproxy.state.unknown')}</Alert>}
              {state?.listening === false && <Alert color="orange" role="status"><Linked text={(place) => t('pfb.haproxy.state.closed', { place })} to="/system/logs" place={t('pfb.page.logs')} /></Alert>}
              {state?.listening && (
                <>
                  <Text size="sm">{t('pfb.haproxy.state.listening')}</Text>
                  {/* Core counts each question, which HAProxy sends with each request, and not each client; its errors are of the connection with HAProxy. */}
                  <Stack gap={4} role="group" aria-labelledby="pfb-haproxy-counts">
                    <Text size="sm" c="dimmed" id="pfb-haproxy-counts">{t('pfb.haproxy.state.since')}</Text>
                    <Group component="dl" gap="xl" m={0}>
                      {([['checked', state.asked], ['refused', state.refused], ['errors', state.errors]] as const).map(([name, count]) => (
                        <div key={name}>
                          <Text component="dt" size="sm" c="dimmed">{t(`pfb.haproxy.state.${name}`)}</Text>
                          <Text component="dd" size="sm" m={0} className="tabular">{number.format(count)}</Text>
                        </div>
                      ))}
                    </Group>
                  </Stack>
                </>
              )}
            </Stack>
          </Paper>
        )}
      </Stack>
    </SettingsFrame>
  );
}
