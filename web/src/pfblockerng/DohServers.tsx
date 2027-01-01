import { MultiSelect, Text } from '@mantine/core';
import { useCallback } from 'react';
import type { ApiClient } from '../api';
import { t } from '../i18n';
import { useResource } from '../useResource';
import { readDohServers } from './dnsApi';

// DohServers chooses which DNS over HTTPS servers are blocked: all, or those chosen. Without their list, those chosen can go, as can one
// that pfBlockerNG does not know any more. A list that does not read makes no choice wrong, so it is no error of the field.
export function DohServers({ api, value, error, readOnly = false, onChange, onSessionLost }: { api: ApiClient; value: string[]; error?: string; readOnly?: boolean; onChange(value: string[]): void; onSessionLost(): void }) {
  const known = useResource(useCallback(() => readDohServers(api), [api]), onSessionLost);
  const data = [...new Set([...(known.data ?? []), ...value])].map((server) => ({ value: server, label: known.data && !known.data.includes(server) ? t('pfb.dns.settings.dohServers.unknown', { server }) : server }));
  return (
    <MultiSelect label={t('pfb.dns.settings.dohServers')} description={<>{t('pfb.dns.settings.dohServers.help')}{known.error && <>{' '}<Text span inherit c="var(--mantine-color-error)">{known.error}</Text></>}</>} placeholder={value.length === 0 ? t('pfb.dns.settings.dohServers.all') : undefined} maw={480}
      data={data} value={value} error={error} readOnly={readOnly} searchable clearable maxDropdownHeight={320} nothingFoundMessage={t('pfb.dns.settings.dohServers.none')} onChange={onChange} />
  );
}
