import { Alert, Button, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import { reportError, type ApiClient } from '../api';
import { t } from '../i18n';

// NewerCatalog offers the feeds catalog that waits, to whoever may put it to use.
export function NewerCatalog({ api, waiting, onUsed, onSessionLost }: { api: ApiClient; waiting?: string; onUsed(): void; onSessionLost(): void }) {
  const [busy, setBusy] = useState(false);
  const [used, setUsed] = useState<string>();
  const [failed, setFailed] = useState<{ version: string; error: string }>();

  async function use(version: string) {
    setBusy(true);
    setFailed(undefined);
    try {
      await api.pfbUseCatalog(version);
      setUsed(version);
      onUsed();
    } catch (requestError) {
      reportError(requestError, onSessionLost, (error) => setFailed({ version, error }));
    } finally {
      setBusy(false);
    }
  }

  // The catalog on the page still names the version just put to use until it is read again.
  if (!waiting || waiting === used) return used && <Alert color="green" role="status" title={t('pfb.feeds.newer.used')}>{t('pfb.feeds.newer.usedText')}</Alert>;
  return (
    <Alert role="status" title={t('pfb.feeds.newer.title')}>
      <Stack gap="xs" align="flex-start">
        <Text size="sm">{t('pfb.feeds.newer.text')}</Text>
        {failed?.version === waiting && <Text size="sm" className="error-text" role="alert">{failed.error}</Text>}
        <Button size="xs" loading={busy} onClick={() => void use(waiting)}>{t('pfb.feeds.newer.use')}</Button>
      </Stack>
    </Alert>
  );
}
