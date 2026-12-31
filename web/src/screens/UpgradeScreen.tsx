import { Alert, Badge, Button, Group, Paper, Radio, Stack, Text, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { t } from '../i18n';
import type { Session, UpgradeView } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { ReloadButton } from './ReloadButton';
import { SaveAlert } from './SaveAlert';

interface UpgradeScreenProps {
  api: ApiClient;
  session: Session;
  onFinished(): void;
  onSessionLost(): void;
}

// Finish the upgrade (settings safe mode): one card per question the saved settings need, each listing the objects
// it is about and its choices, the one they read with now marked. A choice can raise a further question, so the page
// asks the engine again after each one. Saving needs configuration.write; others see the page read-only.
export function UpgradeScreen({ api, session, onFinished, onSessionLost }: UpgradeScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const [choices, setChoices] = useState<Record<string, string>>({});
  const load = useCallback(() => api.upgradePreview(choices), [api, choices]);
  const view = useResource(load, onSessionLost);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState('');
  // Answers belong to the head they were given for: when the saved settings move, they are cleared and asked again.
  const [head, setHead] = useState('');
  const [restarted, setRestarted] = useState(false);
  const latest = view.data?.savedVersion;
  if (latest !== undefined && latest !== head) {
    setHead(latest);
    if (head !== '' && Object.keys(choices).length > 0) {
      setChoices({});
      setRestarted(true);
    }
  }

  async function finish(current: UpgradeView) {
    setBusy(true);
    setError('');
    try {
      const result = await api.finishUpgrade(choices, current.savedVersion);
      setSaved(result.savedVersion);
      onFinished();
    } catch (requestError) {
      reportError(requestError, onSessionLost, setError);
      // The saved settings changed meanwhile: their questions are read again, against the new head, from no answers.
      if (requestError instanceof ApiError && requestError.status === 412) void view.reload();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack>
      <div>
        <Title order={2}>{t('page.system.upgrade')}</Title>
        <Text c="dimmed">{t('upgrade.description')}</Text>
      </div>
      {saved && <Alert color="green" role="status" title={t('upgrade.saved.title', { version: saved })}>{t('upgrade.saved.text')}</Alert>}
      {restarted && !saved && <Alert color="yellow" role="status" title={t('upgrade.restarted.title')}>{t('upgrade.restarted.text')}</Alert>}
      {!saved && view.error && <Group><ReloadButton resource={view} size="sm">{t('upgrade.retry')}</ReloadButton></Group>}
      {!saved && <Loaded resource={view} what={t('upgrade.what')}>
        {(current) => {
          if (current.questions.length === 0) return <Text>{t('upgrade.none')}</Text>;
          const open = current.questions.filter((question) => !question.answered);
          const openText = t('upgrade.open', { count: open.length });
          return (
            <Stack>
              {current.questions.map((question) => (
                <Paper key={question.id} withBorder p="md">
                  <Stack gap="xs">
                    <Radio.Group label={question.question} description={question.objects.length > 0 ? t('upgrade.about', { objects: question.objects.join(', ') }) : undefined} value={choices[question.id] ?? ''} onChange={(choice) => setChoices((given) => ({ ...given, [question.id]: choice }))}>
                      <Stack gap="xs">
                        {question.choices.map((choice) => (
                          <Radio key={choice.id} value={choice.id} disabled={!canWrite || busy} label={
                            <Group gap="xs">
                              <span>{choice.label}</span>
                              {choice.id === question.provisional && <Badge variant="light">{t('upgrade.current')}</Badge>}
                            </Group>
                          } description={choice.description} />
                        ))}
                      </Stack>
                    </Radio.Group>
                  </Stack>
                </Paper>
              ))}
              {error && <SaveAlert>{error}</SaveAlert>}
              {canWrite ? (
                <Group>
                  {/* While the questions for the latest choice load, the answers on screen may not be the ones asked. */}
                  <Button disabled={open.length > 0 || busy || view.loading || view.error !== ''} loading={busy} onClick={() => void finish(current)}>{t('upgrade.save')}</Button>
                  {open.length > 0 && <Text size="sm" c="dimmed">{openText}</Text>}
                </Group>
              ) : <Text c="dimmed">{t('upgrade.readOnly')}</Text>}
            </Stack>
          );
        }}
      </Loaded>}
    </Stack>
  );
}
