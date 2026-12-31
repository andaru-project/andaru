import { Alert, Anchor, Button, Group, Text } from '@mantine/core';
import { useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiClient, reportError } from './api';
import { t } from './i18n';
import { askedFor, clock, pendingNotice, useCountdown, useSecondsLeft, type ChangeState } from './changes';
import { useTimeZone } from './timezone';
import type { Session } from './types';

interface PendingNoticeProps {
  api: ApiClient;
  session: Session;
  state: ChangeState | undefined;
  onChanged(): void;
  onSessionLost(): void;
}

export function PendingNotice({ api, session, state, onChanged, onSessionLost }: PendingNoticeProps) {
  const timeZone = useTimeZone();
  const notice = state ? pendingNotice(state) : null;
  const remaining = useCountdown(state?.windowEnd);
  const over = useSecondsLeft(state?.windowEnd) === 0; // the engine confirms nothing after that
  // busyID is the apply that a request is out for: one that hangs says nothing about the next apply.
  const [busyID, setBusyID] = useState('');
  const pressed = useRef('');
  // An error belongs to the apply it was about; another apply's notice does not show it.
  const [error, setError] = useState({ apply: '', message: '' });

  async function finish(id: string, action: 'confirmation' | 'rollback') {
    pressed.current = id;
    setBusyID(id);
    setError({ apply: '', message: '' });
    try {
      await api.finishApply(id, action);
    } catch (requestError) {
      reportError(requestError, onSessionLost, (message) => { if (pressed.current === id) setError({ apply: id, message }); });
    } finally {
      setBusyID((current) => current === id ? '' : current);
      onChanged();
    }
  }

  if (!notice) return null;
  const review = t(session.capabilities.includes('configuration.apply') ? 'pending.review' : 'pending.reviewOnly');
  if (notice.kind === 'unapplied') {
    return (
      <Alert color="yellow" role="status" aria-label={t('pending.unapplied')} py="xs">
        <Group justify="space-between" wrap="nowrap">
          <Text className="alert-line" size="sm" fw={700}>{t('pending.unapplied')}</Text>
          <Button component={Link} to="/changes" size="xs" flex="none">{review}</Button>
        </Group>
      </Alert>
    );
  }
  if (notice.kind === 'activating') return <Alert color="blue" role="status" title={t('pending.activating', { version: notice.apply.savedVersion })} />;
  if (notice.kind === 'failed' || notice.kind === 'rolled_back') {
    return <Alert color={askedFor(notice.apply) ? 'blue' : 'red'} role="status" title={notice.kind === 'failed' ? t('pending.failed') : t('pending.rolledBack')}><Group><Anchor component={Link} to="/changes">{t('pending.details')}</Anchor></Group></Alert>;
  }
  const { apply } = notice;
  const busy = busyID === apply.id;
  return (
    <Alert color="orange" role="status" title={t('pending.awaiting', { time: apply.deadline ? clock(apply.deadline, timeZone) : t('pending.unknownTime') })}>
      <Group>
        {remaining && <Text size="sm" className="tabular">{t('pending.remaining', { remaining })}</Text>}
        {session.capabilities.includes('configuration.confirm') && <Button size="xs" disabled={busy || over} onClick={() => void finish(apply.id, 'confirmation')}>{t('pending.confirm')}</Button>}
        {session.capabilities.includes('configuration.apply') && <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => void finish(apply.id, 'rollback')}>{t('pending.rollBack')}</Button>}
        <Anchor component={Link} to="/changes">{review}</Anchor>
      </Group>
      {error.apply === apply.id && <Text className="error-text" size="sm" role="alert" mt="xs">{error.message}</Text>}
    </Alert>
  );
}
