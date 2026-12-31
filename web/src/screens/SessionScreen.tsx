import { Alert, Badge, Button, Group, Modal, Paper, ScrollArea, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { chooseLocale, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session, WebSessionItem } from '../types';
import { useResource } from '../useResource';
import { LanguageSelect } from './LanguageSelect';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';

interface SessionScreenProps {
  api: ApiClient;
  session: Session;
  onSessionLost(): void;
}

function shortSessionId(id: string): string {
  return id.length > 8 ? `…${id.slice(-8)}` : id;
}

export function SessionScreen({ api, session, onSessionLost }: SessionScreenProps) {
  const timeZone = useTimeZone();
  const load = useCallback(async () => (await api.listSessions()).items, [api]);
  const resource = useResource(load, onSessionLost);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [confirmCurrent, setConfirmCurrent] = useState<WebSessionItem | null>(null);
  const [error, setError] = useState('');
  const [languageError, setLanguageError] = useState('');
  const [savingLanguage, setSavingLanguage] = useState(false);
  const revokingRef = useRef(false);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  async function revoke(item: WebSessionItem) {
    if (revokingRef.current) return;
    revokingRef.current = true;
    setRevokingId(item.id);
    setError('');
    try {
      try {
        await api.revokeSession(item.id);
      } catch (requestError) {
        // 404 means the session is already gone; treat it the same as a successful revocation.
        if (!(requestError instanceof ApiError && requestError.status === 404)) throw requestError;
      }
      if (item.current) {
        if (mountedRef.current) setConfirmCurrent(null);
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      setConfirmCurrent(null);
      await resource.reload();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) {
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      // Close the confirmation modal so the background error alert is visible and announced.
      setConfirmCurrent(null);
      reportError(requestError, onSessionLost, setError);
    } finally {
      revokingRef.current = false;
      if (mountedRef.current) setRevokingId(null);
    }
  }

  // The account's language follows its user to any browser; App applies it at sign-in.
  async function saveLanguage(language: string) {
    setSavingLanguage(true);
    setLanguageError('');
    try {
      await api.savePreferences({ ...(await api.preferences()), language });
      // Gone from this page: the pick is saved, and the next load applies it without reloading another page's form.
      if (mountedRef.current) chooseLocale(language);
    } catch (requestError) {
      // A lost session is reported even after leaving the page.
      reportError(requestError, onSessionLost, setLanguageError);
    } finally {
      if (mountedRef.current) setSavingLanguage(false);
    }
  }

  return (
    <Stack>
      <div>
        <Title order={2}>{t('page.system.session')}</Title>
        <Text c="dimmed">{t('session.description')}</Text>
      </div>
      <div className="widget-grid">
        <Paper withBorder p="md">
          <Text c="dimmed" size="sm">{t('session.account')}</Text>
          <Text fw={600}>{session.account.login}</Text>
        </Paper>
        <Paper withBorder p="md">
          <Text c="dimmed" size="sm">{t('session.expires')}</Text>
          <Text fw={600} className="tabular">{formatTimestamp(session.expiresAt, timeZone)}</Text>
        </Paper>
        <Paper withBorder p="md">
          <Text c="dimmed" size="sm">{t('session.idleTimeout')}</Text>
          <Text fw={600}>{t('session.minutes', { count: Math.round(session.idleTimeoutSeconds / 60) })}</Text>
        </Paper>
      </div>
      <Paper withBorder p="md">
        <Stack>
          {languageError && <SaveAlert title={t('session.languageFailed')}>{languageError}</SaveAlert>}
          <LanguageSelect disabled={savingLanguage} maw={320} onChange={(tag) => void saveLanguage(tag)} />
        </Stack>
      </Paper>
      <Paper withBorder p="md">
        <Text fw={600} mb="sm">{t('session.capabilities')}</Text>
        <Group gap="xs">
          {session.capabilities.length
            ? session.capabilities.map((capability) => <Badge key={capability} variant="light">{capability}</Badge>)
            : <Text c="dimmed">{t('session.noCapabilities')}</Text>}
        </Group>
      </Paper>

      <Paper withBorder p="md">
        <Stack>
          <Group justify="space-between" align="flex-end" wrap="wrap">
            <div>
              <Title order={3}>{t('session.active.title')}</Title>
              <Text size="sm" c="dimmed">{t('session.active.description')}</Text>
            </div>
            <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('notifications.refresh')}</Button>
          </Group>
          {error && <SaveAlert title={t('session.revokeFailed')}>{error}</SaveAlert>}
          <Loaded resource={resource} what={t('session.what')}>
            {(items) => (items.length === 0 ? (
              <Alert role="status">{t('session.none')}</Alert>
            ) : (
              <ScrollArea>
                <Table className="data-table" striped highlightOnHover verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th scope="col">{t('session.column.session')}</Table.Th>
                      <Table.Th scope="col">{t('session.column.created')}</Table.Th>
                      <Table.Th scope="col">{t('session.column.lastSeen')}</Table.Th>
                      <Table.Th scope="col">{t('session.column.expires')}</Table.Th>
                      <Table.Th scope="col">{t('session.column.action')}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {items.map((item, idx) => (
                      <Table.Tr key={item.id}>
                        <Table.Td data-label={t('session.column.session')}>
                          <Group gap="xs" wrap="nowrap">
                            {item.current ? (
                              <Badge size="sm" color="green" variant="light">{t('session.current')}</Badge>
                            ) : (
                              <Text size="sm">{t('session.numbered', { number: idx + 1 })}</Text>
                            )}
                            <Text size="xs" c="dimmed" ff="monospace">{shortSessionId(item.id)}</Text>
                          </Group>
                        </Table.Td>
                        <Table.Td data-label={t('session.column.created')} className="tabular">{formatTimestamp(item.createdAt, timeZone)}</Table.Td>
                        <Table.Td data-label={t('session.column.lastSeen')} className="tabular">{formatTimestamp(item.lastSeenAt, timeZone)}</Table.Td>
                        <Table.Td data-label={t('session.column.expires')} className="tabular">{formatTimestamp(item.expiresAt, timeZone)}</Table.Td>
                        <Table.Td data-label={t('session.column.action')}>
                          <Button
                            size="compact-xs"
                            variant="subtle"
                            color="red"
                            loading={revokingId === item.id}
                            disabled={revokingId !== null && revokingId !== item.id}
                            aria-label={item.current ? t('session.revokeCurrent') : t('session.revokeOther', { suffix: item.id.slice(-8) })}
                            onClick={() => {
                              if (item.current) setConfirmCurrent(item);
                              else void revoke(item);
                            }}
                          >
                            {t('session.revoke')}
                          </Button>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            ))}
          </Loaded>
        </Stack>
      </Paper>

      <Modal
        opened={confirmCurrent !== null}
        onClose={() => { if (!revokingRef.current) setConfirmCurrent(null); }}
        closeOnClickOutside={revokingId === null}
        closeOnEscape={revokingId === null}
        title={t('session.revokeCurrent')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: revokingId !== null }}
      >
        <Stack>
          <Text size="sm">{t('session.revokeCurrentText')}</Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={revokingId !== null} onClick={() => setConfirmCurrent(null)}>{t('common.cancel')}</Button>
            <Button color="red" loading={revokingId !== null} onClick={() => { if (confirmCurrent) void revoke(confirmCurrent); }}>{t('session.revokeConfirm')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
