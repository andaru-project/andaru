import { Alert, Badge, Button, Group, Loader, Modal, ScrollArea, Select, Stack, Table, Text, Textarea, Title } from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Page, Role, Session, Token, TokenIssueResponse, User } from '../types';
import { SaveAlert } from './SaveAlert';
import { TokenDialog } from './TokenDialog';

interface TokensScreenProps { api: ApiClient; session: Session; onSessionLost(): void }

export function TokensScreen({ api, session, onSessionLost }: TokensScreenProps) {
  const timeZone = useTimeZone();
  const canManageAll = session.capabilities.includes('tokens.manageAll');
  const ownUser = useMemo<User>(() => ({ id: session.account.id, login: session.account.login, displayName: session.account.displayName, kind: 'human', enabled: true, roleIds: [], revision: 0, createdAt: 0, updatedAt: 0, external: session.account.external }), [session.account]);
  const [users, setUsers] = useState<User[]>([ownUser]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [nextUsers, setNextUsers] = useState('');
  const [accountId, setAccountId] = useState(session.account.id);
  // The owner whose tokens are wanted: an earlier one's late answer is dropped.
  const owner = useRef(session.account.id);
  // The owner's tokens, once they are read.
  const [tokens, setTokens] = useState<Token[] | null>(null);
  const [nextTokens, setNextTokens] = useState('');
  const [creating, setCreating] = useState(false);
  const [issued, setIssued] = useState<TokenIssueResponse | null>(null);
  const [revoke, setRevoke] = useState<Token | null>(null);
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const handleError = useCallback((requestError: unknown) => {
    reportError(requestError, onSessionLost, setError);
  }, [onSessionLost]);

  const loadTokens = useCallback(async (target: string) => {
    const page = await api.listTokens(target);
    if (owner.current !== target) return;
    setTokens(page.items);
    setNextTokens(page.nextCursor ?? '');
  }, [api]);

  useEffect(() => {
    async function load() {
      setLoading(true);
      setError('');
      try {
        let userPage: Page<User> = { items: [ownUser] };
        let liveRoles: Role[] = [];
        if (canManageAll) [userPage, liveRoles] = await Promise.all([api.listUsers(), api.allLiveRoles()]);
        setUsers(userPage.items.some((user) => user.id === ownUser.id) ? userPage.items : [ownUser, ...userPage.items]);
        setNextUsers(userPage.nextCursor ?? '');
        setRoles(liveRoles);
        await loadTokens(session.account.id);
      } catch (requestError) {
        if (owner.current === session.account.id) handleError(requestError);
      } finally {
        if (owner.current === session.account.id) setLoading(false);
      }
    }
    void load();
  }, [api, canManageAll, handleError, loadTokens, ownUser, session.account.id]);

  const target = users.find((user) => user.id === accountId) ?? ownUser;
  const availableCapabilities = useMemo(() => {
    if (target.id === session.account.id) return session.capabilities;
    const targetCapabilities = new Set(target.roleIds.flatMap((roleId) => roles.find((role) => role.id === roleId)?.capabilities ?? []));
    return session.capabilities.filter((capability) => targetCapabilities.has(capability));
  }, [roles, session.account.id, session.capabilities, target]);

  const everyCapability = roles.find((role) => role.builtIn === 'administrator')?.capabilities ?? [];
  // Without the administrator role, the dialog could not tell which scope needs the password. Only a session that may
  // export secrets, which no custom role may, can create a token with that scope; any other need not wait for the role.
  const canCreate = !loading && (!session.capabilities.includes('backups.exportSecrets') || everyCapability.length > 0);

  async function selectAccount(value: string | null) {
    if (!value) return;
    owner.current = value;
    setAccountId(value);
    setTokens(null);
    setNextTokens('');
    setError('');
    setLoading(true);
    try {
      await loadTokens(value);
    } catch (requestError) {
      if (owner.current === value) handleError(requestError);
    } finally {
      if (owner.current === value) setLoading(false);
    }
  }

  async function loadMoreUsers() {
    try {
      const page = await api.listUsers(nextUsers);
      setUsers((current) => [...current, ...page.items.filter((item) => !current.some((existing) => existing.id === item.id))]);
      setNextUsers(page.nextCursor ?? '');
    } catch (requestError) {
      handleError(requestError);
    }
  }

  async function loadMoreTokens() {
    try {
      const page = await api.listTokens(accountId, nextTokens);
      if (owner.current !== accountId) return;
      setTokens((current) => [...(current ?? []), ...page.items]);
      setNextTokens(page.nextCursor ?? '');
    } catch (requestError) {
      handleError(requestError);
    }
  }

  async function revokeToken() {
    if (!revoke) return;
    setError('');
    try {
      await api.revokeToken(revoke.selector);
      setRevoke(null);
      await loadTokens(accountId);
    } catch (requestError) {
      // Its notice is on the page, behind the question.
      setRevoke(null);
      handleError(requestError);
    }
  }

  const bearer = issued?.secret ? `${issued.selector}.${issued.secret}` : '';
  async function copyBearer() {
    if (!bearer || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(bearer);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end"><div><Title order={2}>{t('tokens.title')}</Title><Text c="dimmed">{t('tokens.description')}</Text></div>{!target.external && <Button disabled={!canCreate} onClick={() => setCreating(true)}>{t('tokens.create')}</Button>}</Group>
      {error && <SaveAlert title={t('tokens.failed')}>{error}</SaveAlert>}
      {canManageAll && <Group align="flex-end"><Select data={users.map((user) => ({ value: user.id, label: t('tokens.ownerOption', { name: user.displayName || user.login, login: user.login }) }))} label={t('tokens.owner')} searchable value={accountId} onChange={(value) => void selectAccount(value)} />{nextUsers && <Button variant="default" onClick={() => void loadMoreUsers()}>{t('users.loadMore')}</Button>}</Group>}
      {loading ? <Loader aria-label={t('tokens.loading')} /> : tokens?.length === 0 ? <Alert role="status">{t(target.external ? 'tokens.singleSignOn' : 'tokens.empty')}</Alert> : tokens && (
        <ScrollArea><Table className="data-table" striped><Table.Thead><Table.Tr><Table.Th>{t('tokens.column.name')}</Table.Th><Table.Th>{t('tokens.column.scope')}</Table.Th><Table.Th>{t('tokens.column.expiration')}</Table.Th><Table.Th>{t('tokens.column.lastUsed')}</Table.Th><Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead><Table.Tbody>{tokens.map((token) => <Table.Tr key={token.selector}><Table.Td data-label={t('tokens.column.name')}><Text fw={600}>{token.name}</Text><Text c="dimmed" size="xs">{token.selector}</Text></Table.Td><Table.Td data-label={t('tokens.column.scope')}>{token.scope.join(', ') || t('roles.noCapabilities')}</Table.Td><Table.Td data-label={t('tokens.column.expiration')} className="tabular">{token.noExpiry ? <Badge color="yellow">{t('tokens.noExpiry')}</Badge> : token.expiresAt ? formatTimestamp(token.expiresAt, timeZone) : '—'}</Table.Td><Table.Td data-label={t('tokens.column.lastUsed')} className="tabular">{token.lastUsedAt ? formatTimestamp(token.lastUsedAt, timeZone) : t('tokens.never')}</Table.Td><Table.Td data-label={t('common.actions')}>{token.revokedAt ? <Badge color="gray">{t('tokens.revoked')}</Badge> : <Button aria-label={t('tokens.revokeLabel', { name: token.name })} color="red" size="xs" variant="subtle" onClick={() => setRevoke(token)}>{t('tokens.revoke')}</Button>}</Table.Td></Table.Tr>)}</Table.Tbody></Table></ScrollArea>
      )}
      {nextTokens && <Button variant="default" onClick={() => void loadMoreTokens()}>{t('tokens.loadMore')}</Button>}
      {creating && <TokenDialog account={target} capabilities={availableCapabilities} everyCapability={everyCapability} onClose={() => setCreating(false)} onSessionLost={onSessionLost} onSave={(input) => api.createToken(input)} onIssued={(response) => { setIssued(response); void loadTokens(accountId); }} />}
      <Modal opened={Boolean(issued)} onClose={() => setIssued(null)} title={t('tokens.issued.title')} centered size="lg" closeOnClickOutside={false}><Stack><Alert color="yellow" role="alert">{t('tokens.issued.warning')}</Alert>{issued?.secretUnavailable ? <Alert color="red">{t('tokens.issued.unavailable')}</Alert> : <><Textarea aria-label={t('tokens.issued.secret')} autosize readOnly value={bearer} /><Button variant="default" onClick={() => void copyBearer()}>{copied ? t('tokens.issued.copied') : t('tokens.issued.copy')}</Button></>}<Button onClick={() => { setIssued(null); setCopied(false); }}>{t('tokens.issued.saved')}</Button></Stack></Modal>
      <Modal opened={Boolean(revoke)} onClose={() => setRevoke(null)} title={t('tokens.revokeTitle')} centered><Stack><Text>{t('tokens.revokeConfirm.before')}<strong>{revoke?.name}</strong>{t('tokens.revokeConfirm.after')}</Text><Group justify="flex-end"><Button variant="default" onClick={() => setRevoke(null)}>{t('common.cancel')}</Button><Button color="red" onClick={() => void revokeToken()}>{t('tokens.revokeTitle')}</Button></Group></Stack></Modal>
    </Stack>
  );
}
