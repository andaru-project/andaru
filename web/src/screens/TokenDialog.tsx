import { Alert, Button, Checkbox, Group, Modal, PasswordInput, ScrollArea, Stack, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, apiErrorMessage, changeLost } from '../api';
import { t } from '../i18n';
import { useProviderAccount } from '../providerAccount';
import type { TokenIssueResponse, User } from '../types';
import { LocalAccountNeeded } from './LocalAccountNeeded';

type TokenField = 'name' | 'expiry' | 'password';

interface TokenDialogProps {
  account: Pick<User, 'id' | 'login' | 'kind'>;
  capabilities: string[];
  // everyCapability is every one there is: a token scoped to all of them stands in for a password, so the engine asks
  // for the signed-in account's to create it (#642). Empty when the session cannot issue one.
  everyCapability: string[];
  onClose(): void;
  onSessionLost(): void;
  onSave(input: { accountId: string; name: string; scope: string[]; expiresAt?: string; noExpiry: boolean; revokeOnPasswordChange?: boolean; password?: string }): Promise<TokenIssueResponse>;
  onIssued(response: TokenIssueResponse): void;
}

function expiryLimits(now = Date.now()) {
	const day = 86400000;
	return {
		min: new Date(now).toISOString().slice(0, 10),
		// The token expires at the end of the day, at most 365 days from now.
		max: new Date(now + 364 * day).toISOString().slice(0, 10),
	};
}

function defaultExpiry() {
	const date = new Date();
	date.setUTCDate(date.getUTCDate() + 90);
	return date.toISOString().slice(0, 10);
}

export function TokenDialog({ account, capabilities, everyCapability, onClose, onSessionLost, onSave, onIssued }: TokenDialogProps) {
  const [name, setName] = useState('');
  const [scope, setScope] = useState<string[]>([]);
  const [limits] = useState(expiryLimits);
  const [expiry, setExpiry] = useState(defaultExpiry);
  const [noExpiry, setNoExpiry] = useState(false);
  const [revokeOnPasswordChange, setRevokeOnPasswordChange] = useState(true);
  const [password, setPassword] = useState('');
  const nameRef = useRef<HTMLInputElement>(null);
  const expiryRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  // error is the engine's refusal; fieldError the one a field shows.
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState<{ field: TokenField; message: string } | null>(null);
  // lost says that the answer was lost: the token may have been created.
  const [lost, setLost] = useState(false);
  const [busy, setBusy] = useState(false);

  const holdsEvery = (value: string[]) => everyCapability.length > 0 && everyCapability.every((capability) => value.includes(capability));
  const needsPassword = holdsEvery(scope);
  const providerAccount = useProviderAccount();

  // A refused password is typed again: its field takes the focus, once, when the request's end has enabled it.
  const refusedRef = useRef(false);
  useEffect(() => {
    if (busy || !refusedRef.current) return;
    refusedRef.current = false;
    passwordRef.current?.focus();
  }, [busy]);

  function clearFieldError(field: TokenField) {
    if (fieldError?.field === field) setFieldError(null);
  }

  // A password typed for the full scope does not come back when a narrowed scope is widened again.
  function changeScope(next: string[]) {
    setScope(next);
    if (!holdsEvery(next)) {
      setPassword('');
      clearFieldError('password');
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setError('');
    const refused = !name.trim() ? { field: 'name' as const, message: t('tokens.dialog.nameRequired') }
      : !noExpiry && !expiry ? { field: 'expiry' as const, message: t('tokens.dialog.expiryRequired') }
      : !noExpiry && (expiry < limits.min || expiry > limits.max) ? { field: 'expiry' as const, message: t('tokens.dialog.expiryRange', limits) }
      : needsPassword && !password ? { field: 'password' as const, message: t('backups.sync.passwordRequired') } : null;
    setFieldError(refused);
    if (refused) {
      ({ name: nameRef, expiry: expiryRef, password: passwordRef })[refused.field].current?.focus();
      return;
    }
    setBusy(true);
    try {
      const response = await onSave({
        accountId: account.id,
        name: name.trim(),
        scope: [...scope].sort(),
        expiresAt: noExpiry ? undefined : new Date(`${expiry}T23:59:59.000Z`).toISOString(),
        noExpiry,
        revokeOnPasswordChange: account.kind === 'human' ? revokeOnPasswordChange : undefined,
        password: needsPassword ? password : undefined,
      });
      onIssued(response);
      onClose();
    } catch (requestError) {
      if (requestError instanceof Error && 'status' in requestError && requestError.status === 401) onSessionLost();
      else if (requestError instanceof ApiError && requestError.code === 'PASSWORD_INCORRECT') {
        setPassword('');
        setFieldError({ field: 'password', message: apiErrorMessage(requestError) });
        refusedRef.current = true;
      } else {
        setLost(changeLost(requestError));
        setError(changeLost(requestError) ? t('tokens.dialog.lost.text', { login: account.login, name: name.trim() }) : apiErrorMessage(requestError));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
      title={t('tokens.dialog.title', { login: account.login })} centered size="lg">
      <form onSubmit={(event) => void submit(event)} noValidate>
        <Stack>
          {error && <Alert color={lost ? 'yellow' : 'red'} role="alert" title={lost && t('tokens.dialog.lost')}>{error}</Alert>}
          <TextInput ref={nameRef} data-autofocus disabled={busy} error={fieldError?.field === 'name' ? fieldError.message : undefined} label={t('tokens.dialog.name')} maxLength={128} required value={name} onChange={(event) => { setName(event.currentTarget.value); clearFieldError('name'); }} />
          <Checkbox.Group label={t('tokens.dialog.scope')} value={scope} onChange={changeScope}>
            <ScrollArea.Autosize mah={220} mt="xs"><Stack gap="xs">{capabilities.map((capability) => <Checkbox key={capability} disabled={busy} label={capability} value={capability} />)}</Stack></ScrollArea.Autosize>
          </Checkbox.Group>
          <TextInput ref={expiryRef} disabled={busy || noExpiry} error={fieldError?.field === 'expiry' ? fieldError.message : undefined} label={t('tokens.dialog.expiry')} max={limits.max} min={limits.min} required={!noExpiry} type="date" value={expiry} onChange={(event) => { setExpiry(event.currentTarget.value); clearFieldError('expiry'); }} />
          <Checkbox checked={noExpiry} disabled={busy} label={t('tokens.dialog.noExpiry')} onChange={(event) => { setNoExpiry(event.currentTarget.checked); clearFieldError('expiry'); }} />
          {noExpiry && <Alert color="yellow" role="alert">{t('tokens.dialog.noExpiryWarning')}</Alert>}
          {account.kind === 'human' && <Checkbox checked={revokeOnPasswordChange} disabled={busy} label={t('tokens.dialog.revokeOnPasswordChange')} onChange={(event) => setRevokeOnPasswordChange(event.currentTarget.checked)} />}
          {needsPassword && providerAccount && <LocalAccountNeeded />}
          {needsPassword && !providerAccount && (
            <>
              <Alert color="yellow" role="status">{t('tokens.dialog.passwordNeeded')}</Alert>
              <PasswordInput ref={passwordRef} autoComplete="current-password" disabled={busy} label={t('users.password.current')} error={fieldError?.field === 'password' ? fieldError.message : undefined} maxLength={512} required
                value={password} onChange={(event) => { setPassword(event.currentTarget.value); clearFieldError('password'); }} />
            </>
          )}
          <Group justify="flex-end"><Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button><Button loading={busy} disabled={needsPassword && providerAccount} type="submit">{t('tokens.create')}</Button></Group>
        </Stack>
      </form>
    </Modal>
  );
}
