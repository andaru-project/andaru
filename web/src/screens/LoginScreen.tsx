import { Button, PasswordInput, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, apiErrorMessage, type ApiClient } from '../api';
import { chooseLocale, t } from '../i18n';
import { keepReturnPath } from '../pages';
import { LanguageSelect } from './LanguageSelect';
import type { Session } from '../types';
import { SignInCard } from './SignInCard';
import { useErrorField } from '../useErrorField';

interface LoginScreenProps {
  api: ApiClient;
  notice?: string;
  noticeTone?: 'info' | 'warning';
  onLogin(login: string, password: string): Promise<Session>;
}

export function LoginScreen({ api, notice, noticeTone, onLogin }: LoginScreenProps) {
  const [login, setLogin] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  // A box with no administrator yet signs nobody in: its password is set on the console.
  const [consoleRequired, setConsoleRequired] = useState(false);
  const [busy, setBusy] = useState(false);
  // The password is marked refused until it is typed again.
  const [invalid, setInvalid] = useState(false);
  // The button for the OpenID Connect provider shows once the engine says there is one: the form never waits for it.
  const [singleSignOn, setSingleSignOn] = useState(false);
  const [starting, setStarting] = useState(false);
  useEffect(() => { void api.singleSignOn().then(setSingleSignOn, () => {}); }, [api]);
  const passwordRef = useRef<HTMLInputElement>(null);
  useErrorField(passwordRef, invalid);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await onLogin(login, password);
    } catch (requestError) {
      setError(apiErrorMessage(requestError));
      const unset = requestError instanceof ApiError && requestError.code === 'ADMIN_PASSWORD_UNSET';
      setConsoleRequired(unset);
      // Only a refused credential is the field's fault; a lost connection is not.
      setInvalid(requestError instanceof ApiError && requestError.status === 401);
      setPassword('');
      // With no administrator, no password typed here helps: the alert sends the admin to the console instead.
      if (!unset) requestAnimationFrame(() => passwordRef.current?.focus());
    } finally {
      setBusy(false);
    }
  }

  async function startSingleSignOn() {
    setStarting(true);
    setError('');
    setConsoleRequired(false);
    setInvalid(false);
    try {
      const page = await api.startSingleSignOn();
      keepReturnPath();
      window.location.assign(page);
    } catch (requestError) {
      setError(apiErrorMessage(requestError));
    } finally {
      setStarting(false);
    }
  }

  return (
    <SignInCard title="Andaru" description={t('login.description')} notice={notice} noticeTone={noticeTone} error={error}
      errorTitle={consoleRequired ? t('login.consoleRequired') : undefined} busy={busy} onSubmit={submit}
      corner={<LanguageSelect compact disabled={busy} onChange={(tag) => chooseLocale(tag)} />}
      alternative={singleSignOn && <Button variant="default" loading={starting} onClick={() => void startSingleSignOn()}>{t('login.sso')}</Button>}>
      <TextInput
        autoComplete="username"
        autoFocus
        label={t('login.login')}
        maxLength={64}
        required
        value={login}
        onChange={(event) => setLogin(event.currentTarget.value)}
      />
      <PasswordInput
        ref={passwordRef}
        autoComplete="current-password"
        // The error is said once, in the alert above the form: the field is only marked invalid.
        error={invalid}
        aria-invalid={invalid}
        label={t('login.password')}
        maxLength={512}
        required
        value={password}
        onChange={(event) => { setPassword(event.currentTarget.value); setInvalid(false); }}
      />
    </SignInCard>
  );
}
