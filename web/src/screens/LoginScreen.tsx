import { PasswordInput, TextInput } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { apiErrorMessage } from '../api';
import { chooseLocale, t } from '../i18n';
import { LanguageSelect } from './LanguageSelect';
import type { Session } from '../types';
import { SignInCard } from './SignInCard';

interface LoginScreenProps {
  notice?: string;
  noticeTone?: 'info' | 'warning';
  onLogin(login: string, password: string): Promise<Session>;
}

export function LoginScreen({ notice, noticeTone, onLogin }: LoginScreenProps) {
  const [login, setLogin] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await onLogin(login, password);
    } catch (requestError) {
      setError(apiErrorMessage(requestError));
      setPassword('');
      requestAnimationFrame(() => passwordRef.current?.focus());
    } finally {
      setBusy(false);
    }
  }

  return (
    <SignInCard title="Andaru" description={t('login.description')} notice={notice} noticeTone={noticeTone} error={error} busy={busy} onSubmit={submit}
      corner={<LanguageSelect compact disabled={busy} onChange={(tag) => chooseLocale(tag)} />}>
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
        aria-invalid={Boolean(error)}
        label={t('login.password')}
        maxLength={512}
        required
        value={password}
        onChange={(event) => setPassword(event.currentTarget.value)}
      />
    </SignInCard>
  );
}
