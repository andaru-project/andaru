import { Alert, Code, Paper, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { apiErrorMessage } from '../api';
import { chooseLocale, t } from '../i18n';
import { LanguageSelect } from './LanguageSelect';
import type { Session } from '../types';
import { SignInCard } from './SignInCard';

// A command, typed as is in any language.
const bootstrapCommand = 'sudo andaru ctl users bootstrap-admin';

interface LoginScreenProps {
  setupRequired: boolean;
  notice?: string;
  onLogin(login: string, password: string): Promise<Session>;
}

export function LoginScreen({ setupRequired, notice, onLogin }: LoginScreenProps) {
  const [login, setLogin] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);

  if (setupRequired) {
    return (
      <div className="login-page">
        <Paper className="login-card" component="main" withBorder p="xl">
          <Stack>
            <Title order={1}>{t('login.setup.title')}</Title>
            <Alert color="yellow" role="status" title={t('login.setup.console')}>
              {t('login.setup.unavailable')}
            </Alert>
            <Text>{t('login.setup.run')}</Text>
            <Code block>{bootstrapCommand}</Code>
            <Text c="dimmed" size="sm">{t('login.setup.return')}</Text>
          </Stack>
        </Paper>
      </div>
    );
  }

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
    <SignInCard title="Andaru" description={t('login.description')} notice={notice} error={error} busy={busy} onSubmit={submit}>
      {/* First, so that the reload a pick makes loses nothing typed. */}
      <LanguageSelect disabled={busy} onChange={(tag) => chooseLocale(tag)} />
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
        error={error || undefined}
        label={t('login.password')}
        maxLength={512}
        required
        value={password}
        onChange={(event) => setPassword(event.currentTarget.value)}
      />
    </SignInCard>
  );
}
