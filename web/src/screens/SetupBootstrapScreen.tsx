import { Alert, Button, Code, Group, Image, Paper, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import mark from '../andaru-icon.svg';
import { ApiClient, ApiError, apiErrorMessage } from '../api';
import { t } from '../i18n';
import type { Session } from '../types';

const setupCodeCommand = 'sudo andaru ctl setup-code';
const setupCodePlaceholder = 'XXXX-XXXX-XXXX-XXXX';

interface SetupBootstrapScreenProps {
  api: ApiClient;
  onBootstrapped(session: Session): void;
  onAlreadyConfigured(notice: string): void;
}

export function SetupBootstrapScreen({ api, onBootstrapped, onAlreadyConfigured }: SetupBootstrapScreenProps) {
  const [setupCode, setSetupCode] = useState('');
  const [login, setLogin] = useState('admin');
  const [displayName, setDisplayName] = useState(() => t('setup.bootstrap.defaultDisplayName'));
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    if (password !== confirmPassword) {
      setError(t('setup.bootstrap.mismatch'));
      return;
    }
    if (password.length < 8) {
      setError(t('setup.bootstrap.tooShort'));
      return;
    }
    setBusy(true);
    try {
      const created = await api.bootstrapSetup({
        setupCode: setupCode.trim(),
        login: login.trim(),
        displayName: displayName.trim() || login.trim(),
        password,
      });
      setPassword('');
      setConfirmPassword('');
      onBootstrapped(created);
    } catch (requestError) {
      if (requestError instanceof ApiError && (requestError.status === 409 || requestError.code === 'AUTHENTICATION_UNAVAILABLE')) {
        onAlreadyConfigured(apiErrorMessage(requestError));
        return;
      }
      setError(apiErrorMessage(requestError));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <Paper className="setup-card" component="main" withBorder p="xl">
        <form onSubmit={submit}>
          <Stack gap="md">
            <Group gap="sm" wrap="nowrap">
              <Image src={mark} alt="" w={40} h={40} />
              <div>
                <Title order={1} size="h2">{t('setup.bootstrap.title')}</Title>
                <Text c="dimmed" size="sm">{t('setup.bootstrap.description')}</Text>
              </div>
            </Group>

            <Alert color="blue" role="status" title={t('setup.bootstrap.code.required')}>
              <Stack gap="xs">
                <Text size="sm">{t('setup.bootstrap.code.run')}</Text>
                <Code block>{setupCodeCommand}</Code>
              </Stack>
            </Alert>

            {error && <Alert color="red" role="alert" title={t('setup.bootstrap.failed')}>{error}</Alert>}

            <TextInput
              label={t('setup.bootstrap.code.label')}
              description={t('setup.bootstrap.code.description')}
              placeholder={setupCodePlaceholder}
              required
              autoFocus
              value={setupCode}
              onChange={(e) => setSetupCode(e.currentTarget.value)}
            />

            <div className="setup-grid">
              <TextInput
                label={t('setup.bootstrap.login')}
                autoComplete="username"
                required
                maxLength={64}
                value={login}
                onChange={(e) => setLogin(e.currentTarget.value)}
              />
              <TextInput
                label={t('setup.bootstrap.displayName')}
                maxLength={128}
                value={displayName}
                onChange={(e) => setDisplayName(e.currentTarget.value)}
              />
            </div>

            <div className="setup-grid">
              <PasswordInput
                label={t('login.password')}
                autoComplete="new-password"
                required
                minLength={8}
                maxLength={512}
                value={password}
                onChange={(e) => setPassword(e.currentTarget.value)}
              />
              <PasswordInput
                label={t('setup.bootstrap.confirmPassword')}
                autoComplete="new-password"
                required
                minLength={8}
                maxLength={512}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.currentTarget.value)}
              />
            </div>

            <Group justify="flex-end">
              <Button type="submit" loading={busy}>{t('setup.bootstrap.submit')}</Button>
            </Group>
          </Stack>
        </form>
      </Paper>
    </div>
  );
}
