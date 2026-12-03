import { Alert, Anchor, Button, Group, Image, Paper, Stack, Text, Title } from '@mantine/core';
import type { FormEvent, ReactNode } from 'react';
import mark from '../andaru-icon.svg';
import { t } from '../i18n';

// Andaru's source, offered to everyone who uses it over the network, as the AGPL asks.
export const sourceRepository = 'https://github.com/andaru-project/andaru';

interface SignInCardProps {
  title: string;
  description: string;
  notice?: string;
  error: string;
  busy: boolean;
  onSubmit(event: FormEvent): void;
  // Shown in the page's top corner, outside the form.
  corner?: ReactNode;
  children: ReactNode;
}

// The sign-in page Andaru and standalone Netplane share; each brings its own fields.
export function SignInCard({ title, description, notice, error, busy, onSubmit, corner, children }: SignInCardProps) {
  return (
    <div className="login-page">
      {corner && <header className="login-corner">{corner}</header>}
      <Paper className="login-card" component="main" withBorder p="xl">
        <form onSubmit={onSubmit}>
          <Stack>
            <Group gap="sm" wrap="nowrap">
              <Image src={mark} alt="" w={40} h={40} />
              <div>
                <Title order={1} size="h2">{title}</Title>
                <Text c="dimmed">{description}</Text>
              </div>
            </Group>
            {notice && <Alert color="yellow" role="alert">{notice}</Alert>}
            {error && <Alert color="red" role="alert" title={t('signIn.failed')}>{error}</Alert>}
            {children}
            <Button loading={busy} type="submit">{t('signIn.submit')}</Button>
          </Stack>
        </form>
      </Paper>
      <Anchor className="login-source" href={sourceRepository} target="_blank" rel="noopener noreferrer" size="xs" c="dimmed">{t('system.source')}</Anchor>
    </div>
  );
}
