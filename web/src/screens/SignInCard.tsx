import { Alert, Anchor, Button, Group, Image, Paper, Stack, Text, Title } from '@mantine/core';
import type { FormEvent, ReactNode, Ref } from 'react';
import { signInErrorId } from '../useErrorField';
import mark from '../andaru-icon.svg';
import { t } from '../i18n';
import { sourceRepository } from '../source';

interface SignInCardProps {
  title: string;
  description: string;
  notice?: ReactNode;
  // A warning, such as a lost session, by default; info for what the user did, such as signing out.
  noticeTone?: 'info' | 'warning';
  noticeRef?: Ref<HTMLDivElement>;
  error: string;
  // The error's heading; a failed sign-in by default.
  errorTitle?: string;
  busy: boolean;
  onSubmit(event: FormEvent): void;
  // Shown in the page's top corner, outside the form.
  corner?: ReactNode;
  // Another way to sign in, after the form's own button.
  alternative?: ReactNode;
  children: ReactNode;
}

// The sign-in page Andaru and standalone Netplane share; each brings its own fields.
export function SignInCard({ title, description, notice, noticeTone = 'warning', noticeRef, error, errorTitle, busy, onSubmit, corner, alternative, children }: SignInCardProps) {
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
            {notice && <Alert ref={noticeRef} tabIndex={-1} color={noticeTone === 'info' ? 'blue' : 'yellow'} role={noticeTone === 'info' ? 'status' : 'alert'}>{notice}</Alert>}
            {error && <Alert id={signInErrorId} color="red" role="alert" title={errorTitle ?? t('signIn.failed')}>{error}</Alert>}
            {children}
            <Button loading={busy} type="submit">{t('signIn.submit')}</Button>
            {alternative}
          </Stack>
        </form>
      </Paper>
      <Anchor className="login-source" href={sourceRepository} target="_blank" rel="noopener noreferrer" size="xs" c="dimmed">{t('signIn.source')}</Anchor>
    </div>
  );
}
