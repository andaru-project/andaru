// SPDX-License-Identifier: AGPL-3.0-or-later
import { PasswordInput } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, apiErrorMessage } from '../../api';
import { t } from '../../i18n';
import { SignInCard } from '../../screens/SignInCard';
import { useErrorField } from '../../useErrorField';

interface SignInScreenProps {
  notice?: string;
  noticeTone?: 'info' | 'warning';
  onSignIn(token: string): Promise<void>;
}

// Asks for the API token the standalone server was started with.
export function SignInScreen({ notice, noticeTone, onSignIn }: SignInScreenProps) {
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  // The token is marked refused until it is typed again; the error is said once, above the form.
  const [invalid, setInvalid] = useState(false);
  const tokenRef = useRef<HTMLInputElement>(null);
  useErrorField(tokenRef, invalid);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await onSignIn(token);
    } catch (requestError) {
      setError(apiErrorMessage(requestError));
      // Only a refused credential is the field's fault; a lost connection is not.
      setInvalid(requestError instanceof ApiError && requestError.status === 401);
      setToken('');
      requestAnimationFrame(() => tokenRef.current?.focus());
    } finally {
      setBusy(false);
    }
  }

  return (
    <SignInCard title="Netplane" description={t('netplane.signIn.description')} notice={notice} noticeTone={noticeTone} error={error} busy={busy} onSubmit={submit}>
      <PasswordInput
        ref={tokenRef}
        autoComplete="current-password"
        // eslint-disable-next-line jsx-a11y/no-autofocus -- signing in is all this page is for
        autoFocus
        error={invalid}
        aria-invalid={invalid}
        label={t('netplane.signIn.token')}
        required
        value={token}
        onChange={(event) => { setToken(event.currentTarget.value); setInvalid(false); }}
      />
    </SignInCard>
  );
}
