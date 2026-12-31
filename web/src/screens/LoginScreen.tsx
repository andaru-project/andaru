import { Button, PasswordInput, TextInput } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, apiErrorMessage, type ApiClient } from '../api';
import { chooseLocale, t } from '../i18n';
import { keepReturnPath } from '../pages';
import { LanguageSelect } from './LanguageSelect';
import type { Session } from '../types';
import { SignInCard } from './SignInCard';
import { useErrorField } from '../useErrorField';
import { useVisiblePoll } from '../useResource';

interface LoginScreenProps {
  api: ApiClient;
  notice?: ReactNode;
  noticeTone?: 'info' | 'warning';
  // The notice stays after a try to sign in, and takes the focus from the form: it says what to do first.
  noticeStays?: boolean;
  onLogin(login: string, password: string): Promise<Session>;
}

export function LoginScreen({ api, notice, noticeTone, noticeStays, onLogin }: LoginScreenProps) {
  const [login, setLogin] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  // A box with no administrator yet signs nobody in: its password is set on the console.
  const [consoleRequired, setConsoleRequired] = useState(false);
  const [busy, setBusy] = useState(false);
  // The password is marked refused until it is typed again.
  const [invalid, setInvalid] = useState(false);
  // The button for the OpenID Connect provider shows once the engine says there is one: the form never waits for it.
  const [singleSignOn, setSingleSignOn] = useState<boolean | null>(null);
  const [starting, setStarting] = useState(false);
  const lookUpSingleSignOn = useCallback(() => { void api.singleSignOn().then(setSingleSignOn, () => {}); }, [api]);
  useEffect(lookUpSingleSignOn, [lookUpSingleSignOn]);
  useVisiblePoll(lookUpSingleSignOn, 15_000, singleSignOn === null);
  // The latest try to sign in: a single sign-on whose start answers after another try, or after the page, does nothing.
  const attempt = useRef(0);
  // What brought the person here is said until they try again.
  const [tried, setTried] = useState(false);
  useEffect(() => {
    // Back from the provider, the browser may restore this page as it was left: still starting.
    const restored = (event: PageTransitionEvent) => { if (event.persisted) setStarting(false); };
    window.addEventListener('pageshow', restored);
    return () => {
      window.removeEventListener('pageshow', restored);
      attempt.current += 1;
    };
  }, []);
  const noticeRef = useRef<HTMLDivElement>(null);
  useEffect(() => { if (noticeStays) noticeRef.current?.focus(); }, [noticeStays]);
  const passwordRef = useRef<HTMLInputElement>(null);
  useErrorField(passwordRef, invalid);

  async function submit(event: FormEvent) {
    event.preventDefault();
    attempt.current++;
    setStarting(false);
    setTried(true);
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
    const current = ++attempt.current;
    setTried(true);
    setStarting(true);
    setError('');
    setConsoleRequired(false);
    setInvalid(false);
    try {
      const page = await api.startSingleSignOn();
      if (current !== attempt.current) return;
      keepReturnPath();
      window.location.assign(page); // the button stays busy while the browser leaves: a second start would end this one
    } catch (requestError) {
      if (current !== attempt.current) return;
      setError(apiErrorMessage(requestError));
      setStarting(false);
    }
  }

  return (
    <SignInCard title="Andaru" description={t('login.description')} notice={tried && !noticeStays ? undefined : notice} noticeTone={noticeTone} noticeRef={noticeRef} error={error}
      errorTitle={consoleRequired ? t('login.consoleRequired') : undefined} busy={busy} onSubmit={submit}
      corner={<LanguageSelect compact disabled={busy} onChange={(tag) => chooseLocale(tag)} />}
      alternative={singleSignOn && <Button variant="default" disabled={busy} loading={starting} onClick={() => void startSingleSignOn()}>{t('login.sso')}</Button>}>
      <TextInput
        autoComplete="username"
        // eslint-disable-next-line jsx-a11y/no-autofocus -- signing in is all this page is for
        autoFocus={!noticeStays}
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
