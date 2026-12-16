import { Alert, Button, Container, Loader, Stack, Text } from '@mantine/core';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { BrowserRouter } from 'react-router';
import { ApiClient, ApiError, apiErrorMessage } from './api';
import { chooseLocale, t } from './i18n';
import { openReturnPath } from './pages';
import { LoginScreen } from './screens/LoginScreen';
import { Shell } from './Shell';
import type { Session } from './types';

// What the engine says of a sign-in through the provider that failed, in the address it sends the browser to.
const signInFailures = {
  expired: t('login.sso.expired'),
  failed: t('login.sso.failed'),
  noAccess: t('login.sso.noAccess'),
  standby: t('login.sso.standby'),
  unavailable: t('login.sso.unavailable'),
};

function signInFailure() {
  const code = new URLSearchParams(window.location.search).get('signIn');
  if (code === null) return null;
  return { text: Object.hasOwn(signInFailures, code) ? signInFailures[code as keyof typeof signInFailures] : signInFailures.failed, tone: 'warning' as const };
}

export function App() {
  const [connected, setConnected] = useState(true);
  const api = useMemo(() => new ApiClient('', setConnected), []);
  const [session, setSession] = useState<Session | null>(null);
  // What the sign-in page says on arrival: a warning, or info about what the user did.
  const [notice, setNotice] = useState<{ text: string; tone: 'info' | 'warning' } | null>(signInFailure);
  const [loading, setLoading] = useState(true);
  const [disconnected, setDisconnected] = useState(false);

  // The account's language, when its user picked one, wins over this browser's. It is read before the shell shows,
  // so that the reload into it never interrupts work; when it cannot be read, the browser's stands.
  const applyAccountLanguage = useCallback(async () => {
    try {
      const { language } = await api.preferences();
      if (typeof language === 'string') chooseLocale(language);
    } catch {
      // the shell's own requests report a lost session or a dead engine
    }
  }, [api]);

  // Its code leaves the address bar once read, so that a reload or a bookmark does not repeat it.
  useEffect(() => {
    const url = new URL(window.location.href);
    if (!url.searchParams.has('signIn')) return;
    url.searchParams.delete('signIn');
    window.history.replaceState(null, '', url.pathname + url.search + url.hash);
  }, []);

  const connect = useCallback(async () => {
    setLoading(true);
    setDisconnected(false);
    try {
      const current = await api.currentSession();
      openReturnPath(); // before the account's language, which may reload the page
      await applyAccountLanguage();
      setSession(current);
      setNotice(null);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setSession(null);
      } else if (error instanceof ApiError && error.status === 0) {
        setDisconnected(true);
      } else {
        setNotice({ text: apiErrorMessage(error), tone: 'warning' });
      }
    } finally {
      setLoading(false);
    }
  }, [api, applyAccountLanguage]);

  // The fetch result is external state. The rule treats the request's setState as derived state.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void connect(); }, [connect]);

  const endSession = useCallback((text: string, tone: 'info' | 'warning') => {
    api.clearSession();
    setSession(null);
    setNotice({ text, tone });
  }, [api]);
  const sessionLost = useCallback(() => endSession(t('app.sessionLost'), 'warning'), [endSession]);
  // A box that started a factory reset loses every session: the sign-in page says how to come back.
  const factoryReset = useCallback(() => endSession(t('app.factoryReset'), 'info'), [endSession]);

  async function login(loginName: string, password: string) {
    const current = await api.login(loginName, password);
    openReturnPath();
    await applyAccountLanguage();
    setSession(current);
    setNotice(null);
    return current;
  }

  async function logout() {
    try {
      await api.logout();
      setNotice({ text: t('app.signedOut'), tone: 'info' });
    } catch (error) {
      setNotice({ text: apiErrorMessage(error), tone: 'warning' });
    } finally {
      setSession(null);
    }
  }

  if (loading) return <Container py="xl"><Loader aria-label={t('app.connecting')} /></Container>;
  if (disconnected) return <Container size="sm" py="xl"><Alert color="red" role="alert" title={t('app.disconnected.title')}><Stack><Text>{t('app.disconnected.text')}</Text><Button onClick={() => void connect()}>{t('app.disconnected.retry')}</Button></Stack></Alert></Container>;
  if (!session) return <LoginScreen api={api} notice={notice?.text} noticeTone={notice?.tone} onLogin={login} />;
  return <BrowserRouter><Shell api={api} session={session} connected={connected} onLogout={() => void logout()} onSessionLost={sessionLost} onFactoryReset={factoryReset} /></BrowserRouter>;
}
