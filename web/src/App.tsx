import { Alert, Button, Container, Loader, Stack, Text } from '@mantine/core';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { BrowserRouter } from 'react-router';
import { ApiClient, ApiError, apiErrorMessage } from './api';
import { chooseLocale, t } from './i18n';
import { LoginScreen } from './screens/LoginScreen';
import { SetupBootstrapScreen } from './screens/SetupBootstrapScreen';
import { Shell } from './Shell';
import type { Session } from './types';

export function App() {
  const [connected, setConnected] = useState(true);
  const api = useMemo(() => new ApiClient('', setConnected), []);
  const [session, setSession] = useState<Session | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [notice, setNotice] = useState('');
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

  const connect = useCallback(async () => {
    setLoading(true);
    setDisconnected(false);
    try {
      const current = await api.currentSession();
      await applyAccountLanguage();
      setSession(current);
      setNotice('');
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        try {
          const startup = await api.startupStatus();
          setSetupRequired(startup.setupRequired);
          setSession(null);
        } catch (startupError) {
          setDisconnected(startupError instanceof ApiError && startupError.status === 0);
          if (!(startupError instanceof ApiError && startupError.status === 0)) setNotice(apiErrorMessage(startupError));
        }
      } else if (error instanceof ApiError && error.status === 0) {
        setDisconnected(true);
      } else {
        setNotice(apiErrorMessage(error));
      }
    } finally {
      setLoading(false);
    }
  }, [api, applyAccountLanguage]);

  // The fetch result is external state. The rule treats the request's setState as derived state.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void connect(); }, [connect]);

  const sessionLost = useCallback(() => {
    api.clearSession();
    setSession(null);
    setSetupRequired(false);
    setNotice(t('app.sessionLost'));
  }, [api]);

  async function login(loginName: string, password: string) {
    const current = await api.login(loginName, password);
    await applyAccountLanguage();
    setSession(current);
    setNotice('');
    return current;
  }

  async function logout() {
    try {
      await api.logout();
      setNotice(t('app.signedOut'));
    } catch (error) {
      setNotice(apiErrorMessage(error));
    } finally {
      setSession(null);
    }
  }

  if (loading) return <Container py="xl"><Loader aria-label={t('app.connecting')} /></Container>;
  if (disconnected) return <Container size="sm" py="xl"><Alert color="red" role="alert" title={t('app.disconnected.title')}><Stack><Text>{t('app.disconnected.text')}</Text><Button onClick={() => void connect()}>{t('app.disconnected.retry')}</Button></Stack></Alert></Container>;
  if (!session && setupRequired) {
    return (
      <SetupBootstrapScreen
        api={api}
        onBootstrapped={(created) => {
          // The wizard is for a box with nothing saved (head 0, as the shell reads it). After the install settings, the
          // shell's notice confirms them; a failed read lands on the dashboard, whose notice offers the wizard on head 0.
          void api.versions(1).catch(() => undefined).then((history) => {
            if (history && (history.items[0]?.id ?? '0') === '0') window.history.replaceState(null, '', '/setup');
            setSession(created);
            setSetupRequired(false);
            setNotice('');
          });
        }}
        onAlreadyConfigured={(message) => {
          setSetupRequired(false);
          setNotice(message);
        }}
      />
    );
  }
  if (!session) return <LoginScreen notice={notice} setupRequired={false} onLogin={login} />;

  return <BrowserRouter><Shell api={api} session={session} connected={connected} onLogout={() => void logout()} onSessionLost={sessionLost} /></BrowserRouter>;
}
