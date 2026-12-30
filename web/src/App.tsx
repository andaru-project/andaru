import { Alert, Anchor, Button, Container, Loader, Stack, Text } from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { BrowserRouter } from 'react-router';
import { safeExternalHttpUrl } from './addons';
import { ApiClient, ApiError, apiErrorMessage, withoutAnswer } from './api';
import { chooseLocale, t } from './i18n';
import { openReturnPath } from './pages';
import type { FactoryResetStarted } from './screens/FactoryResetPanel';
import { LoginScreen } from './screens/LoginScreen';
import { Shell } from './Shell';
import type { Session } from './types';

// What the engine says of a sign-in through the provider that failed, in the address it sends the browser to.
const signInFailures = {
  expired: t('login.sso.expired'),
  failed: t('login.sso.failed'),
  noAccess: t('login.sso.noAccess'),
  standby: t('login.sso.standby'),
  trial: t('login.sso.trial'),
  unavailable: t('login.sso.unavailable'),
};

function signInFailure() {
  const code = new URLSearchParams(window.location.search).get('signIn');
  if (code === null) return null;
  return { text: Object.hasOwn(signInFailures, code) ? signInFailures[code as keyof typeof signInFailures] : signInFailures.failed, tone: 'warning' as const };
}

// FactoryResetNotice says how to come back to a box that a factory reset restarts. It links to the address, not to the
// name: a browser that saw a trusted certificate under the name refuses the new one there. The form on this page cannot
// reach the box again: only a page that is opened lets a person accept the new certificate.
function FactoryResetNotice({ url, certain }: FactoryResetStarted) {
  const address = safeExternalHttpUrl(url);
  return (
    <Stack gap="xs">
      <Text size="sm">{certain ? t('app.factoryReset.restarting') : t('app.factoryReset.uncertain')}</Text>
      {address && <Anchor size="sm" href={address} target="_blank" rel="noopener noreferrer">{t('app.factoryReset.open', { address: new URL(address).origin })}</Anchor>}
      <Text size="sm">{t('app.factoryReset.certificate')}</Text>
    </Stack>
  );
}

export function App() {
  const [connected, setConnected] = useState(true);
  const api = useMemo(() => new ApiClient('', setConnected), []);
  const [session, setSession] = useState<Session | null>(null);
  // What the sign-in page says on arrival: a warning, or info about what the user did. One that stays outlasts a try to
  // sign in.
  const [notice, setNotice] = useState<{ text: ReactNode; tone: 'info' | 'warning'; stays?: boolean } | null>(signInFailure);
  const [loading, setLoading] = useState(true);
  // Why the page does not know whether the person is signed in: it could not ask when it started, or no answer came to a
  // sign-out.
  const [unreachable, setUnreachable] = useState<{ title: string; text: string; retry: () => void; label: string } | null>(null);

  // The session whose sign-out waits for its answer, and whether the button shows that.
  const signingOut = useRef<Session | null>(null);
  const [waiting, setWaiting] = useState(false);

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

  const connect = useCallback(async function connect() {
    setLoading(true);
    setUnreachable(null);
    try {
      const current = await api.currentSession();
      openReturnPath(); // before the account's language, which may reload the page
      await applyAccountLanguage();
      setSession(current);
      setNotice(null);
    } catch (error) {
      const retry = () => { void connect(); };
      if (error instanceof ApiError && error.status === 401) {
        setSession(null);
      } else if (error instanceof ApiError && error.status === 0) {
        setUnreachable({ title: t('app.disconnected.title'), text: t('app.disconnected.text'), retry, label: t('app.disconnected.retry') });
      } else {
        setUnreachable({ title: t('app.unavailable.title'), text: apiErrorMessage(error), retry, label: t('app.unavailable.retry') });
      }
    } finally {
      setLoading(false);
    }
  }, [api, applyAccountLanguage]);

  // The fetch result is external state. The rule treats the request's setState as derived state.
  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void connect(); }, [connect]);

  const endSession = useCallback((text: ReactNode, tone: 'info' | 'warning', stays = false) => {
    api.clearSession();
    setUnreachable(null);
    setSession(null);
    setNotice({ text, tone, stays });
  }, [api]);
  // Each session's pages get a callback of their own, so that a late answer to an earlier session ends nothing.
  const current = useRef(session);
  useEffect(() => { current.current = session; }, [session]);
  const sessionLost = useCallback(() => {
    if (current.current === session) endSession(t('app.sessionLost'), 'warning');
  }, [endSession, session]);
  // A box that started a factory reset loses every session: the sign-in page says how to come back.
  const factoryReset = useCallback((reset: FactoryResetStarted) => endSession(<FactoryResetNotice {...reset} />, reset.certain ? 'info' : 'warning', true), [endSession]);

  async function login(loginName: string, password: string) {
    const current = await api.login(loginName, password);
    openReturnPath();
    await applyAccountLanguage();
    setSession(current);
    setNotice(null);
    return current;
  }

  // A refused sign-out leaves the session open, here too: the shell says so. Without an answer it may have worked, so
  // nothing of the session stays in view, and a later refusal does not tell either.
  // One request at a time, and an answer that comes after its session ends nothing.
  async function logout(again = false) {
    if (signingOut.current === session) return;
    signingOut.current = session;
    setWaiting(true);
    try {
      await api.logout();
      if (current.current !== session) return;
      setUnreachable(null);
      setNotice({ text: t('app.signedOut'), tone: 'info' });
      setSession(null);
    } catch (error) {
      if (current.current !== session) return;
      if (!again && !withoutAnswer(error)) throw error;
      // Another tab holds the browser's session now: no try with this page's own can work.
      if (error instanceof ApiError && error.code === 'CSRF_FAILED') void connect();
      else setUnreachable({ title: t('app.signOutUnknown'), text: apiErrorMessage(error), retry: () => void logout(true), label: t('app.unavailable.retry') });
    } finally {
      if (signingOut.current === session) {
        signingOut.current = null;
        setWaiting(false);
      }
    }
  }

  if (loading) return <Container py="xl"><Loader aria-label={t('app.connecting')} /></Container>;
  // Not disabled while it waits, which would take the focus from it.
  if (unreachable) return <Container size="sm" py="xl"><Alert color="red" role="alert" title={unreachable.title}><Stack><Text>{unreachable.text}</Text><Button aria-busy={waiting} leftSection={waiting && <Loader size="xs" color="white" />} onClick={unreachable.retry}>{unreachable.label}</Button></Stack></Alert></Container>;
  if (!session) return <LoginScreen api={api} notice={notice?.text} noticeTone={notice?.tone} noticeStays={notice?.stays} onLogin={login} />;
  return <BrowserRouter><Shell api={api} session={session} connected={connected} onLogout={logout} onSessionLost={sessionLost} onFactoryReset={factoryReset} /></BrowserRouter>;
}
