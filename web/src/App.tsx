import { Alert, Anchor, Button, Container, Loader, Stack, Text } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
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

// The title takes the focus, so that a screen reader reads the page, and not the button: whoever is typing when the page
// changes must not press it.
const focusTitle = (title: HTMLElement | null) => title?.focus();

export function App() {
  const [connected, setConnected] = useState(true);
  const [api, setApi] = useState(() => new ApiClient('', setConnected));
  const [session, setSession] = useState<Session | null>(null);
  // What the sign-in page says on arrival: a warning, or info about what the user did. One that stays outlasts a try to
  // sign in.
  const [notice, setNotice] = useState<{ text: ReactNode; tone: 'info' | 'warning'; stays?: boolean } | null>(signInFailure);
  const [loading, setLoading] = useState(true);
  // Why the page does not know whether the person is signed in: it could not ask when it started, or no answer came to a
  // sign-out.
  const [unreachable, setUnreachable] = useState<{ title: string; text: string; retry: () => void; label: string } | null>(null);
  // Another tab signed in anew: the session the browser holds now, which is not the one this page had.
  const [replaced, setReplaced] = useState<Session | null>(null);
  // The session whose sign-out waits for its answer, and whether the button shows that.
  const signingOut = useRef<Session | null>(null);
  const [waiting, setWaiting] = useState(false);

  // The account's language, when its user picked one, wins over this browser's. It is read before the shell shows,
  // so that the reload into it never interrupts work; when it cannot be read, the browser's stands.
  const applyAccountLanguage = useCallback(async (client: ApiClient) => {
    try {
      const { language } = await client.preferences();
      if (typeof language === 'string') chooseLocale(language);
    } catch {
      // the shell's own requests report a lost session or a dead engine
    }
  }, []);

  // Its code leaves the address bar once read, so that a reload or a bookmark does not repeat it.
  useEffect(() => {
    const url = new URL(window.location.href);
    if (!url.searchParams.has('signIn')) return;
    url.searchParams.delete('signIn');
    window.history.replaceState(null, '', url.pathname + url.search + url.hash);
  }, []);

  // begin leaves the session this page had for a client of its own. What an earlier connect still waits for is over.
  const latest = useRef(api);
  const begin = useCallback(() => {
    const client = new ApiClient('', setConnected);
    latest.current = client;
    setApi(client);
    setUnreachable(null);
    setReplaced(null);
    setSession(null);
    setWaiting(false);
    return client;
  }, []);

  // connect opens the page for the session this browser holds. lost is the one the page had until the engine refused it:
  // after a new sign-in in another tab, the page opens only when the person asks for it. tried is the session that a
  // retry may open though it was refused before.
  const connect = useCallback(async function connect(lost?: Session, tried?: Session) {
    const client = begin();
    setLoading(true);
    let refused = tried;
    try {
      const current = await client.currentSession();
      if (latest.current !== client) return;
      if (lost && current.csrfToken !== tried?.csrfToken) {
        // The same session, though it was just refused: opening the page by itself would only go round in circles.
        if (current.csrfToken === lost.csrfToken) {
          refused = current;
          throw new Error();
        }
        setReplaced(current);
        return;
      }
      openReturnPath(); // before the account's language, which may reload the page
      await applyAccountLanguage(client);
      if (latest.current !== client) return;
      setSession(current);
      setNotice(null);
    } catch (error) {
      if (latest.current !== client) return;
      const retry = () => { void connect(lost, refused); };
      if (error instanceof ApiError && error.status === 401) {
        if (lost) setNotice({ text: t('app.sessionLost'), tone: 'warning' });
      } else if (error instanceof ApiError && error.status === 0) {
        setUnreachable({ title: t('app.disconnected.title'), text: t('app.disconnected.text'), retry, label: t('app.disconnected.retry') });
      } else {
        setUnreachable({ title: t('app.unavailable.title'), text: apiErrorMessage(error), retry, label: t('app.unavailable.retry') });
      }
    } finally {
      if (latest.current === client) setLoading(false);
    }
  }, [applyAccountLanguage, begin]);

  // The fetch result is external state. The rule treats the request's setState as derived state.
  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void connect(); }, [connect]);

  const endSession = useCallback((text: ReactNode, tone: 'info' | 'warning', stays = false) => {
    begin();
    setLoading(false);
    setNotice({ text, tone, stays });
  }, [begin]);
  // Each session's pages get a callback of their own, so that a late answer to an earlier session ends nothing.
  const current = useRef(session);
  useEffect(() => { current.current = session; }, [session]);
  const sessionLost = useCallback(() => {
    if (session && current.current === session) void connect(session);
  }, [connect, session]);
  // A box that started a factory reset loses every session: the sign-in page says how to come back.
  const factoryReset = useCallback((reset: FactoryResetStarted) => endSession(<FactoryResetNotice {...reset} />, reset.certain ? 'info' : 'warning', true), [endSession]);

  async function login(loginName: string, password: string) {
    const current = await api.login(loginName, password);
    openReturnPath();
    await applyAccountLanguage(api);
    // A late answer to the sign-out before may have put another client in place meanwhile.
    latest.current = api;
    setApi(api);
    setSession(current);
    setNotice(null);
    return current;
  }

  // A refused sign-out leaves the session open, here too: the shell says so. Without an answer it may have worked, so
  // nothing of the session stays in view, and a later refusal does not tell either.
  // One request at a time. A late failure says nothing about the next session; a late success ends that too, as it deletes
  // the browser's cookie.
  async function logout(again = false) {
    if (signingOut.current === session) return;
    signingOut.current = session;
    setWaiting(true);
    try {
      await api.logout();
      endSession(t('app.signedOut'), 'info');
    } catch (error) {
      if (latest.current !== api) return;
      if (!again && !withoutAnswer(error)) throw error;
      if (error instanceof ApiError && error.status === 401) sessionLost();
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
  if (replaced) {
    const { login } = replaced.account;
    return <Container size="sm" py="xl"><Alert color="yellow" role="group" title={<span ref={focusTitle} tabIndex={-1}>{t('app.replaced.title')}</span>}><Stack><Text>{t('app.replaced.text', { login })}</Text><Button onClick={() => void connect()}>{t('app.replaced.open', { login })}</Button></Stack></Alert></Container>;
  }
  if (!session) return <LoginScreen api={api} notice={notice?.text} noticeTone={notice?.tone} noticeStays={notice?.stays} onLogin={login} />;
  return <BrowserRouter><Shell api={api} session={session} connected={connected} onLogout={logout} onSessionLost={sessionLost} onFactoryReset={factoryReset} /></BrowserRouter>;
}
