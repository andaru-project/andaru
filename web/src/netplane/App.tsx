// SPDX-License-Identifier: AGPL-3.0-or-later
import { Container, Loader } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { answersWithoutToken, hasAccess, hasToken, signIn, signOut } from './api';
import { t } from '../i18n';
import { SignInScreen } from './screens/SignInScreen';
import { Shell } from './Shell';

export function App() {
  // Signed in means the server answers this browser; a server without a token answers everyone.
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  // Whether the server answers only with the stored token, so signing out means something.
  const [tokenNeeded, setTokenNeeded] = useState(false);
  const [notice, setNotice] = useState('');
  // Signing out is the user's doing: said as information, not as a warning.
  const [noticeTone, setNoticeTone] = useState<'info' | 'warning'>('warning');

  const connect = useCallback(async (signedOutNotice = '') => {
    setSignedIn(null);
    try {
      const answered = await hasAccess();
      // A server that also answers without any cookie needs no token: the stored one goes, at every path it may be at.
      const stored = answered && hasToken();
      const needed = stored && !(await answersWithoutToken());
      if (stored && !needed) signOut();
      setTokenNeeded(needed);
      setSignedIn(answered);
      if (!answered) {
        setNotice(signedOutNotice);
        setNoticeTone('info');
      }
    } catch {
      // An unreachable server is the shell's to show: its connection badge and fleet errors say so.
      setTokenNeeded(hasToken());
      setSignedIn(true);
    }
  }, []);

  // The fetch result is external state. The rule treats the request's setState as derived state.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void connect(); }, [connect]);

  const sessionLost = useCallback(() => {
    const stored = hasToken();
    signOut();
    setSignedIn(false);
    setNotice(t(stored ? 'netplane.app.tokenRejected' : 'netplane.app.tokenRequired'));
    setNoticeTone('warning');
  }, []);

  async function login(token: string) {
    await signIn(token);
    setNotice('');
    setTokenNeeded(true);
    setSignedIn(true);
  }

  if (signedIn === null) return <Container py="xl"><Loader aria-label={t('netplane.app.connecting')} /></Container>;
  if (!signedIn) return <SignInScreen notice={notice} noticeTone={noticeTone} onSignIn={login} />;
  // Signing out checks again: the sign-in page shows only if the server still asks for the token.
  return <Shell onSignOut={tokenNeeded ? () => { signOut(); void connect(t('netplane.app.signedOut')); } : undefined} onSessionLost={sessionLost} />;
}
