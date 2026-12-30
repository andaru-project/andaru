import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { act, render, screen, waitFor } from '../test/render';
import { fakePolls } from '../test/timers';
import { LoginScreen } from './LoginScreen';

// api answers whether single sign-on is configured: not, unless a test says so.
function api(singleSignOn: Promise<boolean> = Promise.resolve(false)) {
  const client = new ApiClient();
  vi.spyOn(client, 'singleSignOn').mockReturnValue(singleSignOn);
  return client;
}

it('keeps login failures generic, associated and focused for another attempt', async () => {
  const login = vi.fn().mockRejectedValue(new ApiError(401, 'AUTHENTICATION_FAILED', 'Login or password is incorrect.'));
  render(<LoginScreen api={api()} onLogin={login} />);

  expect(screen.getByLabelText(/^Login/)).toHaveFocus();
  await userEvent.type(screen.getByLabelText(/^Login/), 'missing');
  await userEvent.type(screen.getByLabelText(/^Password/), 'not-a-password');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('Login or password is incorrect.');
  // Said once, at the top, not again under the field.
  expect(screen.getAllByText('Login or password is incorrect.')).toHaveLength(1);
  await waitFor(() => expect(screen.getByLabelText(/^Password/)).toHaveValue(''));
  await waitFor(() => expect(screen.getByLabelText(/^Password/)).toHaveFocus());
  expect(screen.getByLabelText(/^Password/)).toHaveAttribute('aria-invalid', 'true');
  expect(screen.getByLabelText(/^Password/)).toHaveAccessibleDescription(/Login or password is incorrect\./);
  // Typing again clears the mark.
  await userEvent.type(screen.getByLabelText(/^Password/), 'x');
  expect(screen.getByLabelText(/^Password/)).not.toHaveAttribute('aria-invalid', 'true');
  expect(screen.getByLabelText(/^Password/)).not.toHaveAccessibleDescription();
  expect(screen.queryByText(/missing account/i)).not.toBeInTheDocument();
});

it('does not mark the password refused when the engine cannot be reached', async () => {
  const login = vi.fn().mockRejectedValue(new ApiError(0, 'DISCONNECTED', 'Cannot reach the engine.'));
  render(<LoginScreen api={api()} onLogin={login} />);
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'secret-pass');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reach the engine.');
  expect(screen.getByLabelText(/^Password/)).not.toHaveAttribute('aria-invalid', 'true');
});

it('offers the source to whoever reaches the sign-in page', () => {
  render(<LoginScreen api={api()} onLogin={vi.fn()} />);

  expect(screen.getByRole('link', { name: 'Source code' })).toHaveAttribute('href', 'https://github.com/andaru-project/andaru');
});

it('says console access is required on a box with no administrator yet', async () => {
  const login = vi.fn().mockRejectedValue(new ApiError(503, 'ADMIN_PASSWORD_UNSET', 'No administrator password is set yet.'));
  render(<LoginScreen api={api()} onLogin={login} />);
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'secret-pass');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));

  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('Console access required');
  expect(alert).toHaveTextContent('No administrator password is set yet.');
  expect(screen.getByLabelText(/^Password/)).not.toHaveAttribute('aria-invalid', 'true');
  // A frame later, any focus the error queued has run: the field is left alone, the alert points to the console.
  await act(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  expect(screen.getByLabelText(/^Password/)).not.toHaveFocus();
});

const button = { name: 'Sign in with single sign-on' };

it('offers single sign-on only where it is configured, after the password form', async () => {
  const { unmount } = render(<LoginScreen api={api(Promise.resolve(true))} onLogin={vi.fn()} />);
  const single = await screen.findByRole('button', button);
  expect(screen.getByRole('button', { name: 'Sign in' }).compareDocumentPosition(single)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  unmount();

  const answered = Promise.resolve(false);
  render(<LoginScreen api={api(answered)} onLogin={vi.fn()} />);
  await act(async () => { await answered; });
  expect(screen.queryByRole('button', button)).not.toBeInTheDocument();
});

it('signs in with a password while the engine does not say whether single sign-on is configured, or cannot', async () => {
  const login = vi.fn().mockResolvedValue({});
  let reject: (error: Error) => void = () => {};
  const promise = new Promise<boolean>((_, refuse) => { reject = refuse; });
  render(<LoginScreen api={api(promise)} onLogin={login} />);
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'secret-pass');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(login).toHaveBeenCalledWith('admin', 'secret-pass');

  await act(async () => { reject(new ApiError(503, 'AUTHENTICATION_UNAVAILABLE', 'Sign-in is unavailable.')); await promise.catch(() => {}); });
  expect(screen.queryByRole('button', button)).not.toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it("opens the provider's page, and remembers the page wanted", async () => {
  const stored = new Map<string, string>();
  vi.stubGlobal('sessionStorage', { setItem: (key: string, value: string) => { stored.set(key, value); } });
  const assign = vi.fn();
  vi.stubGlobal('location', { pathname: '/system/audit', search: '', hash: '', assign });
  const client = api(Promise.resolve(true));
  vi.spyOn(client, 'startSingleSignOn').mockResolvedValue('https://auth.example.net/authorize?state=x');
  render(<LoginScreen api={client} onLogin={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', button));
  expect(assign).toHaveBeenCalledWith('https://auth.example.net/authorize?state=x');
  expect([...stored.values()]).toEqual(['/system/audit']);
});

it('says that the provider cannot be reached, and keeps the password form', async () => {
  const client = api(Promise.resolve(true));
  vi.spyOn(client, 'startSingleSignOn').mockRejectedValue(new ApiError(503, 'PROVIDER_UNAVAILABLE', 'The single sign-on service cannot be reached. Use a password.'));
  render(<LoginScreen api={client} onLogin={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', button));
  expect(await screen.findByRole('alert')).toHaveTextContent('The single sign-on service cannot be reached. Use a password.');
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled();
  expect(screen.getByRole('button', button)).toBeEnabled();
  expect(screen.getByLabelText(/^Password/)).not.toHaveAttribute('aria-invalid', 'true');
});

// leaving is a sign-in page whose start the test answers, and what the page did with the answer.
function leaving() {
  const keep = vi.fn();
  vi.stubGlobal('sessionStorage', { setItem: keep });
  const assign = vi.fn();
  vi.stubGlobal('location', { pathname: '/system/audit', search: '', hash: '', assign });
  const client = api(Promise.resolve(true));
  let answer: (page: string) => void = () => {};
  const started = new Promise<string>((resolve) => { answer = resolve; });
  const start = vi.spyOn(client, 'startSingleSignOn').mockReturnValue(started);
  return { client, start, assign, keep, answer: () => act(async () => { answer('https://auth.example.net/authorize'); await started; }) };
}

async function signInWithPassword() {
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'secret-pass');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
}

it('stays once signed in with a password, whatever a single sign-on started before answers', async () => {
  const { client, assign, keep, answer } = leaving();
  render(<LoginScreen api={client} onLogin={vi.fn().mockResolvedValue({})} />);
  await userEvent.click(await screen.findByRole('button', button));
  await signInWithPassword();
  await answer();
  expect(assign).not.toHaveBeenCalled();
  expect(keep).not.toHaveBeenCalled();
});

it('stays when the sign-in page is gone before the single sign-on answers', async () => {
  const { client, assign, keep, answer } = leaving();
  const { unmount } = render(<LoginScreen api={client} onLogin={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', button));
  unmount();
  await answer();
  expect(assign).not.toHaveBeenCalled();
  expect(keep).not.toHaveBeenCalled();
});

it('starts one single sign-on while the browser leaves, and offers it again on the way back', async () => {
  const { client, start, assign, answer } = leaving();
  render(<LoginScreen api={client} onLogin={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', button));
  await answer();
  expect(assign).toHaveBeenCalledOnce();
  expect(screen.getByRole('button', button)).toBeDisabled();
  await userEvent.click(screen.getByRole('button', button));
  expect(start).toHaveBeenCalledOnce();

  // The first load of a page is not a return to it.
  act(() => { window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: false })); });
  expect(screen.getByRole('button', button)).toBeDisabled();
  act(() => { window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })); });
  expect(screen.getByRole('button', button)).toBeEnabled();
});

it('starts no single sign-on while a password sign-in is busy', async () => {
  const { client, start } = leaving();
  render(<LoginScreen api={client} onLogin={() => new Promise(() => {})} />);
  await screen.findByRole('button', button);
  await signInWithPassword();
  expect(screen.getByRole('button', button)).toBeDisabled();
  await userEvent.click(screen.getByRole('button', button));
  expect(start).not.toHaveBeenCalled();
});

it.each([[undefined], [{}], [{ authorizationUrl: '' }], [{ authorizationUrl: 'http://auth.example.net/authorize' }], [{ authorizationUrl: 'javascript:alert(1)' }]])('opens no page for the answer %j', async (body) => {
  const assign = vi.fn();
  vi.stubGlobal('location', { pathname: '/', search: '', hash: '', assign });
  fetchRoutes({ '/api/v1/session/oidc': { configured: true }, 'POST /api/v1/session/oidc': () => jsonResponse(200, body) });
  render(<LoginScreen api={new ApiClient()} onLogin={vi.fn()} />);
  await userEvent.click(await screen.findByRole('button', button));
  expect(await screen.findByRole('alert')).toHaveTextContent('The request could not be completed.');
  expect(assign).not.toHaveBeenCalled();
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled();
  expect(screen.getByRole('button', button)).toBeEnabled();
});

it('replaces what stopped the last sign-in with what stops the next one', async () => {
  const unavailable = 'The single sign-on service cannot be reached. Use a password.';
  const client = api(Promise.resolve(true));
  let refuse: (error: Error) => void = () => {};
  vi.spyOn(client, 'startSingleSignOn').mockReturnValue(new Promise((_, reject) => { refuse = reject; }));
  render(<LoginScreen api={client} notice={unavailable} onLogin={vi.fn()} />);
  expect(await screen.findByRole('alert')).toHaveTextContent(unavailable);
  await userEvent.click(await screen.findByRole('button', button));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  await act(async () => refuse(new ApiError(503, 'PROVIDER_UNAVAILABLE', unavailable)));
  expect(screen.getAllByText(unavailable)).toHaveLength(1);
});

it('asks again for the single sign-on provider when the first look-up fails', async () => {
  const polls = fakePolls();
  const client = api(Promise.reject(new ApiError(503, 'UNAVAILABLE', 'Try again later.')));
  render(<LoginScreen api={client} onLogin={vi.fn()} />);
  expect(screen.queryByRole('button', button)).not.toBeInTheDocument();

  vi.mocked(client.singleSignOn).mockResolvedValue(true);
  await polls.polled(15_000, () => expect(screen.getByRole('button', button)).toBeEnabled());
  await polls.stopped(15_000);
});
