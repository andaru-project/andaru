import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from '../api';
import { act, render, screen, waitFor } from '../test/render';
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
