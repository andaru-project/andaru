import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiError } from '../api';
import { act, render, screen, waitFor } from '../test/render';
import { LoginScreen } from './LoginScreen';

it('keeps login failures generic, associated and focused for another attempt', async () => {
  const login = vi.fn().mockRejectedValue(new ApiError(401, 'AUTHENTICATION_FAILED', 'Login or password is incorrect.'));
  render(<LoginScreen onLogin={login} />);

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
  render(<LoginScreen onLogin={login} />);
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'secret-pass');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reach the engine.');
  expect(screen.getByLabelText(/^Password/)).not.toHaveAttribute('aria-invalid', 'true');
});

it('offers the source to whoever reaches the sign-in page', () => {
  render(<LoginScreen onLogin={vi.fn()} />);

  expect(screen.getByRole('link', { name: 'Source code' })).toHaveAttribute('href', 'https://github.com/andaru-project/andaru');
});

it('says console access is required on a box with no administrator yet', async () => {
  const login = vi.fn().mockRejectedValue(new ApiError(503, 'ADMIN_PASSWORD_UNSET', 'No administrator password is set yet.'));
  render(<LoginScreen onLogin={login} />);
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
