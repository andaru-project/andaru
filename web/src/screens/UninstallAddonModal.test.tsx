import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { render, screen } from '../test/render';
import { UninstallAddonModal } from './UninstallAddonModal';

it('cannot be closed while the uninstall runs', async () => {
  const onClose = vi.fn();
  render(<UninstallAddonModal opened name="Sample" loading onClose={onClose} onConfirm={() => {}} />);
  const dialog = await screen.findByRole('dialog', { name: 'Uninstall Sample' });
  expect(screen.getByRole('button', { name: 'Close' })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(onClose).not.toHaveBeenCalled();
  expect(dialog).toBeInTheDocument();
});
