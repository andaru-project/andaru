import { expect, it, vi } from 'vitest';
import { render, screen } from '../test/render';
import { ConfirmGrantsModal } from './SystemAccess';

it('says an update newly needs system access without an empty note when it names no reason', async () => {
  render(<ConfirmGrantsModal opened name="Sample" systemAccess={['', ' ']} onClose={vi.fn()} onConfirm={vi.fn()} />);
  expect(await screen.findByText('This version of Sample is privileged.')).toBeInTheDocument();
  expect(screen.queryByRole('note')).not.toBeInTheDocument();
});
