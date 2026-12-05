import { expect, it } from 'vitest';
import { render, screen } from '../test/render';
import type { RuleCount } from '../types';
import { CounterFigures, PolicyFigures } from './FirewallCounters';

it('reads missing policies and odd counts as none', () => {
  // Values an engine should never send: no policies at all, then counts that are not numbers.
  const { unmount } = render(<PolicyFigures policies={undefined as unknown as Record<string, RuleCount>} />);
  expect(screen.getAllByText('0 B')).toHaveLength(2);
  unmount();

  render(<CounterFigures count={{ packets: 'x', bytes: null, attempts: Number.NaN } as unknown as RuleCount} blocked />);
  expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  expect(screen.getByText('0 B')).toBeInTheDocument();
});

it('reads a null count as none', () => {
  render(<CounterFigures count={null} blocked />);
  expect(screen.getByText('0 B')).toBeInTheDocument();
});
