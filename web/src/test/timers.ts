import { act } from '@testing-library/react';
import { vi } from 'vitest';

// polled moves the fake clock on one poll at a time until check passes, and returns what check returns. A poll that
// data turns on is armed by an effect React runs after the commit showing that data, in a task of its own: findBy*
// can resolve before it, and a clock moved on once then would find no interval to fire.
export function polled<T>(milliseconds: number, check: () => T): Promise<T> {
  return vi.waitFor(() => {
    act(() => { vi.advanceTimersByTime(milliseconds); });
    return check();
  });
}
