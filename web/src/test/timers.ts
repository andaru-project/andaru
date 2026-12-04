import { act } from '@testing-library/react';
import { expect, vi } from 'vitest';

// polled moves the fake clock on by one poll once the screen has armed its intervals, then waits for check to pass.
// A poll that data turns on is armed by an effect React runs after the commit showing that data, in a task of its
// own: findBy* can resolve before it, and a clock moved on then would find no interval to fire. Moving the clock on
// once, not until check passes, keeps the poll's period under test.
export async function polled<T>(milliseconds: number, intervals: number, check: () => T): Promise<T> {
  await vi.waitFor(() => expect(vi.getTimerCount()).toBe(intervals));
  act(() => { vi.advanceTimersByTime(milliseconds); });
  return vi.waitFor(check);
}
