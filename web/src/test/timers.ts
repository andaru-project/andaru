import { act } from '@testing-library/react';
import { expect, vi } from 'vitest';

type Faked = 'Date' | 'performance' | 'setTimeout' | 'clearTimeout';

// fakePolls fakes setInterval and clearInterval, and any of also, and keeps track of the intervals armed.
export function fakePolls(also: Faked[] = [], now?: Date) {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', ...also], now });
  const armed = vi.spyOn(globalThis, 'setInterval');
  const cleared = vi.spyOn(globalThis, 'clearInterval');
  const running = (milliseconds: number) => armed.mock.calls.some(([, period], i) => {
    const result = armed.mock.results[i];
    return period === milliseconds && result?.type === 'return' && !cleared.mock.calls.some(([id]) => id === result.value);
  });
  return {
    // polled waits until an interval of milliseconds runs, moves the clock on by that once, and waits for check to
    // pass. A poll that data turns on is armed by an effect React runs after the commit showing that data, in a
    // task of its own: findBy* can resolve before it, and a clock moved on then would find no interval to fire.
    // Moving the clock on once keeps the poll's period under test.
    async polled<T>(milliseconds: number, check: () => T): Promise<T> {
      await vi.waitFor(() => expect(running(milliseconds)).toBe(true));
      act(() => { vi.advanceTimersByTime(milliseconds); });
      return vi.waitFor(check);
    },
    // stopped waits until no interval of milliseconds runs.
    async stopped(milliseconds: number) {
      await vi.waitFor(() => expect(running(milliseconds)).toBe(false));
    },
  };
}
