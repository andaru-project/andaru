import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach, vi } from 'vitest';
import { FakeEventSource } from './events';

// A wait ends when what it waits for happens; its bound only reports a wait that never would. The 1 s defaults
// were shorter than a slow CI runner takes to render a long flow, and failed waits that were about to end.
const waitBound = 10_000;
configure({ asyncUtilTimeout: waitBound });
const viWaitFor = vi.waitFor;
vi.waitFor = ((callback, options) => viWaitFor(callback, typeof options === 'number' ? options : { timeout: waitBound, ...options })) as typeof vi.waitFor;

afterEach(() => {
  cleanup();
  FakeEventSource.opened = [];
  // A spy on a fake timer (fakePolls) goes before the fake: restored after it, the spy would put the dead fake back.
  vi.restoreAllMocks();
  vi.useRealTimers();
  // A test's stand-ins (fetch's route table, user-event's clipboard) go with it, so no later test answers from them.
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, 'clipboard');
});
// Set for every test, not stubbed: unstubAllGlobals keeps them.
globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver = ResizeObserverStub;
Element.prototype.scrollIntoView ??= () => {};
window.scrollTo = () => {};
Object.defineProperty(document, 'fonts', {
  configurable: true,
  value: { addEventListener() {}, removeEventListener() {}, ready: Promise.resolve() },
});



Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});
