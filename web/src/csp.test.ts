import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import config from '../vite.config';

const read = (file: string) => readFileSync(resolve(import.meta.dirname, file), 'utf8');

// The build writes the nonce placeholder andaru-web replaces on each page, and the page hands it to whatever writes
// <style> elements: Mantine, and the dialogs' scroll lock.
it('carries the page\'s CSP nonce to the styles it writes', () => {
  const placeholder = /const cspNoncePlaceholder = "([^"]+)"/.exec(read('../../internal/web/server.go'))?.[1];
  expect(placeholder).toBeTruthy();
  expect(config.html?.cspNonce).toBe(placeholder);
  const main = read('main.tsx');
  expect(main).toContain('getStyleNonce={() => nonce}');
  expect(main).toContain('setNonce(nonce);');
});
