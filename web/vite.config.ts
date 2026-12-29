import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react()],
  // Each served page gets a fresh nonce in this placeholder's place (internal/web, serveIndex); Mantine's <style>
  // elements carry it (main.tsx), so the page's Content-Security-Policy allows them.
  html: { cspNonce: 'ANDARU_CSP_NONCE' },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    // Every bundled package with its license, which scripts/licenses.mjs takes out of the bundle.
    license: { fileName: 'licenses.json' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: './src/test/setup.ts',
    restoreMocks: true,
    // GitHub runners vary about 1.6x in speed; long dialog flows take 3 s on fast ones and near 5 s on slow ones.
    testTimeout: 15_000,
  },
});
