import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
  test: {
    environment: 'jsdom',
    setupFiles: './src/test/setup.ts',
    restoreMocks: true,
    // GitHub runners vary about 1.6x in speed; long dialog flows take 3 s on fast ones and near 5 s on slow ones.
    testTimeout: 15_000,
  },
});
