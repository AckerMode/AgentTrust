import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 300_000,
  retries: 0,
  use: {
    headless: true,
    viewport: { width: 1366, height: 900 },
    video: { mode: 'on', size: { width: 1366, height: 900 } },
  },
});
