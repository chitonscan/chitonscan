import { defineConfig } from '@playwright/test';

// The Go test that runs this makes the server and its data, and says where it is.
const seed = JSON.parse(process.env.E2E_SEED ?? '{"url":"https://localhost"}') as { url: string };

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0, // a test that fails is a fault to find, not to run again
  reporter: [['list']],
  timeout: 30_000,
  use: {
    baseURL: seed.url,
    ignoreHTTPSErrors: true, // the test server's certificate is its own
    trace: 'off',
  },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
});
