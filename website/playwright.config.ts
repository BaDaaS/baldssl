// The browser tests of the site (e2e/), in headless Chromium, against the
// built site (`make website-build`) served by `vite preview`, so they see
// what GitHub Pages serves: the Content-Security-Policy is only in the build.
// Run with `make website-e2e`.

import { defineConfig, devices } from '@playwright/test';

/** The port `vite preview` serves the built site on. */
const PORT = 4173;
const CI = process.env['CI'] !== undefined;

export default defineConfig({
  testDir: './e2e',
  // A test left focused with .only fails CI rather than skipping the rest.
  forbidOnly: CI,
  retries: 0,
  reporter: CI ? 'dot' : 'list',
  use: {
    baseURL: `http://localhost:${PORT}/`,
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: `npx vite preview --port ${PORT} --strictPort`,
    url: `http://localhost:${PORT}/try.html`,
    reuseExistingServer: !CI,
  },
});
