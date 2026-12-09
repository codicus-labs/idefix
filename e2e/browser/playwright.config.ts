import { defineConfig, devices } from '@playwright/test';
import { DEMO, IDEFIX, SPA } from './tests/env';

export default defineConfig({
  testDir: './tests',
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  // Built from source: the Go e2e suite tests the release image.
  webServer: [
    { command: 'node tests/spa-server.mjs', url: `${SPA}/` },
    {
      command: 'go run ./cmd/idefix -config e2e/browser/idefix.browser.yaml',
      cwd: '../..',
      url: `${IDEFIX}/healthz`,
      timeout: 120_000,
    },
    {
      command: 'go run .',
      cwd: '../../example',
      url: `${DEMO}/`,
      timeout: 120_000,
      env: {
        OIDC_ISSUER: IDEFIX,
        OIDC_CLIENT_ID: 'demo',
        OIDC_CLIENT_SECRET: 'demo-secret',
        APP_URL: DEMO,
        LISTEN: '127.0.0.1:13000',
      },
    },
  ],
});
